package com.wgtunnel.backend.autotunnel

import com.wgtunnel.backend.Tunnel
import com.wgtunnel.backend.event.TunnelEvent
import com.wgtunnel.backend.state.ActiveTunnel
import com.wgtunnel.backend.state.BackendStatus
import com.wgtunnel.backend.state.RecoveryStage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

@OptIn(ExperimentalCoroutinesApi::class)
class AutoTunnelReconcilerFailoverTest {

    /** Starts tunnels Healthy unless listed in [unreachable], which start failing. */
    private class FakeBackend : AutoTunnelHost, TunnelActions {
        val status = MutableStateFlow(BackendStatus())
        val unreachable = mutableSetOf<Long>()
        val broken = mutableSetOf<Long>()
        val events = mutableListOf<TunnelEvent>()
        // Whether the reconciler held the lock for each event
        val emittedUnderLock = mutableListOf<Boolean>()
        private val lock = Mutex()

        override suspend fun emit(event: TunnelEvent) {
            events += event
            emittedUnderLock += lock.isLocked
        }

        override suspend fun <T> exclusively(block: suspend (TunnelActions) -> T): T =
            lock.withLock {
                block(this)
            }

        override suspend fun start(id: Long) {
            if (id in broken) error("start failed")
            val state =
                if (id in unreachable) Tunnel.State.Up.HandshakeFailure else Tunnel.State.Up.Healthy
            status.update {
                it.copy(
                    activeTunnels =
                        it.activeTunnels + (id.toInt() to ActiveTunnel(transportState = state)),
                )
            }
        }

        override suspend fun stop(id: Long) {
            status.update { it.copy(activeTunnels = it.activeTunnels - id.toInt()) }
        }

        // Recovery only raises a stage while the tunnel is failing
        fun stage(id: Long, stage: RecoveryStage) =
            update(id) {
                it.copy(recoveryStage = stage, transportState = Tunnel.State.Up.HandshakeFailure)
            }

        // Health returns a moment before recovery resets the stage
        fun healthy(id: Long) = update(id) { it.copy(transportState = Tunnel.State.Up.Healthy) }

        private fun update(id: Long, transform: (ActiveTunnel) -> ActiveTunnel) {
            status.update {
                val tunnel = it.activeTunnels.getValue(id.toInt())
                it.copy(activeTunnels = it.activeTunnels + (id.toInt() to transform(tunnel)))
            }
        }

        fun active(): Set<Long> = status.value.activeTunnels.keys.map { it.toLong() }.toSet()
    }

    private fun network(ssid: String) =
        AutoTunnelNetwork(type = AutoTunnelNetworkType.WIFI, ssid = ssid, hasUsableNetwork = true)

    private fun snapshot(
        action: UnreachableAction = UnreachableAction.FallBack,
        timing: FailoverTiming = FailoverTiming.AfterRecovery,
        ssid: String = "home",
    ) =
        AutoTunnelSnapshot(
            network = network(ssid),
            policy = AutoTunnelPolicy(isTunnelOnWifiEnabled = true),
            tunnels =
                listOf(
                    AutoTunnelTunnel(
                        id = 1,
                        name = "a",
                        isPrimaryTunnel = true,
                        onUnreachable = action,
                        failoverTiming = timing,
                        fallbackTunnelIds = listOf(2, 3),
                    ),
                    AutoTunnelTunnel(id = 2, name = "b"),
                    AutoTunnelTunnel(id = 3, name = "c"),
                ),
        )

    private fun TestScope.reconciler(
        backend: FakeBackend,
        inputs: MutableStateFlow<AutoTunnelSnapshot>,
    ): AutoTunnelReconciler =
        AutoTunnelReconciler(
                scope = backgroundScope,
                status = backend.status,
                host = backend,
                timeSource = testScheduler.timeSource,
            )
            .also {
                it.start(inputs)
                runCurrent()
            }

    @Test
    fun fallsBackAfterRecoveryPass() = runTest {
        val backend = FakeBackend()
        val inputs = MutableStateFlow(snapshot())
        reconciler(backend, inputs)
        assertEquals(setOf(1L), backend.active())

        backend.stage(1, RecoveryStage.TimerElapsed)
        runCurrent()
        assertEquals(setOf(1L), backend.active())

        backend.stage(1, RecoveryStage.PassExhausted)
        runCurrent()
        assertEquals(setOf(2L), backend.active())

        // A fallback that handshook stays after its trial
        advanceTimeBy(30.seconds)
        assertEquals(setOf(2L), backend.active())
        assertEquals(listOf<TunnelEvent>(TunnelEvent.FailedOver(1, 2)), backend.events)
        assertEquals(listOf(false), backend.emittedUnderLock)
    }

    @Test
    fun healthyTunnelIsNotFailedOnAnOldStage() = runTest {
        val backend = FakeBackend()
        val inputs = MutableStateFlow(snapshot())
        reconciler(backend, inputs)
        backend.stage(1, RecoveryStage.TimerElapsed)
        runCurrent()

        // Healthy again, with the stage not reset yet when the timing setting changes
        backend.healthy(1)
        inputs.value = snapshot(timing = FailoverTiming.RightAway)
        runCurrent()
        assertEquals(setOf(1L), backend.active())
        assertEquals(emptyList(), backend.events)
    }

    @Test
    fun rightAwayFallsBackOnTimer() = runTest {
        val backend = FakeBackend()
        val inputs = MutableStateFlow(snapshot(timing = FailoverTiming.RightAway))
        reconciler(backend, inputs)

        backend.stage(1, RecoveryStage.TimerElapsed)
        runCurrent()
        assertEquals(setOf(2L), backend.active())
    }

    @Test
    fun fallbackWithoutHandshakeMovesOnAndLastIsKept() = runTest {
        val backend = FakeBackend()
        backend.unreachable += setOf(2, 3)
        val inputs = MutableStateFlow(snapshot())
        reconciler(backend, inputs)

        backend.stage(1, RecoveryStage.PassExhausted)
        runCurrent()
        assertEquals(setOf(2L), backend.active())

        advanceTimeBy(10.seconds)
        assertEquals(setOf(2L), backend.active())
        advanceTimeBy(6.seconds)
        assertEquals(setOf(3L), backend.active())

        advanceTimeBy(60.seconds)
        backend.stage(3, RecoveryStage.PassExhausted)
        runCurrent()
        assertEquals(setOf(3L), backend.active())
        // Keeping the last fallback is not announced
        assertEquals(
            listOf<TunnelEvent>(TunnelEvent.FailedOver(1, 2), TunnelEvent.FailedOver(2, 3)),
            backend.events,
        )
    }

    @Test
    fun networkChangeReturnsToMappedTunnel() = runTest {
        val backend = FakeBackend()
        val inputs = MutableStateFlow(snapshot())
        reconciler(backend, inputs)
        backend.stage(1, RecoveryStage.PassExhausted)
        runCurrent()
        assertEquals(setOf(2L), backend.active())

        inputs.value = snapshot(ssid = "work")
        runCurrent()
        assertEquals(setOf(1L), backend.active())
    }

    @Test
    fun disconnectAndBackKeepsFailures() = runTest {
        val backend = FakeBackend()
        val inputs = MutableStateFlow(snapshot())
        reconciler(backend, inputs)
        backend.stage(1, RecoveryStage.PassExhausted)
        runCurrent()

        inputs.value = snapshot().copy(network = AutoTunnelNetwork())
        runCurrent()
        inputs.value = snapshot()
        runCurrent()
        assertEquals(setOf(2L), backend.active())
    }

    @Test
    fun trialOnlyCountsTimeOnline() = runTest {
        val backend = FakeBackend()
        backend.unreachable += setOf(2, 3)
        val inputs = MutableStateFlow(snapshot())
        reconciler(backend, inputs)
        backend.stage(1, RecoveryStage.PassExhausted)
        runCurrent()
        assertEquals(setOf(2L), backend.active())

        // Internet drops on the same network for longer than the trial window
        advanceTimeBy(5.seconds)
        inputs.value = snapshot().copy(network = network("home").copy(hasUsableNetwork = false))
        runCurrent()
        advanceTimeBy(20.seconds)
        assertEquals(setOf(2L), backend.active())

        // Back online, the fallback gets its full window again
        inputs.value = snapshot()
        runCurrent()
        assertEquals(setOf(2L), backend.active())
        advanceTimeBy(14.seconds)
        assertEquals(setOf(2L), backend.active())
        advanceTimeBy(2.seconds)
        assertEquals(setOf(3L), backend.active())
    }

    @Test
    fun fallbackThatWontStartIsSkipped() = runTest {
        val backend = FakeBackend()
        backend.broken += 2
        val inputs = MutableStateFlow(snapshot())
        reconciler(backend, inputs)
        backend.stage(1, RecoveryStage.PassExhausted)
        runCurrent()
        assertEquals(setOf(3L), backend.active())
        // Announced once, for the fallback that started
        assertEquals(listOf<TunnelEvent>(TunnelEvent.FailedOver(1, 3)), backend.events)
    }

    @Test
    fun lastFallbackWontStartGoesBackToMappedTunnel() = runTest {
        val backend = FakeBackend()
        backend.broken += setOf(2, 3)
        val inputs = MutableStateFlow(snapshot())
        reconciler(backend, inputs)
        backend.stage(1, RecoveryStage.PassExhausted)
        runCurrent()
        assertEquals(setOf(1L), backend.active())
        assertEquals(emptyList(), backend.events)
    }

    private fun offline(action: UnreachableAction) =
        snapshot(action = action).let { it.copy(network = it.network.copy(isValidated = false)) }

    @Test
    fun stopRestartsWhenInternetComesBack() = runTest {
        val backend = FakeBackend()
        val inputs = MutableStateFlow(snapshot(action = UnreachableAction.Stop))
        reconciler(backend, inputs)
        backend.stage(1, RecoveryStage.PassExhausted)
        runCurrent()
        assertEquals(emptySet(), backend.active())

        // Outage on the same network: still stopped until internet is confirmed again
        inputs.value = offline(UnreachableAction.Stop)
        runCurrent()
        assertEquals(emptySet(), backend.active())

        inputs.value = snapshot(action = UnreachableAction.Stop)
        runCurrent()
        assertEquals(setOf(1L), backend.active())
    }

    @Test
    fun fallBackReturnsToMappedTunnelWhenInternetComesBack() = runTest {
        val backend = FakeBackend()
        val inputs = MutableStateFlow(snapshot())
        reconciler(backend, inputs)
        backend.stage(1, RecoveryStage.PassExhausted)
        runCurrent()
        assertEquals(setOf(2L), backend.active())

        inputs.value = offline(UnreachableAction.FallBack)
        runCurrent()
        assertEquals(setOf(2L), backend.active())

        inputs.value = snapshot()
        runCurrent()
        assertEquals(setOf(1L), backend.active())
    }

    @Test
    fun stopStopsUntilNetworkChanges() = runTest {
        val backend = FakeBackend()
        val inputs = MutableStateFlow(snapshot(action = UnreachableAction.Stop))
        reconciler(backend, inputs)

        backend.stage(1, RecoveryStage.PassExhausted)
        runCurrent()
        assertEquals(emptySet(), backend.active())

        inputs.value = snapshot(action = UnreachableAction.Stop, ssid = "work")
        runCurrent()
        assertEquals(setOf(1L), backend.active())
        // Starting again on the new network is not announced
        assertEquals(listOf<TunnelEvent>(TunnelEvent.StoppedUnreachable(1)), backend.events)
    }

    @Test
    fun keepRetryingNeverSwitches() = runTest {
        val backend = FakeBackend()
        val inputs = MutableStateFlow(snapshot(action = UnreachableAction.KeepRetrying))
        reconciler(backend, inputs)

        backend.stage(1, RecoveryStage.PassExhausted)
        runCurrent()
        assertEquals(setOf(1L), backend.active())
    }

    @Test
    fun userOverrideIsNeverAFailure() = runTest {
        val backend = FakeBackend()
        val inputs = MutableStateFlow(snapshot())
        val reconciler = reconciler(backend, inputs)

        reconciler.notifyUserOverride()
        backend.stage(1, RecoveryStage.PassExhausted)
        runCurrent()
        assertEquals(setOf(1L), backend.active())
    }
}
