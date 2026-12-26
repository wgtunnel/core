package com.wgtunnel.backend.autotunnel

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class AutoTunnelEngineFailoverTest {
    private val engine = AutoTunnelEngine()

    private val wifi =
        AutoTunnelNetwork(type = AutoTunnelNetworkType.WIFI, ssid = "home", hasUsableNetwork = true)

    private fun snapshot(
        owner: AutoTunnelTunnel,
        failed: Set<Long> = emptySet(),
        active: Set<Long> = emptySet(),
        killSwitch: Boolean = false,
    ) =
        AutoTunnelSnapshot(
            network = wifi,
            policy = AutoTunnelPolicy(isTunnelOnWifiEnabled = true),
            tunnels =
                listOf(
                    owner,
                    AutoTunnelTunnel(id = 2, name = "b"),
                    AutoTunnelTunnel(id = 3, name = "c"),
                ),
            activeTunnelIds = active,
            failedTunnelIds = failed,
            killSwitchEnabled = killSwitch,
        )

    private fun owner(
        action: UnreachableAction,
        fallbacks: List<Long> = listOf(2, 3),
    ) =
        AutoTunnelTunnel(
            id = 1,
            name = "a",
            isPrimaryTunnel = true,
            onUnreachable = action,
            fallbackTunnelIds = fallbacks,
        )

    @Test
    fun keepRetryingIgnoresFailures() {
        val decision =
            engine.evaluate(snapshot(owner(UnreachableAction.KeepRetrying), failed = setOf(1)))
        assertEquals(AutoTunnelDecision.Sync(start = setOf(1), stop = emptySet()), decision)
    }

    @Test
    fun fallBackStartsFirstUnfailedCandidateOnTrial() {
        val decision =
            engine.evaluate(
                snapshot(owner(UnreachableAction.FallBack), failed = setOf(1), active = setOf(1)),
            )
        assertEquals(
            AutoTunnelDecision.Sync(start = setOf(2), stop = setOf(1), trial = setOf(2)),
            decision,
        )
    }

    @Test
    fun fallBackKeepsLastCandidateWhenAllFailed() {
        val decision =
            engine.evaluate(
                snapshot(
                    owner(UnreachableAction.FallBack),
                    failed = setOf(1, 2, 3),
                    active = setOf(3),
                ),
            )
        assertEquals(AutoTunnelDecision.DoNothing, decision)
    }

    @Test
    fun fallBackSkipsUnknownAndDuplicateTunnels() {
        val candidates =
            engine.candidates(snapshot(owner(UnreachableAction.FallBack, listOf(9, 1, 3, 3))))
        assertEquals(listOf(1L, 3L), candidates?.ids)
    }

    @Test
    fun onlyFallBackHasFallbackCandidates() {
        val candidates = engine.candidates(snapshot(owner(UnreachableAction.Stop)))
        assertEquals(listOf(1L), candidates?.ids)
    }

    @Test
    fun stopStopsFailedTunnel() {
        val decision =
            engine.evaluate(
                snapshot(owner(UnreachableAction.Stop), failed = setOf(1), active = setOf(1)),
            )
        assertEquals(AutoTunnelDecision.Sync(start = emptySet(), stop = setOf(1)), decision)
    }

    @Test
    fun stopKeepsRetryingWithKillSwitch() {
        val decision =
            engine.evaluate(
                snapshot(
                    owner(UnreachableAction.Stop),
                    failed = setOf(1),
                    active = setOf(1),
                    killSwitch = true,
                ),
            )
        assertEquals(AutoTunnelDecision.DoNothing, decision)
    }

    @Test
    fun fallbackOffKeepsRetrying() {
        val state =
            snapshot(owner(UnreachableAction.FallBack), failed = setOf(1), active = setOf(1)).let {
                it.copy(policy = it.policy.copy(isFallbackEnabled = false))
            }
        assertEquals(AutoTunnelDecision.DoNothing, engine.evaluate(state))
        assertEquals(listOf(1L), engine.candidates(state)?.ids)
    }

    @Test
    fun noCandidatesWhenNothingIsMapped() {
        val trusted =
            snapshot(owner(UnreachableAction.FallBack)).let {
                it.copy(policy = it.policy.copy(trustedNetworkSsids = listOf("home")))
            }
        assertNull(engine.candidates(trusted))
    }
}
