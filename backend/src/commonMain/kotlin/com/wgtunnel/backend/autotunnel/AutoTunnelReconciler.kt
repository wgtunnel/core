package com.wgtunnel.backend.autotunnel

import co.touchlab.kermit.Logger
import com.wgtunnel.backend.state.BackendStatus
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeMark
import kotlin.time.TimeSource
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

interface TunnelActions {
    /**
     * Bounded, and reports failure by logging. Success is judged by the running set after start.
     */
    suspend fun start(id: Long)

    suspend fun stop(id: Long)
}

/** How the platform changes the running tunnels. */
interface AutoTunnelHost {
    /**
     * Runs [block] holding the same lock every user start/stop holds. Auto tunnel decides and acts
     * inside it, so nothing can change in between and any user action that ran first has already
     * flagged its override.
     */
    suspend fun <T> exclusively(block: suspend (TunnelActions) -> T): T
}

/**
 * Drives the running tunnels toward what [AutoTunnelEngine] wants, from live state.
 *
 * A single worker, triggers are conflated and never cancel work in flight. Each pass takes the
 * host's lock, reads the latest inputs and the live running set, acts, and repeats until the engine
 * has nothing left to do. Rapid network changes collapse into one pass against the newest state,
 * and the end state is always the engine's decision for the latest inputs.
 */
class AutoTunnelReconciler(
    private val scope: CoroutineScope,
    private val status: StateFlow<BackendStatus>,
    private val host: AutoTunnelHost,
    private val engine: AutoTunnelEngine = AutoTunnelEngine(),
    private val startupSettle: Duration = Duration.ZERO,
    private val noInternetGrace: Duration = 10.seconds,
    private val retryDelay: Duration = 400.milliseconds,
    private val revokeSettle: Duration = 1500.milliseconds,
    private val timeSource: TimeSource = TimeSource.Monotonic,
) {
    private val log = Logger.withTag("AutoTunnelReconciler")

    private enum class Pass {
        Settled,
        Progressed,
        Stalled,
    }

    private var job: Job? = null
    private var noInternetJob: Job? = null
    private var wifiStopJob: Job? = null
    private var revokeJob: Job? = null
    private val wake = MutableStateFlow(0)

    @Volatile private var latest: AutoTunnelSnapshot? = null
    @Volatile private var hasUserOverride = false
    // Between a VPN revoke and its decision, see notifyVpnRevoked
    @Volatile private var revokePending = false
    @Volatile private var otherVpnSeenSinceRevoke = false
    private var revokeNetworkKey: String? = null
    private var lastNetworkKey: String? = null
    // Last connected network, so dropping to no network and back to it keeps the user override
    private var lastConnectedKey: String? = null
    private var networkSince: TimeMark = timeSource.markNow()
    private var settled = false

    // Inputs we stopped retrying for. Our own failed starts pulse the running set, which would
    // otherwise re-trigger forever, so we wait for the inputs to change.
    private var gaveUpOn: AutoTunnelSnapshot? = null

    /** [inputs] is the network, policy and tunnels. */
    fun start(inputs: Flow<AutoTunnelSnapshot>) {
        stop()
        latest = null
        hasUserOverride = false
        lastNetworkKey = null
        lastConnectedKey = null
        settled = false
        gaveUpOn = null
        job = scope.launch {
            combine(
                    inputs.onEach {
                        latest = it
                        if (revokePending && it.otherVpnActive) otherVpnSeenSinceRevoke = true
                        updateFingerprint(it)
                    },
                    status.map { it.activeTunnels.keys }.distinctUntilChanged(),
                    wake,
                ) { _, _, _ ->
                }
                .conflate()
                .collect {
                    if (!settled) {
                        delay(startupSettle)
                        settled = true
                    }
                    converge()
                }
        }
    }

    fun stop() {
        job?.cancel()
        job = null
        cancelNoInternetStop()
        cancelWifiStopWait()
        cancelRevokeWait()
    }

    fun notifyUserOverride() {
        if (!hasUserOverride) {
            log.d { "User override on current network, pausing auto decisions" }
        }
        hasUserOverride = true
    }

    /**
     * The system VPN was taken from us, by another VPN app or by the user in system settings. Must
     * be called before our tunnels stop, as that stop would otherwise trigger a pass that takes the
     * VPN straight back.
     *
     * Passes wait [revokeSettle] so the other app's VPN can show up in the inputs, then if another
     * VPN was seen and our policy respects it, the engine holds off until it disconnects.
     * Otherwise, the revoke counts as a user override until the network changes.
     */
    fun notifyVpnRevoked() {
        revokePending = true
        otherVpnSeenSinceRevoke = latest?.otherVpnActive == true
        revokeJob?.cancel()
        revokeJob = scope.launch {
            revokeNetworkKey = lastConnectedKey
            delay(revokeSettle)
            host.exclusively { _ ->
                val respectOtherVpn = latest?.policy?.respectOtherVpn == true
                if (respectOtherVpn && otherVpnSeenSinceRevoke) {
                    log.i { "VPN taken by another app, holding off until it disconnects" }
                } else if (lastConnectedKey != revokeNetworkKey) {
                    log.d { "Network changed since the VPN revoke, nothing to pause" }
                } else {
                    log.i { "VPN revoked, pausing auto decisions until the network changes" }
                    hasUserOverride = true
                }
                revokePending = false
            }
            wake.update { it + 1 }
        }
    }

    // Each pass takes the lock on its own, so the back-off between passes never holds it
    private suspend fun converge() {
        var stalled = 0
        repeat(MAX_PASSES) {
            when (host.exclusively { actions -> pass(actions) }) {
                Pass.Settled -> return
                Pass.Progressed -> stalled = 0
                Pass.Stalled -> {
                    if (++stalled >= MAX_STALLED) {
                        log.w {
                            "No progress after $stalled attempts, waiting for inputs to change"
                        }
                        gaveUpOn = latest
                        return
                    }
                    delay(retryDelay)
                }
            }
        }
        log.w { "Did not settle after $MAX_PASSES passes" }
    }

    private suspend fun pass(actions: TunnelActions): Pass {
        val snapshot = latest ?: return Pass.Settled
        if (revokePending) return Pass.Settled
        if (hasUserOverride) return Pass.Settled
        if (gaveUpOn != null) {
            if (gaveUpOn == snapshot) return Pass.Settled
            gaveUpOn = null
        }

        val before = activeTunnelIds()
        return when (val decision = engine.evaluate(snapshot.copy(activeTunnelIds = before))) {
            AutoTunnelDecision.DoNothing -> Pass.Settled
            AutoTunnelDecision.StopAllDueToNoInternet -> {
                scheduleNoInternetStop()
                Pass.Settled
            }
            is AutoTunnelDecision.Sync -> {
                cancelNoInternetStop()
                val wait = wifiStopWait(snapshot, decision)
                if (wait > Duration.ZERO) {
                    scheduleWifiStop(wait, decision.stop)
                    return Pass.Settled
                }
                cancelWifiStopWait()
                log.i { "Reconciling active=$before start=${decision.start} stop=${decision.stop}" }
                apply(decision, actions)
                if (activeTunnelIds() != before) Pass.Progressed else Pass.Stalled
            }
        }
    }

    // Cancelling a start halfway leaves a half-built tunnel, so the actions of a pass always run to
    // completion. If the reconciler is stopped meanwhile, that takes effect once they finish.
    private suspend fun apply(decision: AutoTunnelDecision.Sync, actions: TunnelActions) =
        withContext(NonCancellable) {
            decision.stop.forEach { id -> attempt("stop tunnel $id") { actions.stop(id) } }
            decision.start.forEach { id -> attempt("start tunnel $id") { actions.start(id) } }
        }

    // A failed action is logged so the rest still run. A CancellationException from inside the
    // action, like a timeout, is a failure too, but cancellation of this coroutine is rethrown.
    private suspend inline fun attempt(action: String, block: () -> Unit) {
        try {
            block()
        } catch (e: CancellationException) {
            currentCoroutineContext().ensureActive()
            log.e(e) { "Failed to $action" }
        } catch (e: Throwable) {
            log.e(e) { "Failed to $action" }
        }
    }

    private fun activeTunnelIds(): Set<Long> =
        status.value.activeTunnels.keys.map { it.toLong() }.toSet()

    // Tracked as inputs arrive, not when a pass runs, so a network change clears the override when
    // it happens and an override set after it can't be cleared by a pass that was queued behind it
    private fun updateFingerprint(snapshot: AutoTunnelSnapshot) {
        val bssidAware =
            snapshot.policy.trustedNetworkBssids.isNotEmpty() ||
                snapshot.tunnels.any { it.tunnelBssids.isNotEmpty() }
        val key = snapshot.network.fingerprint(bssidAware)
        if (lastNetworkKey != key) {
            lastNetworkKey = key
            networkSince = timeSource.markNow()
            cancelWifiStopWait()
        }
        if (
            snapshot.network.type != AutoTunnelNetworkType.DISCONNECTED && lastConnectedKey != key
        ) {
            if (hasUserOverride) log.d { "Network changed, clearing user override" }
            hasUserOverride = false
            lastConnectedKey = key
        }
    }

    // Grace period so flaky networks and transitions don't drop the tunnel
    private fun scheduleNoInternetStop() {
        if (noInternetJob?.isActive == true) return
        noInternetJob = scope.launch {
            delay(noInternetGrace)
            host.exclusively { actions ->
                (val network, val policy) = latest ?: return@exclusively
                if (
                    hasUserOverride ||
                        network.hasUsableNetwork ||
                        !policy.isStopOnNoInternetEnabled
                ) {
                    log.d { "No internet grace expired, nothing to stop" }
                    return@exclusively
                }
                val running = activeTunnelIds()
                if (running.isEmpty()) return@exclusively
                log.w { "No internet grace expired, stopping tunnels $running" }
                withContext(NonCancellable) {
                    running.forEach { id -> attempt("stop tunnel $id") { actions.stop(id) } }
                }
            }
        }
    }

    // Stopping only for a Wi-Fi waits until it has stayed connected for the policy's delay, so a
    // Wi-Fi that keeps dropping, like one at the edge of its range, never takes the tunnel down.
    // Captive portals keep their own handling.
    private fun wifiStopWait(
        snapshot: AutoTunnelSnapshot,
        decision: AutoTunnelDecision.Sync,
    ): Duration {
        (val type, val captivePortal) = snapshot.network
        if (decision.start.isNotEmpty()) return Duration.ZERO
        if (type != AutoTunnelNetworkType.WIFI || captivePortal) {
            return Duration.ZERO
        }
        return snapshot.policy.wifiStopDelay - networkSince.elapsedNow()
    }

    private fun scheduleWifiStop(wait: Duration, stop: Set<Long>) {
        if (wifiStopJob?.isActive == true) return
        log.i { "Waiting $wait for Wi-Fi to stay connected before stopping $stop" }
        wifiStopJob = scope.launch {
            delay(wait)
            wake.update { it + 1 }
        }
    }

    private fun cancelWifiStopWait() {
        wifiStopJob?.cancel()
        wifiStopJob = null
    }

    private fun cancelRevokeWait() {
        revokeJob?.cancel()
        revokeJob = null
        revokePending = false
    }

    private fun cancelNoInternetStop() {
        noInternetJob?.cancel()
        noInternetJob = null
    }

    private companion object {
        const val MAX_PASSES = 8
        const val MAX_STALLED = 3
    }
}
