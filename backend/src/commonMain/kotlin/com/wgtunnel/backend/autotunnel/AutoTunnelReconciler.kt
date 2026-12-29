package com.wgtunnel.backend.autotunnel

import co.touchlab.kermit.Logger
import com.wgtunnel.backend.event.TunnelEvent
import com.wgtunnel.backend.features.TunnelRecovery
import com.wgtunnel.backend.state.ActiveTunnel
import com.wgtunnel.backend.state.BackendStatus
import com.wgtunnel.backend.state.RecoveryStage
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

    /**
     * Tells the app what failover did, [TunnelEvent.FailedOver] or
     * [TunnelEvent.StoppedUnreachable]. Called outside [exclusively], so a slow app can't hold up
     * tunnel changes.
     */
    suspend fun emit(event: TunnelEvent) {}
}

/**
 * Drives the running tunnels toward what [AutoTunnelEngine] wants, from live state.
 *
 * A single worker, triggers are conflated and never cancel work in flight. Each pass takes the
 * host's lock, reads the latest inputs and the live running set, acts, and repeats until the engine
 * has nothing left to do. Rapid network changes collapse into one pass against the newest state,
 * and the end state is always the engine's decision for the latest inputs.
 *
 * For failover, a tunnel whose recovery reaches the stage its owner's settings ask for, or a
 * fallback that doesn't handshake within [trialWindow] or won't start, counts as failed until the
 * network changes or its internet comes back, and the engine moves on to the next candidate.
 * Nothing counts as failed while the user overrides, a VPN revoke is pending, or the network is
 * unusable.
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
    // A fallback gets as long to handshake as a recovery bounce does
    private val trialWindow: Duration = TunnelRecovery.BOUNCE_CHECK_WINDOW,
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
    private var overrideGraceJob: Job? = null
    private var revokeJob: Job? = null
    private var trialJob: Job? = null
    private val wake = MutableStateFlow(0)

    @Volatile private var latest: AutoTunnelSnapshot? = null
    @Volatile private var hasUserOverride = false
    // Between a VPN revoke and its decision, see notifyVpnRevoked
    @Volatile private var revokePending = false
    @Volatile private var otherVpnSeenSinceRevoke = false
    private var revokeNetworkKey: String? = null
    private var lastNetworkKey: String? = null
    // Last connected network, so dropping to no network and back to it keeps the user override
    @Volatile private var lastConnectedKey: String? = null
    // The network the user override was set on, see updateFingerprint
    @Volatile private var overrideKey: String? = null

    /**
     * Tunnels found unreachable on [networkKey], and fallbacks on trial with when they started.
     * Ignored once the connected network changes, so a pass racing a network change can't carry
     * them over.
     */
    private data class Failover(
        val networkKey: String?,
        val failed: Set<Long> = emptySet(),
        val trials: Map<Long, TimeMark> = emptyMap(),
        // Fallbacks that failed to start, also in failed
        val broken: Set<Long> = emptySet(),
        // Bumped when internet comes back on the same network, which also clears these
        val regain: Int = 0,
        // The failed tunnel left behind, announced once a replacement is actually running
        val leaving: Long? = null,
    )

    @Volatile private var failover = Failover(networkKey = null)
    // Set by a pass, sent once the pass has released the lock
    @Volatile private var announcement: TunnelEvent? = null
    private var networkSince: TimeMark = timeSource.markNow()
    // When the network last became usable. A trial only counts time online, so a fallback that
    // started before a drop gets its full window once the network is back.
    @Volatile private var usableSince: TimeMark = timeSource.markNow()
    private var wasUsable = false
    // Internet coming back on the same network, like a home ISP outage ending
    @Volatile private var regainEpoch = 0
    private var wasValidated = false
    private var validatedKey: String? = null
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
        overrideKey = null
        wasUsable = false
        wasValidated = false
        validatedKey = null
        settled = false
        gaveUpOn = null
        failover = Failover(networkKey = null)
        job = scope.launch {
            combine(
                    inputs.onEach {
                        latest = it
                        if (revokePending && it.otherVpnActive) otherVpnSeenSinceRevoke = true
                        updateFingerprint(it)
                    },
                    status.map { it.failoverKey() }.distinctUntilChanged(),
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
        cancelOverrideGrace()
        cancelRevokeWait()
        trialJob?.cancel()
        trialJob = null
    }

    fun notifyUserOverride() {
        if (!hasUserOverride) {
            log.d { "User override on current network, pausing auto decisions" }
        }
        hasUserOverride = true
        overrideKey = lastConnectedKey
        // An override set during a grace belongs to the new network
        cancelOverrideGrace()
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
                    overrideKey = lastConnectedKey
                    cancelOverrideGrace()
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
            val result = host.exclusively { actions -> pass(actions) }
            announcement?.let { event ->
                announcement = null
                attempt("announce $event") { host.emit(event) }
            }
            when (result) {
                Pass.Settled -> return
                Pass.Progressed -> stalled = 0
                Pass.Stalled -> {
                    if (++stalled >= MAX_STALLED) {
                        log.w {
                            "No progress after $stalled attempts, waiting for inputs to change"
                        }
                        gaveUpOn =
                            latest?.copy(
                                failedTunnelIds = currentFailover().failed,
                                brokenTunnelIds = currentFailover().broken,
                                killSwitchEnabled = status.value.killSwitch.enabled,
                            )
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

        val status = status.value
        val state =
            snapshot.copy(
                failedTunnelIds = markFailures(snapshot, status),
                brokenTunnelIds = currentFailover().broken,
                killSwitchEnabled = status.killSwitch.enabled,
            )
        if (gaveUpOn != null) {
            if (gaveUpOn == state) return Pass.Settled
            gaveUpOn = null
        }

        val before = activeTunnelIds()
        return when (val decision = engine.evaluate(state.copy(activeTunnelIds = before))) {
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
                // A fallback that won't start likely has a broken config, so move on right away
                val notStarted = decision.trial - activeTunnelIds()
                if (notStarted.isNotEmpty()) markBroken(notStarted)
                announce(decision, state.failedTunnelIds)
                startTrials(decision.trial)
                if (activeTunnelIds() != before || notStarted.isNotEmpty()) Pass.Progressed
                else Pass.Stalled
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

    private fun currentFailover(): Failover =
        failover.takeIf { it.networkKey == lastConnectedKey && it.regain == regainEpoch }
            ?: Failover(lastConnectedKey, regain = regainEpoch)

    /**
     * Tells the app when a pass leaves a failed tunnel. A switch is announced once its replacement
     * runs, so fallbacks that won't start are skipped over, and going back to the tunnel itself is
     * not announced.
     */
    private fun announce(decision: AutoTunnelDecision.Sync, failed: Set<Long>) {
        val current = currentFailover()
        val from = current.leaving ?: decision.stop.firstOrNull { it in failed } ?: return
        val running = activeTunnelIds()
        val to = decision.start.firstOrNull { it in running }
        val event =
            when {
                to == from -> null
                to != null -> TunnelEvent.FailedOver(from.backendId(), to.backendId())
                decision.start.isEmpty() && running.isEmpty() ->
                    TunnelEvent.StoppedUnreachable(from.backendId())
                else -> {
                    // Nothing started yet, the next pass tries the next fallback
                    failover = current.copy(leaving = from)
                    return
                }
            }
        failover = current.copy(leaving = null)
        announcement = event
    }

    private fun markBroken(ids: Set<Long>) {
        log.w { "Tunnel(s) $ids failed to start, counting as unreachable here" }
        val current = currentFailover()
        failover =
            current.copy(
                failed = current.failed + ids,
                broken = current.broken + ids,
                trials = current.trials - ids,
            )
    }

    /**
     * Adds the candidates that failed since the last pass to the failed set, and returns it. Only
     * the candidates of the tunnel mapped here count, judged by that tunnel's settings.
     */
    private fun markFailures(snapshot: AutoTunnelSnapshot, status: BackendStatus): Set<Long> {
        var current = currentFailover()
        val candidates = engine.candidates(snapshot)
        if (candidates != null && snapshot.network.hasUsableNetwork) {
            (val onUnreachable, val failoverTiming) = candidates.owner
            val needed =
                when (failoverTiming) {
                    FailoverTiming.RightAway -> RecoveryStage.TimerElapsed
                    FailoverTiming.AfterRecovery -> RecoveryStage.PassExhausted
                }
            val acts =
                when (onUnreachable) {
                    UnreachableAction.KeepRetrying -> false
                    UnreachableAction.Stop -> !status.killSwitch.enabled
                    UnreachableAction.FallBack -> true
                }
            for (id in candidates.ids) {
                val tunnel = status.activeTunnels[id.backendId()] ?: continue
                if (id in current.failed) continue
                val trialStart = current.trials[id]
                if (trialStart != null && tunnel.isTransportHealthy()) {
                    current = current.copy(trials = current.trials - id)
                }
                if (!acts) continue
                val reason = failureReason(tunnel, needed, current.trials[id]) ?: continue
                log.w { "Tunnel $id unreachable here: $reason" }
                current = current.copy(failed = current.failed + id, trials = current.trials - id)
            }
        }
        failover = current
        return current.failed
    }

    private fun failureReason(
        tunnel: ActiveTunnel,
        needed: RecoveryStage,
        trialStart: TimeMark?,
    ): String? =
        when {
            // The stage resets just after health returns, so a healthy tunnel isn't judged on it
            !tunnel.isTransportHealthy() && tunnel.recoveryStage >= needed ->
                "recovery stage ${tunnel.recoveryStage}"
            trialStart != null &&
                minOf(trialStart.elapsedNow(), usableSince.elapsedNow()) >= trialWindow ->
                "no handshake within $trialWindow"
            else -> null
        }

    // A started fallback gets a short trial, then a pass checks whether it handshook
    private fun startTrials(ids: Set<Long>) {
        val started = ids intersect activeTunnelIds()
        if (started.isEmpty()) return
        val current = currentFailover()
        val now = timeSource.markNow()
        failover = current.copy(trials = current.trials + started.associateWith { now })
        scheduleTrialCheck()
    }

    // Runs a pass once a trial's window is up
    private fun scheduleTrialCheck() {
        trialJob?.cancel()
        trialJob = scope.launch {
            delay(trialWindow)
            wake.update { it + 1 }
        }
    }

    private fun activeTunnelIds(): Set<Long> =
        status.value.activeTunnels.keys.map { it.toLong() }.toSet()

    // Auto tunnel settings use Long ids and the backend Int ones. Both come from the app's
    // database, so the conversion is exact.
    private fun Long.backendId(): Int = toInt()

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
            updateOverride(key, snapshot.policy.wifiStopDelay)
            if (failover.failed.isNotEmpty()) {
                log.i { "Network changed, clearing unreachable tunnels ${failover.failed}" }
            }
            lastConnectedKey = key
        }
        val usable = snapshot.network.hasUsableNetwork
        if (usable && !wasUsable) {
            usableSince = timeSource.markNow()
            if (failover.trials.isNotEmpty()) scheduleTrialCheck()
        }
        wasUsable = usable
        if (snapshot.network.type != AutoTunnelNetworkType.DISCONNECTED) {
            val validated = snapshot.network.isValidated
            if (validated && !wasValidated && validatedKey == key) {
                if (failover.failed.isNotEmpty()) {
                    log.i {
                        "Internet back on this network, clearing unreachable tunnels ${failover.failed}"
                    }
                }
                regainEpoch++
            }
            wasValidated = validated
            validatedKey = key
        }
    }

    // A user override ends when the network changes, but only once the new network has lasted the
    // policy's Wi-Fi stop delay. A Wi-Fi that drops for a moment keeps the user's choice.
    // Coming back to the override's network ends the wait.
    // The wait only applies while a tunnel is running, so an override that stopped the tunnels
    // ends right away.
    private fun updateOverride(key: String, grace: Duration) {
        if (!hasUserOverride) return
        if (key == overrideKey) {
            if (overrideGraceJob?.isActive == true) {
                log.d { "Back on the user override's network, keeping it" }
            }
            cancelOverrideGrace()
            return
        }
        if (grace <= Duration.ZERO || activeTunnelIds().isEmpty()) {
            log.d { "Network changed, clearing user override" }
            hasUserOverride = false
            return
        }
        if (overrideGraceJob?.isActive == true) return
        log.d { "Network changed, keeping user override for $grace" }
        overrideGraceJob = scope.launch {
            delay(grace)
            host.exclusively { _ ->
                if (hasUserOverride && lastConnectedKey != overrideKey) {
                    log.d { "Network changed $grace ago, clearing user override" }
                    hasUserOverride = false
                }
            }
            wake.update { it + 1 }
        }
    }

    private fun cancelOverrideGrace() {
        overrideGraceJob?.cancel()
        overrideGraceJob = null
    }

    // Grace period so flaky networks and transitions don't drop the tunnel
    private fun scheduleNoInternetStop() {
        if (noInternetJob?.isActive == true) return
        noInternetJob = scope.launch {
            delay(noInternetGrace)
            host.exclusively { actions ->
                (val network, val policy) = latest ?: return@exclusively
                if (
                    hasUserOverride || network.hasUsableNetwork || !policy.isStopOnNoInternetEnabled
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
        // What passes react to, like the running tunnels, their failure stages and handshakes, and
        // the
        // kill switch, which turns Stop into Keep retrying
        fun BackendStatus.failoverKey(): Any =
            activeTunnels.mapValues { [_, tunnel] ->
                tunnel.recoveryStage to tunnel.isTransportHealthy()
            } to killSwitch.enabled

        const val MAX_PASSES = 8
        const val MAX_STALLED = 3
    }
}
