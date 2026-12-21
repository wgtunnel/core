package com.wgtunnel.backend.autotunnel

import co.touchlab.kermit.Logger
import com.wgtunnel.backend.autotunnel.WildcardMatcher.matchesWildcardList
import com.wgtunnel.backend.autotunnel.WildcardMatcher.toWildcardRegex

class AutoTunnelEngine {
    private val log = Logger.withTag("AutoTunnelEngine")

    fun evaluate(state: AutoTunnelSnapshot): AutoTunnelDecision {
        return when (val decision = decide(state)) {
            is InternalDecision.Sync -> {
                if (decision.start.isEmpty() && decision.stop.isEmpty()) {
                    AutoTunnelDecision.DoNothing
                } else {
                    AutoTunnelDecision.Sync(
                        start = decision.start,
                        stop = decision.stop,
                        trial = decision.trial,
                    )
                }
            }
            InternalDecision.None -> AutoTunnelDecision.DoNothing
            InternalDecision.StopDueToNoInternet -> AutoTunnelDecision.StopAllDueToNoInternet
        }
    }

    private fun decide(state: AutoTunnelSnapshot): InternalDecision {
        (val type, val hasUsableNetwork, val captivePortal) = state.network
        (val isStopOnNoInternetEnabled, val disableTunnelOnCaptivePortal, val respectOtherVpn) =
            state.policy
        val activeTunnelIds = state.activeTunnelIds

        val isOnCaptivePortalWifi = type == AutoTunnelNetworkType.WIFI && captivePortal

        if (isOnCaptivePortalWifi && disableTunnelOnCaptivePortal) {
            return if (activeTunnelIds.isNotEmpty()) {
                InternalDecision.Sync(
                    start = emptySet(),
                    stop = activeTunnelIds,
                    trial = emptySet(),
                )
            } else {
                InternalDecision.None
            }
        }

        if (!hasUsableNetwork) {
            return if (isStopOnNoInternetEnabled) {
                InternalDecision.StopDueToNoInternet
            } else {
                InternalDecision.None
            }
        }

        val mapped = resolveMappedTunnel(state)
        val candidates = mapped?.let { candidatesFor(it.tunnel, state) }
        val desired = candidates?.let { pick(it, state) }
        val desiredTunnels = setOfNotNull(desired)
        var toStart = desiredTunnels - activeTunnelIds
        val toStop = activeTunnelIds - desiredTunnels

        if (toStart.isNotEmpty() && respectOtherVpn && state.otherVpnActive) {
            log.i { "Another VPN is connected, holding off starting $toStart" }
            toStart = emptySet()
        }

        if (toStart.isEmpty() && toStop.isEmpty()) {
            return InternalDecision.None
        }

        if (mapped != null) {
            (val id, val name) = mapped.tunnel
            when {
                desired == null ->
                    log.i {
                        "Tunnel $name unreachable here, stopping until the network changes"
                    }
                desired != id ->
                    log.i {
                        "Tunnel $name unreachable here, falling back to tunnel $desired"
                    }
                toStart.isNotEmpty() -> log.i { "Starting tunnel $name for ${mapped.reason}" }
            }
        }

        val trial =
            if (candidates != null && desired != candidates.owner.id) toStart else emptySet()
        return InternalDecision.Sync(start = toStart, stop = toStop, trial = trial)
    }

    /**
     * The tunnel mapped to the current network and its fallbacks, or null when auto tunnel wants no
     * tunnel here. Ignores whether the network is usable.
     */
    fun candidates(state: AutoTunnelSnapshot): AutoTunnelCandidates? =
        resolveMappedTunnel(state)?.let { candidatesFor(it.tunnel, state) }

    private fun candidatesFor(
        mapped: AutoTunnelTunnel,
        state: AutoTunnelSnapshot,
    ): AutoTunnelCandidates {
        val owner =
            if (state.policy.isFallbackEnabled) mapped
            else mapped.copy(onUnreachable = UnreachableAction.KeepRetrying)
        return AutoTunnelCandidates(
            owner = owner,
            ids =
                if (owner.onUnreachable == UnreachableAction.FallBack) {
                    val known = state.tunnels.map { it.id }.toSet()
                    (listOf(owner.id) + owner.fallbackTunnelIds.filter { it in known }).distinct()
                } else {
                    listOf(owner.id)
                },
        )
    }

    // The first candidate that hasn't failed here. When all have failed, the last one is kept so
    // recovery keeps trying it, or the mapped tunnel if the last one won't start.
    private fun pick(candidates: AutoTunnelCandidates, state: AutoTunnelSnapshot): Long? {
        (val id, val onUnreachable) = candidates.owner
        val failed = state.failedTunnelIds
        return when (onUnreachable) {
            UnreachableAction.KeepRetrying -> id
            UnreachableAction.Stop -> id.takeUnless { it in failed && !state.killSwitchEnabled }
            UnreachableAction.FallBack ->
                candidates.ids.firstOrNull { it !in failed }
                    ?: candidates.ids.last().takeUnless { it in state.brokenTunnelIds }
                    ?: id
        }
    }

    private class Mapped(val tunnel: AutoTunnelTunnel, val reason: String)

    private fun resolveMappedTunnel(state: AutoTunnelSnapshot): Mapped? {
        val network = state.network
        (
            val isTunnelOnWifiEnabled,
            val isTunnelOnEthernetEnabled,
            val isTunnelOnMobileDataEnabled) =
            state.policy

        return when (network.type) {
            AutoTunnelNetworkType.ETHERNET if isTunnelOnEthernetEnabled ->
                state.tunnels.firstOrNull { it.isEthernetTunnel }?.let { Mapped(it, "ethernet") }
                    ?: defaultTunnel(state)

            AutoTunnelNetworkType.CELLULAR if isTunnelOnMobileDataEnabled ->
                state.tunnels
                    .firstOrNull { it.isMobileDataTunnel }
                    ?.let { Mapped(it, "mobile data") } ?: defaultTunnel(state)

            AutoTunnelNetworkType.WIFI if isTunnelOnWifiEnabled && !isWifiTrusted(state) ->
                findPreferredWifiTunnel(state)

            else -> null
        }
    }

    private fun findPreferredWifiTunnel(state: AutoTunnelSnapshot): Mapped? {
        (val ssid, val bssid) = state.network
        val wildcardsEnabled = state.policy.isWildcardsEnabled

        state.tunnels
            .firstOrNull { tunnel -> tunnel.tunnelBssids.contains(bssid) }
            ?.let {
                return Mapped(it, "exact BSSID match")
            }

        state.tunnels
            .firstOrNull { tunnel -> tunnel.tunnelNetworks.contains(ssid) }
            ?.let {
                return Mapped(it, "exact SSID match")
            }

        if (wildcardsEnabled) {
            findBestWildcardMatchStartTunnel(
                    tunnels = state.tunnels,
                    value = bssid,
                    getPatterns = { it.tunnelBssids },
                )
                ?.let {
                    return Mapped(it, "BSSID wildcard match")
                }

            findBestWildcardMatchStartTunnel(
                    tunnels = state.tunnels,
                    value = ssid,
                    getPatterns = { it.tunnelNetworks },
                )
                ?.let {
                    return Mapped(it, "SSID wildcard match")
                }
        }

        return defaultTunnel(state)
    }

    private fun findBestWildcardMatchStartTunnel(
        tunnels: List<AutoTunnelTunnel>,
        value: String,
        getPatterns: (AutoTunnelTunnel) -> List<String>,
    ): AutoTunnelTunnel? {
        return tunnels
            .mapNotNull { tunnel ->
                val patterns = getPatterns(tunnel)
                if (!patterns.matchesWildcardList(value)) {
                    return@mapNotNull null
                }
                val longestMatchingPatternLength =
                    patterns
                        .filter { pattern ->
                            if (pattern.startsWith("!")) return@filter false
                            pattern.toWildcardRegex().matches(value)
                        }
                        .maxOfOrNull { it.length } ?: 0
                tunnel to longestMatchingPatternLength
            }
            .maxByOrNull { it.second }
            ?.first
    }

    private fun isWifiTrusted(state: AutoTunnelSnapshot): Boolean {
        (val ssid, val bssid) = state.network
        (val isWildcardsEnabled, val trustedNetworkSsids, val trustedNetworkBssids) = state.policy
        val ssidTrusted =
            matchesTrusted(
                value = ssid,
                trustedList = trustedNetworkSsids,
                wildcardsEnabled = isWildcardsEnabled,
            )
        val bssidTrusted =
            matchesTrusted(
                value = bssid,
                trustedList = trustedNetworkBssids,
                wildcardsEnabled = isWildcardsEnabled,
            )
        return ssidTrusted || bssidTrusted
    }

    private fun matchesTrusted(
        value: String,
        trustedList: List<String>,
        wildcardsEnabled: Boolean,
    ): Boolean {
        if (trustedList.contains(value)) return true
        if (wildcardsEnabled && trustedList.matchesWildcardList(value)) return true
        return false
    }

    private fun defaultTunnel(state: AutoTunnelSnapshot): Mapped? {
        state.tunnels
            .firstOrNull { it.isPrimaryTunnel }
            ?.let {
                return Mapped(it, "the default tunnel")
            }
        return state.tunnels.firstOrNull()?.let { Mapped(it, "the first tunnel") }
    }

    private sealed interface InternalDecision {
        data class Sync(val start: Set<Long>, val stop: Set<Long>, val trial: Set<Long>) :
            InternalDecision

        data object None : InternalDecision

        data object StopDueToNoInternet : InternalDecision
    }
}
