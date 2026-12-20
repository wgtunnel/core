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
                    AutoTunnelDecision.Sync(start = decision.start, stop = decision.stop)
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
                InternalDecision.Sync(start = emptySet(), stop = activeTunnelIds)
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

        val desiredTunnels = resolveDesiredTunnels(state).map { it.id }.toSet()
        var toStart = desiredTunnels - activeTunnelIds
        val toStop = activeTunnelIds - desiredTunnels

        if (toStart.isNotEmpty() && respectOtherVpn && state.otherVpnActive) {
            log.i { "Another VPN is connected, holding off starting $toStart" }
            toStart = emptySet()
        }

        if (toStart.isEmpty() && toStop.isEmpty()) {
            return InternalDecision.None
        }

        return InternalDecision.Sync(start = toStart, stop = toStop)
    }

    private fun resolveDesiredTunnels(state: AutoTunnelSnapshot): List<AutoTunnelTunnel> {
        val network = state.network
        (
            val isTunnelOnWifiEnabled,
            val isTunnelOnEthernetEnabled,
            val isTunnelOnMobileDataEnabled) =
            state.policy

        return when (network.type) {
            AutoTunnelNetworkType.ETHERNET if isTunnelOnEthernetEnabled ->
                listOfNotNull(
                    state.tunnels.firstOrNull { it.isEthernetTunnel } ?: defaultTunnel(state),
                )

            AutoTunnelNetworkType.CELLULAR if isTunnelOnMobileDataEnabled ->
                listOfNotNull(
                    state.tunnels.firstOrNull { it.isMobileDataTunnel } ?: defaultTunnel(state),
                )

            AutoTunnelNetworkType.WIFI if isTunnelOnWifiEnabled && !isWifiTrusted(state) ->
                findPreferredWifiTunnel(state)

            else -> emptyList()
        }
    }

    private fun findPreferredWifiTunnel(state: AutoTunnelSnapshot): List<AutoTunnelTunnel> {
        (val ssid, val bssid) = state.network
        val wildcardsEnabled = state.policy.isWildcardsEnabled

        val exactBssidMatches =
            state.tunnels.filter { tunnel -> tunnel.tunnelBssids.contains(bssid) }
        if (exactBssidMatches.isNotEmpty()) {
            val firstMatch = exactBssidMatches.first()
            log.i { "Starting tunnel ${firstMatch.name} for exact BSSID match" }
            return listOf(firstMatch)
        }

        val exactSsidMatches =
            state.tunnels.filter { tunnel -> tunnel.tunnelNetworks.contains(ssid) }
        if (exactSsidMatches.isNotEmpty()) {
            val firstMatch = exactSsidMatches.first()
            log.i { "Starting tunnel ${firstMatch.name} for exact SSID match" }
            return listOf(firstMatch)
        }

        if (wildcardsEnabled) {
            val bestBssidMatch =
                findBestWildcardMatchStartTunnel(
                    tunnels = state.tunnels,
                    value = bssid,
                    getPatterns = { it.tunnelBssids },
                )
            if (bestBssidMatch != null) {
                log.i { "Starting tunnel ${bestBssidMatch.name} for BSSID wildcard match" }
                return listOf(bestBssidMatch)
            }
        }

        if (wildcardsEnabled) {
            val bestSsidMatch =
                findBestWildcardMatchStartTunnel(
                    tunnels = state.tunnels,
                    value = ssid,
                    getPatterns = { it.tunnelNetworks },
                )
            if (bestSsidMatch != null) {
                log.i { "Starting tunnel ${bestSsidMatch.name} for SSID wildcard match" }
                return listOf(bestSsidMatch)
            }
        }

        log.i { "No preferred tunnel match, starting the default or first tunnel" }
        return listOfNotNull(defaultTunnel(state))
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

    private fun defaultTunnel(state: AutoTunnelSnapshot): AutoTunnelTunnel? {
        return state.tunnels.firstOrNull { it.isPrimaryTunnel } ?: state.tunnels.firstOrNull()
    }

    private sealed interface InternalDecision {
        data class Sync(val start: Set<Long>, val stop: Set<Long>) : InternalDecision

        data object None : InternalDecision

        data object StopDueToNoInternet : InternalDecision
    }
}
