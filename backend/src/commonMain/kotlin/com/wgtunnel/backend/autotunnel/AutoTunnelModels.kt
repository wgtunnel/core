package com.wgtunnel.backend.autotunnel

import kotlin.time.Duration

enum class AutoTunnelNetworkType {
    WIFI,
    ETHERNET,
    CELLULAR,
    DISCONNECTED,
}

data class AutoTunnelNetwork(
    val type: AutoTunnelNetworkType = AutoTunnelNetworkType.DISCONNECTED,
    val ssid: String = "",
    val bssid: String = "",
    val hasUsableNetwork: Boolean = false,
    val captivePortal: Boolean = false,
    // Whether the platform confirmed internet on the network. Always true where it can't tell.
    // Kept out of the fingerprint, as internet coming back is not a network change.
    val isValidated: Boolean = true,
) {
    fun fingerprint(bssidAware: Boolean): String {
        return when (type) {
            AutoTunnelNetworkType.WIFI -> if (bssidAware) "wifi:$ssid:$bssid" else "wifi:$ssid"
            AutoTunnelNetworkType.ETHERNET -> "ethernet"
            AutoTunnelNetworkType.CELLULAR -> "cellular"
            AutoTunnelNetworkType.DISCONNECTED -> "none"
        }
    }
}

data class AutoTunnelPolicy(
    val isTunnelOnWifiEnabled: Boolean = false,
    val isTunnelOnEthernetEnabled: Boolean = false,
    val isTunnelOnMobileDataEnabled: Boolean = false,
    val isWildcardsEnabled: Boolean = false,
    val isStopOnNoInternetEnabled: Boolean = false,
    val disableTunnelOnCaptivePortal: Boolean = false,
    val trustedNetworkSsids: List<String> = emptyList(),
    val trustedNetworkBssids: List<String> = emptyList(),
    // How long a Wi-Fi must stay connected before auto tunnel stops tunnels for it
    val wifiStopDelay: Duration = Duration.ZERO,
    // Hold off starting tunnels while another app's VPN is connected, and start once it disconnects
    val respectOtherVpn: Boolean = false,
    // Follow each tunnel's UnreachableAction. Off, the tunnel keeps retrying
    val isFallbackEnabled: Boolean = true,
)

/** What auto tunnel does when a tunnel's server is unreachable on the current network. */
enum class UnreachableAction {
    /** Keep the tunnel up and let recovery keep trying. */
    KeepRetrying,
    /** Switch to the tunnel's fallbacks, in order. */
    FallBack,
    /**
     * Stop the tunnel until the network changes. Acts as [KeepRetrying] with the kill switch on.
     */
    Stop,
}

/** When an unreachable tunnel counts as failed, see [com.wgtunnel.backend.state.RecoveryStage]. */
enum class FailoverTiming {
    /** After recovery has tried each of its options once. */
    AfterRecovery,
    /** Once the tunnel has been failing for its recovery timer. */
    RightAway,
}

data class AutoTunnelTunnel(
    val id: Long,
    val name: String,
    val isPrimaryTunnel: Boolean = false,
    val isEthernetTunnel: Boolean = false,
    val isMobileDataTunnel: Boolean = false,
    val tunnelNetworks: List<String> = emptyList(),
    val tunnelBssids: List<String> = emptyList(),
    val onUnreachable: UnreachableAction = UnreachableAction.KeepRetrying,
    val failoverTiming: FailoverTiming = FailoverTiming.AfterRecovery,
    /**
     * Tunnels to fall back to, in order, for [UnreachableAction.FallBack]. The platform resolves a
     * chosen group into its tunnels here.
     */
    val fallbackTunnelIds: List<Long> = emptyList(),
)

data class AutoTunnelSnapshot(
    val network: AutoTunnelNetwork = AutoTunnelNetwork(),
    val policy: AutoTunnelPolicy = AutoTunnelPolicy(),
    val tunnels: List<AutoTunnelTunnel> = emptyList(),
    val activeTunnelIds: Set<Long> = emptySet(),
    // Another app holds the system VPN. Kept out of the network fingerprint, so it never clears a
    // user override
    val otherVpnActive: Boolean = false,
    /** Filled by the reconciler for tunnels found unreachable on the current network. */
    val failedTunnelIds: Set<Long> = emptySet(),
    /**
     * Filled by the reconciler for fallbacks that failed to start here. Also in [failedTunnelIds].
     */
    val brokenTunnelIds: Set<Long> = emptySet(),
    /** Filled by the reconciler from the backend status. */
    val killSwitchEnabled: Boolean = false,
)

/**
 * The tunnel auto tunnel maps to the current network, and the tunnels it can fall back to. The
 * owner settings decide when any of them counts as failed.
 */
data class AutoTunnelCandidates(val owner: AutoTunnelTunnel, val ids: List<Long>)

sealed interface AutoTunnelDecision {
    /** [trial] holds the started fallbacks, which must handshake soon or count as failed. */
    data class Sync(
        val start: Set<Long>,
        val stop: Set<Long>,
        val trial: Set<Long> = emptySet(),
    ) : AutoTunnelDecision

    data object DoNothing : AutoTunnelDecision

    data object StopAllDueToNoInternet : AutoTunnelDecision
}
