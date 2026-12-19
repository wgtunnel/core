package com.wgtunnel.backend.state

import com.wgtunnel.backend.Tunnel
import com.wgtunnel.backend.model.BackendMode
import com.wgtunnel.backend.model.dns.BootstrapResolution
import com.wgtunnel.backend.model.dns.TunnelDnsConfig
import com.wgtunnel.parser.ActiveConfig
import com.wgtunnel.parser.Config

data class ActiveTunnel(
    val tunnel: Tunnel? = null,
    val mode: BackendMode? = null,
    val transportState: Tunnel.State = Tunnel.State.Down,
    val bootstrapState: BootstrapState = BootstrapState.None,
    val lastHealthChangeMs: Long = 0L,
    // How many times a HandshakeFailure healed within QUICK_RECOVERY_MS: WireGuard heard nothing
    // back for data it sent, yet the new handshake completed at once. Only goes up, so a flip too
    // quick for a state flow to deliver is still counted.
    val quickRecoveryCount: Long = 0L,
    val interfaceName: String? = null,
    val activeConfig: ActiveConfig? = null,
    /** A multihop entry device's live config and stats, polled with [activeConfig]. */
    val outerActiveConfig: ActiveConfig? = null,
    val uptime: Long? = null,
    val recoveryAttempts: Int = 0,
    val lastRecoveryAttemptMs: Long = 0L,
    val lastStatsAtMs: Long = 0L,
    val tunnelDnsConfig: TunnelDnsConfig? = null,
    val lastBootstrapResolution: BootstrapResolution? = null,
    val outerConfig: Config? = null,
    /** A single-hop VPN tunnel without an MTU, whose MTU follows the network's. */
    val followsNetworkMtu: Boolean = false,
) {
    fun getRuntimeTunnelDnsConfig(): TunnelDnsConfig? {
        return lastBootstrapResolution?.resolvedTunnelDnsConfig ?: tunnelDnsConfig
    }

    fun isTransportHealthy(): Boolean = transportState is Tunnel.State.Up.Healthy

    fun isHandshakeFailure(): Boolean = transportState is Tunnel.State.Up.HandshakeFailure

    // Start a failure recovery episode only after a real handshake failure.
    fun shouldArmFailureRecovery(hasUsableNetwork: Boolean): Boolean {
        if (!hasUsableNetwork) return false
        return isHandshakeFailure()
    }

    // Keep a failure-recovery episode alive until the tunnel is healthy again.
    fun shouldKeepFailureRecoveryEpisode(hasUsableNetwork: Boolean): Boolean {
        if (!hasUsableNetwork) return false
        return !isTransportHealthy()
    }
}
