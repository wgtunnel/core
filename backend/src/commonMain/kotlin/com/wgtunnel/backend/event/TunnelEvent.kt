package com.wgtunnel.backend.event

import com.wgtunnel.backend.util.PublicKey

sealed interface TunnelEvent {
    data class DynamicDnsUpdate(val tunnelId: Int, val changedPeers: List<PublicKey>) : TunnelEvent

    data class FallbackToIpv4(val tunnelId: Int) : TunnelEvent

    data class RecoveredToIpv6(val tunnelId: Int) : TunnelEvent

    data class NoRootShellAccess(val tunnelId: Int) : TunnelEvent

    data class SeamlessRecoveryAttempted(val tunnelId: Int) : TunnelEvent

    /** Auto tunnel left [fromTunnelId], unreachable on this network, for [toTunnelId]. */
    data class FailedOver(val fromTunnelId: Int, val toTunnelId: Int) : TunnelEvent

    /** Auto tunnel stopped [tunnelId], unreachable on this network, as its settings ask. */
    data class StoppedUnreachable(val tunnelId: Int) : TunnelEvent

    /** A start failed after start() returned, as the engine starts once bootstrap completes. */
    data class StartFailed(val tunnelId: Int, val error: Throwable) : TunnelEvent
}
