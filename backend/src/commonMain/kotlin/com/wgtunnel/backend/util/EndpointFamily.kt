package com.wgtunnel.backend.util

import com.wgtunnel.backend.Tunnel
import com.wgtunnel.backend.enums.FamilyOverride
import com.wgtunnel.backend.enums.Ipv6Support
import com.wgtunnel.parser.Config

/** Family for the first bootstrap, before any peer has a current endpoint. */
internal fun initialBootstrapFamily(
    ipStrategy: Tunnel.IpStrategy,
    networkIpv6: Ipv6Support,
): FamilyOverride =
    if (ipStrategy is Tunnel.IpStrategy.PreferIpv6 && networkIpv6 == Ipv6Support.Available) {
        FamilyOverride.PreferIpv6
    } else {
        FamilyOverride.MatchCurrent
    }

/**
 * Family for DDNS recovery. Force v4 only when IPv6 peers sit on a network known to lack IPv6, an
 * unknown reading keeps them on their current family.
 */
internal fun ddnsRecoveryFamily(networkIpv6: Ipv6Support, hasIpv6Peers: Boolean): FamilyOverride =
    if (networkIpv6 == Ipv6Support.Unavailable && hasIpv6Peers) {
        FamilyOverride.ForceIpv4
    } else {
        FamilyOverride.MatchCurrent
    }

/** Family for a bounce with a fresh DNS request. Ipv4Only tunnels are pulled back to v4. */
internal fun freshBounceFamily(
    ipStrategy: Tunnel.IpStrategy,
    networkIpv6: Ipv6Support,
    hasIpv6Peers: Boolean,
): FamilyOverride =
    if (networkIpv6 == Ipv6Support.Unavailable && hasIpv6Peers) {
        FamilyOverride.ForceIpv4
    } else if (ipStrategy is Tunnel.IpStrategy.Ipv4Only) {
        FamilyOverride.ForceIpv4
    } else {
        FamilyOverride.MatchCurrent
    }

/**
 * IPv6 support for the exit hop of a multihop tunnel. Its endpoint is reached through the entry
 * tunnel, so what counts is whether that tunnel carries IPv6, not the network under it.
 */
internal fun Config.tunnelIpv6Support(): Ipv6Support =
    if (
        `interface`.hasIpv6Address &&
            peers.any { peer -> peer.allowedIPs?.split(",")?.any { ':' in it } == true }
    ) {
        Ipv6Support.Available
    } else {
        Ipv6Support.Unavailable
    }

/** IPv6 support for a tunnel's own peers, through the entry tunnel when there is one. */
internal fun peerIpv6Support(outerConfig: Config?, networkIpv6: Ipv6Support): Ipv6Support =
    outerConfig?.tunnelIpv6Support() ?: networkIpv6
