package com.wgtunnel.backend.util

import com.wgtunnel.backend.model.BackendMode
import com.wgtunnel.backend.model.dns.ResolvedHost
import com.wgtunnel.parser.ActiveConfig
import com.wgtunnel.parser.Config

internal fun BackendMode.rebuildModeWithHostMap(
    hostMap: Map<PublicKey, ResolvedHost>,
): BackendMode {
    val resolvedPeers = config.buildResolvedPeers(hostMap)
    val resolvedConfig = config.copy(peers = resolvedPeers)
    return withConfig(resolvedConfig)
}

internal fun BackendMode.withEndpointsFrom(active: ActiveConfig): BackendMode {
    val resolvedConfig = config.withEndpointsFrom(active)
    return withConfig(resolvedConfig)
}

/** This config with each peer's live endpoint from [active], where it has one. */
internal fun Config.withEndpointsFrom(active: ActiveConfig): Config {
    val endpointByKey =
        active.peers.associate { (val publicKey, val endpoint) -> publicKey to endpoint }
    return copy(
        peers =
            peers.map { peer ->
                val liveEndpoint = endpointByKey[peer.publicKey]
                if (liveEndpoint.isNullOrBlank()) peer else peer.copy(endpoint = liveEndpoint)
            },
    )
}
