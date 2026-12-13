package com.wgtunnel.backend.util

import com.wgtunnel.backend.model.dns.DnsValidator
import com.wgtunnel.backend.model.dns.ResolvedHost
import com.wgtunnel.parser.Config
import com.wgtunnel.parser.PeerSection

fun Config.hasDynamicEndpoints(): Boolean {
    return peers.any { !it.isStaticallyConfigured && it.endpoint != null }
}

internal fun Config.withResolvedEndpoints(hostMap: Map<PublicKey, ResolvedHost>): Config =
    copy(peers = buildResolvedPeers(hostMap))

internal fun Config.buildResolvedPeers(hostMap: Map<PublicKey, ResolvedHost>): List<PeerSection> {
    return this.peers.map { peer ->
        val resolved = hostMap[peer.publicKey] ?: return@map peer

        val port =
            resolved.forcedPort?.toString()
                ?: peer.endpoint?.substringAfterLast(":")
                ?: return@map peer

        peer.copy(endpoint = "${resolved.host}:$port")
    }
}

/** The DNS servers in the config's DNS line, skipping its search domains. */
fun Config.parseDnsServersOnly(): List<String> = dnsEntries().filter { it.isDnsServerEntry() }

/** The search domains in the config's DNS line, as split DNS suffixes. */
fun Config.searchDomainSuffixes(): List<String> =
    DnsValidator.normalizeLocalSuffixes(
            dnsEntries().filterNot { it.isDnsServerEntry() }.joinToString(","),
        )
        .split(',')
        .filter { it.isNotEmpty() }

private fun Config.dnsEntries(): List<String> =
    `interface`.dns?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()

private fun String.isDnsServerEntry(): Boolean =
    DnsHostUtils.isIpAddress(this) || DnsHostUtils.isIpAddress(DnsHostUtils.extractHost(this))
