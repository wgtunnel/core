package com.wgtunnel.backend.model.dns

import com.wgtunnel.backend.exception.BackendException
import com.wgtunnel.backend.util.DnsHostUtils
import com.wgtunnel.backend.util.UrlParse
import com.wgtunnel.backend.util.parseDnsServersOnly
import com.wgtunnel.backend.util.searchDomainSuffixes
import com.wgtunnel.parser.Config

/** How a tunnel's DNS is handled */
enum class TunnelDnsMode {
    /** The tunnel config's own DNS servers */
    OFF,
    /** All lookups go to [TunnelDnsSettings.endpoint] over DoH or DoT */
    ENCRYPTED,
    /** Local suffixes go one way and everything else the other, see [DnsSplitMode] */
    SPLIT,
    /** All lookups use the device's own DNS */
    ALL_LOCAL,
}

/** The tunnel DNS settings an app stores, turned into a [TunnelDnsConfig] by [toTunnelDnsConfig] */
data class TunnelDnsSettings(
    val mode: TunnelDnsMode,
    val protocol: DnsEndpointProtocol,
    val endpoint: String?,
    val useTunnelDnsServersInSplit: Boolean,
    // Comma separated
    val localSuffixes: String?,
    val foreignDnsPolicy: ForeignDnsPolicy,
    val splitMode: DnsSplitMode,
)

/**
 * The DNS config for a tunnel using [config], or null when [TunnelDnsMode.OFF] leaves DNS to the
 * tunnel config
 *
 * @throws BackendException.ConfigMissingDNS when the settings are missing an endpoint they need
 */
fun TunnelDnsSettings.toTunnelDnsConfig(config: Config): TunnelDnsConfig? =
    when (mode) {
        TunnelDnsMode.OFF -> null
        TunnelDnsMode.ALL_LOCAL ->
            TunnelDnsConfig(defaultTransport = "local", foreignDnsPolicy = foreignDnsPolicy)
        TunnelDnsMode.ENCRYPTED -> {
            val endpoint =
                endpoint
                    ?: throw BackendException.ConfigMissingDNS(
                        "No upstream endpoint configured for encrypted DNS mode",
                    )
            val transport =
                when (protocol) {
                    DnsEndpointProtocol.DOH -> "doh"
                    DnsEndpointProtocol.DOT -> "dot"
                    DnsEndpointProtocol.UDP,
                    DnsEndpointProtocol.SYSTEM ->
                        throw BackendException.ConfigMissingDNS(
                            "$protocol is invalid for encrypted mode",
                        )
                }
            TunnelDnsConfig(
                defaultTransport = transport,
                upstream = listOf(endpoint),
                serverName = serverName(endpoint),
                foreignDnsPolicy = foreignDnsPolicy,
            )
        }
        TunnelDnsMode.SPLIT -> splitConfig(config)
    }

private fun TunnelDnsSettings.splitConfig(config: Config): TunnelDnsConfig {
    val usesTunnelServers = protocol == DnsEndpointProtocol.UDP && useTunnelDnsServersInSplit
    val suffixes =
        localSuffixes?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
    // Names under the tunnel's search domains belong to the far network, so they go to its DNS
    // servers when the suffixes are routed there
    val allSuffixes =
        if (usesTunnelServers && splitMode == DnsSplitMode.TUNNEL) {
            (suffixes + config.searchDomainSuffixes()).distinctBy { it.lowercase().trim('.') }
        } else {
            suffixes
        }
    val base =
        TunnelDnsConfig(
            defaultTransport = "plain",
            localSuffixes = allSuffixes,
            foreignDnsPolicy = foreignDnsPolicy,
            splitMode = splitMode,
        )
    if (usesTunnelServers) {
        val servers = config.parseDnsServersOnly().map { DnsHostUtils.ensurePort53(it) }
        if (servers.isEmpty()) {
            throw BackendException.ConfigMissingDNS(
                "Split with tunnel DNS requires DNS servers in the tunnel config",
            )
        }
        return base.copy(upstream = servers)
    }
    val endpoint =
        endpoint ?: throw BackendException.ConfigMissingDNS("Endpoint missing for split DNS mode")
    return when (protocol) {
        DnsEndpointProtocol.DOH,
        DnsEndpointProtocol.DOT ->
            base.copy(
                defaultTransport = if (protocol == DnsEndpointProtocol.DOH) "doh" else "dot",
                upstream = listOf(endpoint),
                serverName = serverName(endpoint),
            )
        DnsEndpointProtocol.UDP -> base.copy(upstream = listOf(DnsHostUtils.ensurePort53(endpoint)))
        DnsEndpointProtocol.SYSTEM ->
            throw BackendException.ConfigMissingDNS("$protocol is invalid for split mode")
    }
}

// The host only, without any user:password@ (DoH auth) that would otherwise be sent as the TLS name
private fun serverName(endpoint: String): String {
    val e = endpoint.trim()
    if (e.contains("://"))
        UrlParse.host(e)?.let {
            return it
        }
    return TunnelDnsConfig.splitHostPort(e)?.first ?: e
}
