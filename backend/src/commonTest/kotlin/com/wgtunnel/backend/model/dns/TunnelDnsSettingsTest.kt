package com.wgtunnel.backend.model.dns

import com.wgtunnel.backend.exception.BackendException
import com.wgtunnel.parser.Config
import com.wgtunnel.parser.InterfaceSection
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class TunnelDnsSettingsTest {
    private fun config(dns: String?) =
        Config(`interface` = InterfaceSection(privateKey = "key", dns = dns))

    private fun settings(
        mode: TunnelDnsMode,
        protocol: DnsEndpointProtocol,
        endpoint: String? = null,
        upstreamResolver: String? = null,
        serverName: String? = null,
    ) =
        TunnelDnsSettings(
            mode = mode,
            protocol = protocol,
            endpoint = endpoint,
            useTunnelDnsServersInSplit = true,
            localSuffixes = ".lan",
            foreignDnsPolicy = ForeignDnsPolicy.REDIRECT,
            splitMode = DnsSplitMode.SYSTEM,
            upstreamResolver = upstreamResolver,
            serverName = serverName,
        )

    @Test
    fun ddrAsksTheTunnelsDnsServers() {
        val dns =
            settings(TunnelDnsMode.ENCRYPTED, DnsEndpointProtocol.DDR)
                .toTunnelDnsConfig(config("10.0.0.1, fd00::1, corp.example"))!!
        assertEquals("ddr", dns.defaultTransport)
        assertEquals(listOf("10.0.0.1:53", "[fd00::1]:53"), dns.upstream)
        assertNull(dns.serverName)
        assertEquals(emptyList(), dns.upstreamResolver)
    }

    @Test
    fun ddrCarriesTheExpectedServerName() {
        val dns =
            settings(TunnelDnsMode.ENCRYPTED, DnsEndpointProtocol.DDR, serverName = " dns.example ")
                .toTunnelDnsConfig(config("10.0.0.1"))!!
        assertEquals("dns.example", dns.serverName)
    }

    @Test
    fun ddrNeedsDnsServersInTheTunnelConfig() {
        assertFailsWith<BackendException.ConfigMissingDNS> {
            settings(TunnelDnsMode.ENCRYPTED, DnsEndpointProtocol.DDR)
                .toTunnelDnsConfig(config("corp.example"))
        }
        assertFailsWith<BackendException.ConfigMissingDNS> {
            settings(TunnelDnsMode.SPLIT, DnsEndpointProtocol.DDR).toTunnelDnsConfig(config(null))
        }
    }

    @Test
    fun ddrInSplitModeKeepsTheSuffixes() {
        val dns =
            settings(TunnelDnsMode.SPLIT, DnsEndpointProtocol.DDR)
                .toTunnelDnsConfig(config("10.0.0.1"))!!
        assertEquals("ddr", dns.defaultTransport)
        assertEquals(listOf("10.0.0.1:53"), dns.upstream)
        assertEquals(listOf(".lan"), dns.localSuffixes)
    }

    @Test
    fun endpointHostnameIsResolvedByTheGivenServers() {
        val dns =
            settings(
                    TunnelDnsMode.ENCRYPTED,
                    DnsEndpointProtocol.DOH,
                    endpoint = "https://dns.example/dns-query",
                    upstreamResolver = "192.0.2.1, 192.0.2.2:5353",
                )
                .toTunnelDnsConfig(config("10.0.0.1"))!!
        assertEquals("doh", dns.defaultTransport)
        assertEquals("dns.example", dns.serverName)
        assertEquals(listOf("192.0.2.1", "192.0.2.2:5353"), dns.upstreamResolver)
    }

    @Test
    fun endpointHostnameFallsBackToTheTunnelsDnsServers() {
        for (mode in listOf(TunnelDnsMode.ENCRYPTED, TunnelDnsMode.SPLIT)) {
            val dns =
                settings(mode, DnsEndpointProtocol.DOT, endpoint = "dns.example:853")
                    .toTunnelDnsConfig(config("10.0.0.1, corp.example"))!!
            assertEquals("dot", dns.defaultTransport)
            assertEquals(listOf("10.0.0.1"), dns.upstreamResolver)
        }
    }

    @Test
    fun plainSplitHasNoUpstreamResolver() {
        val dns =
            settings(TunnelDnsMode.SPLIT, DnsEndpointProtocol.UDP)
                .toTunnelDnsConfig(config("10.0.0.1"))!!
        assertEquals("plain", dns.defaultTransport)
        assertEquals(emptyList(), dns.upstreamResolver)
    }

    @Test
    fun ddrHasNoEndpointToValidate() {
        assertEquals(
            DnsValidator.Result.Valid,
            DnsValidator.validateEndpoint(DnsEndpointProtocol.DDR, null),
        )
    }
}
