package com.wgtunnel.backend

import com.wgtunnel.backend.exception.BackendException
import com.wgtunnel.backend.model.BackendMode
import com.wgtunnel.backend.model.EnginePath
import com.wgtunnel.backend.model.EngineStartResult
import com.wgtunnel.backend.model.ProxyConfig
import com.wgtunnel.backend.model.dns.ForeignDnsPolicy
import com.wgtunnel.backend.model.dns.TunnelDnsConfig
import com.wgtunnel.backend.service.RuntimeManager
import com.wgtunnel.backend.service.VpnRuntime
import com.wgtunnel.backend.util.DnsHostUtils
import com.wgtunnel.backend.util.PortUtils
import com.wgtunnel.backend.util.parseDnsServersOnly
import com.wgtunnel.parser.ActiveConfig
import com.wgtunnel.parser.Config
import com.wgtunnel.parser.PeerSection
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json

internal class WireGuardTunnelEngine(private val runtimeManager: RuntimeManager) : TunnelEngine {

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    private val paths = ConcurrentHashMap<Int, EnginePath>()

    private fun pathOf(handle: Int) = paths[handle] ?: EnginePath.Vpn

    override suspend fun start(
        tunnelId: Int,
        handle: Int,
        mode: BackendMode,
        path: EnginePath,
        tunnelDnsConfig: TunnelDnsConfig?,
        destroyRuntimeOnFailure: Boolean,
        outerConfig: Config?,
        strictSplitTunnel: Boolean,
    ): EngineStartResult {
        val ifName = interfacePrefix() + tunnelId

        // Only the physical hop binds a host UDP port. Inner NetstackBind has none.
        val physicalListen =
            if (outerConfig != null) outerConfig.`interface`.listenPort
            else mode.config.`interface`.listenPort
        physicalListen?.let { PortUtils.waitForUdpPortAvailable(it) }
        val outerQuick = outerConfig?.asQuickString()

        val runtimeDnsConfig =
            tunnelDnsConfig
                ?: run {
                    if (path == EnginePath.BridgedVpn) {
                        val servers =
                            mode.config.parseDnsServersOnly().map { DnsHostUtils.ensurePort53(it) }
                        if (servers.isEmpty()) {
                            throw BackendException.ConfigMissingDNS(
                                "Kill switch requires at least one DNS server in the tunnel config",
                            )
                        }
                        TunnelDnsConfig(defaultTransport = "plain", upstream = servers)
                    } else {
                        null
                    }
                }
        val dnsJson = runtimeDnsConfig?.let { json.encodeToString(it) }
        // Proxy mode has no "other app leaking" surface as every byte tunwrap's wrapped TUN
        // sees is traffic the user's own chosen client explicitly relayed through us. Block
        // and Allow features are not meaningful in this mode.
        val proxyDnsJson =
            runtimeDnsConfig?.copy(foreignDnsPolicy = ForeignDnsPolicy.REDIRECT)?.let {
                json.encodeToString(it)
            }

        when (path) {
            EnginePath.BridgedVpn ->
                startProxyTunnel(
                    handle,
                    ifName,
                    mode.config,
                    buildBridgeProxyConfig(),
                    protect = true,
                    bridge = true,
                    proxyDnsJson,
                    outerQuick,
                    runtimeDnsConfig,
                )
            EnginePath.Proxy,
            EnginePath.ProtectedProxy -> {
                val proxyConfig =
                    (mode as? BackendMode.Proxy)?.proxyConfig
                        ?: throw BackendException.InternalError("Proxy path without a proxy mode")
                // Binds and connects, which Android forbids on the main thread
                withContext(Dispatchers.IO) {
                    proxyConfig.socks5?.let { (host, port) ->
                        // The SOCKS5 UDP relay shares the port number
                        if (!PortUtils.awaitProxyPortAvailable(port, host, udp = true)) {
                            throw BackendException.Socks5PortUnavailable(
                                "SOCKS5 port $port is already in use.",
                                port,
                            )
                        }
                    }
                    proxyConfig.http?.let { (host, port) ->
                        if (!PortUtils.awaitProxyPortAvailable(port, host, udp = false)) {
                            throw BackendException.HttpPortUnavailable(
                                "HTTP listener port $port is already in use.",
                                port,
                            )
                        }
                    }
                }
                startProxyTunnel(
                    handle,
                    ifName,
                    mode.config,
                    proxyConfig,
                    protect = path == EnginePath.ProtectedProxy,
                    bridge = false,
                    proxyDnsJson,
                    outerQuick,
                    runtimeDnsConfig,
                )
            }
            EnginePath.Vpn ->
                startVpnTunnel(
                    tunnelId,
                    handle,
                    ifName,
                    mode.config,
                    dnsJson,
                    destroyRuntimeOnFailure,
                    outerQuick,
                    strictSplitTunnel,
                )
        }
        paths[handle] = path

        return EngineStartResult(
            tunnelId = tunnelId,
            handle = handle,
            interfaceName = ifName,
            mode = mode,
        )
    }

    override suspend fun updatePeers(handle: Int, mode: BackendMode, peers: List<PeerSection>) {
        val config = mode.config.copy(peers = peers)
        if (pathOf(handle).isProxyEngine) {
            ProxyBackend.updateProxyTunnelPeers(handle, config.asQuickString())
        } else {
            VpnBackend.updateTunnelPeers(handle, config.asQuickString())
        }
    }

    override suspend fun getActiveConfig(handle: Int, mode: BackendMode): ActiveConfig? {
        val raw =
            if (pathOf(handle).isProxyEngine) ProxyBackend.getProxyConfig(handle)
            else VpnBackend.getConfig(handle)
        return raw?.let { ActiveConfig.parseFromIpc(it) }
    }

    override suspend fun updateOuterPeers(handle: Int, outer: Config, peers: List<PeerSection>) {
        VpnBackend.updateOuterPeers(handle, outer.copy(peers = peers).asQuickString())
    }

    override suspend fun getOuterActiveConfig(handle: Int): ActiveConfig? =
        VpnBackend.getOuterConfig(handle)?.let { ActiveConfig.parseFromIpc(it) }

    override suspend fun stop(handle: Int, mode: BackendMode) {
        when (paths.remove(handle) ?: EnginePath.Vpn) {
            EnginePath.Vpn -> VpnBackend.turnOff(handle)
            EnginePath.Proxy,
            EnginePath.ProtectedProxy -> ProxyBackend.turnProxyTunnelOff(handle)
            EnginePath.BridgedVpn -> {
                ProxyBackend.turnProxyTunnelOff(handle)
                runtimeManager.getOrCreateVpnRuntime().stopHevSocks5Bridge()
            }
        }
    }

    private suspend fun startVpnTunnel(
        tunnelId: Int,
        handle: Int,
        ifName: String,
        config: Config,
        dnsConfigJson: String?,
        destroyRuntimeOnFailure: Boolean,
        outerQuick: String?,
        strictSplitTunnel: Boolean,
    ) {
        runtimeManager.getOrCreateVpnRuntime()
        val tunFd =
            if (runtimeManager.vpnUsesOsTunFd) {
                runtimeManager.getOrCreateVpnRuntime().detachVpnTunnelFd()
                    ?: throw BackendException.Unauthorized("Failed to create tun interface")
            } else {
                -1
            }
        val iface = config.`interface`
        applyStrictSplit(
            enabled = strictSplitTunnel,
            included = iface.allIncludedApps,
            excluded = iface.allExcludedApps,
        )
        val rc =
            try {
                VpnBackend.turnOn(
                    handle,
                    ifName,
                    tunFd,
                    config.asQuickString(),
                    dnsConfigJson,
                    runtimeManager.uapiPath,
                    outerQuick,
                )
            } catch (t: Throwable) {
                clearStrictSplit()
                throw t
            }
        if (rc < 0) {
            clearStrictSplit()
            if (destroyRuntimeOnFailure) {
                val _ = runCatching { runtimeManager.destroyVpnRuntime(listOf(tunnelId)) }
            }
            throw BackendException.InternalError("Internal native error with code: $rc")
        }
    }

    private fun clearStrictSplit() {
        applyStrictSplit(enabled = false, included = emptyList(), excluded = emptyList())
    }

    private suspend fun startProxyTunnel(
        handle: Int,
        ifName: String,
        config: Config,
        proxyConfig: ProxyConfig,
        protect: Boolean,
        bridge: Boolean,
        dnsConfigJson: String?,
        outerQuick: String?,
        runtimeDnsConfig: TunnelDnsConfig?,
    ) {
        val quickConfig = buildProxiedQuickString(config, proxyConfig, runtimeDnsConfig)
        val rc =
            ProxyBackend.startProxy(
                handle,
                ifName,
                quickConfig,
                runtimeManager.uapiPath,
                if (protect) 1 else 0,
                dnsConfigJson,
                outerQuick,
            )
        if (rc < 0) {
            throw BackendException.InternalError("Internal native error")
        }
        if (bridge) {
            try {
                val port =
                    proxyConfig.socks5?.port
                        ?: throw BackendException.InternalError("Bridge port not set")
                val pass =
                    proxyConfig.socks5.password
                        ?: throw BackendException.InternalError("Bridge pass not set")
                runtimeManager.getOrCreateVpnRuntime().startHevSocks5Bridge(port, pass)
            } catch (t: Throwable) {
                // Native start already took ownership; tear down so the caller can release cleanly.
                val _ = runCatching { ProxyBackend.turnProxyTunnelOff(handle) }
                throw t
            }
        }
    }

    private fun buildBridgeProxyConfig(): ProxyConfig =
        ProxyConfig(
            socks5 =
                ProxyConfig.Socks5(
                    port = PortUtils.getAvailableTcpUdpPort(VpnRuntime.HEV_BRIDGE_TRAFFIC_TAG),
                    username = LOCKDOWN_USERNAME,
                    password = UUID.randomUUID().toString(),
                ),
        )

    private fun buildProxiedQuickString(
        config: Config,
        proxyConfig: ProxyConfig,
        runtimeDnsConfig: TunnelDnsConfig?,
    ): String = buildString {
        append(configForProxyEngine(config, runtimeDnsConfig).asQuickString())
        append('\n')
        append(proxyConfig.toQuickString())
    }

    private fun configForProxyEngine(config: Config, runtimeDnsConfig: TunnelDnsConfig?): Config {
        if (runtimeDnsConfig == null) return config
        val fakeDns =
            if (config.`interface`.hasIpv6Address) {
                "${runtimeDnsConfig.fakeDns},${runtimeDnsConfig.fakeDnsV6}"
            } else {
                runtimeDnsConfig.fakeDns
            }
        return config.copy(`interface` = config.`interface`.copy(dns = fakeDns))
    }

    companion object {
        const val WGT_INTERFACE_PREFIX = "wgtun"
        const val LOCKDOWN_USERNAME = "local"

        fun interfacePrefix(): String =
            System.getProperty("wgtunnel.iface.prefix") ?: WGT_INTERFACE_PREFIX
    }
}
