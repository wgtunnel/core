package com.wgtunnel.backend.service

import com.wgtunnel.backend.DesktopVpnBackend
import com.wgtunnel.backend.Tunnel
import com.wgtunnel.backend.WireGuardTunnelEngine
import com.wgtunnel.backend.exception.BackendException
import com.wgtunnel.parser.Config

internal object DesktopVpnRuntime : VpnRuntime {

    // Desktop routes are built natively from the configs, entry hop included.
    override suspend fun createTunInterface(
        tunnel: Tunnel,
        config: Config,
        fakeDns: Boolean,
        extraRoutes: List<String>,
    ) {
        val interfaceName = WireGuardTunnelEngine.interfacePrefix() + "${tunnel.id}"
        val rc = DesktopVpnBackend.createInterface(interfaceName, config.asQuickString())
        if (rc < 0) {
            DesktopVpnBackend.destroyInterface(interfaceName)
            throw BackendException.InternalError(
                "Failed to create tun interface $interfaceName (native code $rc)",
            )
        }
    }

    private val keepsAdapterOnBounce = System.getProperty("os.name").lowercase().contains("win")

    // Windows only
    override suspend fun refreshInPlace(handle: Int, config: Config): Boolean {
        if (!keepsAdapterOnBounce) return false
        return try {
            DesktopVpnBackend.refreshTunnel(handle, config.asQuickString()) >= 0
        } catch (_: UnsatisfiedLinkError) {
            false
        }
    }

    override fun setMtu(handle: Int, mtu: Int): Boolean =
        try {
            DesktopVpnBackend.setTunnelMtu(handle, mtu) >= 0
        } catch (_: UnsatisfiedLinkError) {
            false
        }

    override fun detachVpnTunnelFd(): Int? = null

    override fun startHevSocks5Bridge(port: Int, password: String) {
        // no-op
    }

    override fun stopHevSocks5Bridge() {
        // no-op
    }
}
