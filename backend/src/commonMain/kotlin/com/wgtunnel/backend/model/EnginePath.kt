package com.wgtunnel.backend.model

/** How a tunnel actually runs, from its mode and the kill switch. */
internal enum class EnginePath {
    /** The OS VPN interface goes straight to the tunnel. */
    Vpn,

    /** Android kill switch + VPN mode with persistent interface and hev bridge */
    BridgedVpn,
    Proxy,

    /** Android kill switch + Proxy mode with persistent interface and bypassed proxy */
    ProtectedProxy;

    val usesKillSwitchInterface: Boolean
        get() = this == BridgedVpn || this == ProtectedProxy

    val isProxyEngine: Boolean
        get() = this != Vpn

    companion object {
        fun of(mode: BackendMode, killSwitch: Boolean, killSwitchHoldsInterface: Boolean) =
            when (mode) {
                is BackendMode.Vpn ->
                    if (killSwitch && killSwitchHoldsInterface) BridgedVpn else Vpn
                is BackendMode.Proxy ->
                    if (killSwitch && killSwitchHoldsInterface) ProtectedProxy else Proxy
            }
    }
}
