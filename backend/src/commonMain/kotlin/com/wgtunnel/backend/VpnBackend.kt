package com.wgtunnel.backend

internal object VpnBackend {
    external fun getConfig(handle: Int): String?

    external fun turnOff(handle: Int)

    external fun turnOn(
        handle: Int,
        ifName: String,
        tunFd: Int,
        settings: String,
        dnsConfigJson: String?,
        uapiPath: String,
        outerConfig: String?,
    ): Int

    external fun updateTunnelPeers(handle: Int, settings: String): Int

    /** The multihop entry device's config, in VPN and proxy mode. Null without an entry hop. */
    external fun getOuterConfig(handle: Int): String?

    external fun updateOuterPeers(handle: Int, settings: String): Int

    external fun version(): String

    external fun setPacketTtl(ttl: Int)
}
