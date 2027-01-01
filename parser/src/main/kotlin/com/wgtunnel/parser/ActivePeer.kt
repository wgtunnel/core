package com.wgtunnel.parser

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class ActivePeer(
    @SerialName("PublicKey") val publicKey: String,
    @SerialName("AllowedIPs") val allowedIPs: String? = null,
    @SerialName("Endpoint") val endpoint: String? = null,
    @SerialName("PresharedKey") val presharedKey: String? = null,
    @SerialName("PersistentKeepalive") val persistentKeepalive: String? = null,
    @SerialName("LastHandshakeSeconds") val lastHandshakeSeconds: Long? = null,
    @SerialName("LastHandshakeNanos") val lastHandshakeNanos: Long? = null,
    @SerialName("TxBytes") val txBytes: Long? = null,
    @SerialName("RxBytes") val rxBytes: Long? = null,
    @SerialName("Health") val health: Health? = null,
    @SerialName("HealthReason") val healthReason: String? = null,
    /** Current speed from the last two stats polls, null until there are two to compare. */
    @SerialName("RxBytesPerSecond") val rxBytesPerSecond: Long? = null,
    @SerialName("TxBytesPerSecond") val txBytesPerSecond: Long? = null,
) {
    @Serializable
    enum class Health {
        HEALTHY,
        UNHEALTHY,
    }

    val host: String?
        get() {
            val (h, _) = endpoint?.let { Config.parseEndpoint(it) } ?: return null
            return h
        }

    val port: Int?
        get() {
            val (_, p) = endpoint?.let { Config.parseEndpoint(it) } ?: return null
            return p?.toIntOrNull()
        }
}
