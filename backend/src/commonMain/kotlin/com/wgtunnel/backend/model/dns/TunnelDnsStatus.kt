package com.wgtunnel.backend.model.dns

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** What the tunnel DNS is using right now, as reported by the native DNS engine. */
@Serializable
data class TunnelDnsStatus(
    // The configured transport. For "ddr" the protocol in use is whatever was discovered
    val mode: String = "",
    // doh, dot, plain or system. Null while no server is chosen
    val protocol: String? = null,
    val server: String? = null,
    val address: String? = null,
    val security: Security? = null,
    val discovery: Discovery? = null,
    // False once several queries in a row failed
    val healthy: Boolean = true,
    val queries: Long = 0,
    val failures: Long = 0,
    val lastError: String? = null,
) {
    @Serializable
    enum class Security {
        // Encrypted, and the server proved who it is
        @SerialName("authenticated") AUTHENTICATED,
        // Encrypted, but the server's identity is not checked
        @SerialName("opportunistic") OPPORTUNISTIC,
        @SerialName("unencrypted") UNENCRYPTED,
    }

    /** How automatic discovery accepted the server, or why there is none. */
    @Serializable
    enum class Discovery {
        @SerialName("verified") VERIFIED,
        @SerialName("expected_name") EXPECTED_NAME,
        @SerialName("opportunistic") OPPORTUNISTIC,
        // The DNS servers answered, without an encrypted server that can be used
        @SerialName("none") NONE,
        // The expected server name was not offered, or not with a valid certificate
        @SerialName("expected_name_unavailable") EXPECTED_NAME_UNAVAILABLE,
        // No DNS server could be asked
        @SerialName("unreachable") UNREACHABLE,
        @SerialName("pending") PENDING,
    }

    companion object {
        private val json = Json { ignoreUnknownKeys = true }

        fun parse(raw: String?): TunnelDnsStatus? =
            raw?.takeIf { it.isNotBlank() }
                ?.let { runCatching { json.decodeFromString<TunnelDnsStatus>(it) }.getOrNull() }
    }
}
