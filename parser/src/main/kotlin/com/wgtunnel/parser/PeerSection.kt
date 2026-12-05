package com.wgtunnel.parser

import com.wgtunnel.parser.util.AllowedIpsCalculator
import com.wgtunnel.parser.util.NetworkUtils
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class PeerSection(
    @SerialName("PublicKey") val publicKey: String,
    @SerialName("AllowedIPs") val allowedIPs: String? = null,
    @SerialName("Endpoint") val endpoint: String? = null,
    @SerialName("PresharedKey") val presharedKey: String? = null,
    // Scalar seconds or Amnezia range so we store as string
    @SerialName("PersistentKeepalive") val persistentKeepalive: String? = null,
    val comments: List<String> = emptyList(),
    // WG Tunnel extension: ranges taken out of AllowedIPs, see effectiveAllowedIPs. Kept last so
    // positional destructuring of the fields above is unchanged.
    @SerialName("DisallowedIPs") val disallowedIPs: String? = null,
) {

    @Throws(ConfigParseException::class)
    fun validate(index: Int) {
        val prefix = "Peer[$index]"
        if (publicKey.isBlank())
            throw ConfigParseException(ErrorType.MISSING_REQUIRED_FIELD, "$prefix.PublicKey")
        if (!NetworkUtils.isValidBase64(publicKey))
            throw ConfigParseException(ErrorType.INVALID_BASE64_KEY, "$prefix.PublicKey", publicKey)

        persistentKeepalive?.let {
            if (!NetworkUtils.isValidUintRangeOrScalar(it)) {
                throw ConfigParseException(
                    ErrorType.INVALID_KEEPALIVE_VALUE,
                    "$prefix.PersistentKeepalive",
                    it,
                )
            }
        }

        endpoint?.let {
            val (host, portStr) = Config.parseEndpoint(it)
            val port = portStr?.toIntOrNull()
            // allow 0 for IP4P
            if (host == null || port == null || port !in 0..65535) {
                throw ConfigParseException(
                    ErrorType.INVALID_ENDPOINT_FORMAT,
                    "$prefix.Endpoint",
                    it,
                )
            }
            if (!NetworkUtils.isValidDnsEntry(host)) {
                throw ConfigParseException(
                    ErrorType.INVALID_HOSTNAME,
                    "$prefix.Endpoint host",
                    host,
                )
            }
        }

        presharedKey?.let {
            if (!NetworkUtils.isValidBase64(it)) {
                // The value is left out of the message, it is a secret
                throw ConfigParseException(ErrorType.INVALID_BASE64_KEY, "$prefix.PresharedKey")
            }
        }

        allowedIPs.cidrList().forEach {
            if (!NetworkUtils.isValidCidr(it)) {
                throw ConfigParseException(ErrorType.INVALID_CIDR, "$prefix.AllowedIPs", it)
            }
        }

        val disallowed = disallowedIPs.cidrList()
        disallowed.forEach {
            if (!NetworkUtils.isValidCidr(it)) {
                throw ConfigParseException(ErrorType.INVALID_CIDR, "$prefix.DisallowedIPs", it)
            }
        }
        // An empty AllowedIPs reads as 0.0.0.0/0, ::/0 to the engine, the opposite of the intent
        if (
            disallowed.isNotEmpty() &&
                allowedIPs.cidrList().isNotEmpty() &&
                effectiveAllowedIPs.isNullOrEmpty()
        ) {
            throw ConfigParseException(
                ErrorType.DISALLOWED_IPS_COVER_ALLOWED_IPS,
                "$prefix.DisallowedIPs",
                disallowedIPs.orEmpty(),
            )
        }
    }

    /** AllowedIPs with DisallowedIPs taken out, what the engine and the OS are given. */
    val effectiveAllowedIPs: String?
        get() {
            val disallowed = disallowedIPs.cidrList()
            if (disallowed.isEmpty()) return allowedIPs
            return AllowedIpsCalculator.subtract(allowedIPs.cidrList(), disallowed)
                .joinToString(", ")
        }

    /**
     * This peer with AllowedIPs already narrowed by DisallowedIPs. DisallowedIPs stays, as desktop
     * reads it to keep a full tunnel's kill switch and let those ranges through it.
     */
    fun resolved(): PeerSection =
        if (disallowedIPs.cidrList().isEmpty()) copy(disallowedIPs = null)
        else copy(allowedIPs = effectiveAllowedIPs)

    private fun String?.cidrList(): List<String> =
        this?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()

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

    val isStaticallyConfigured: Boolean
        get() = host?.let { NetworkUtils.isValidIp(it) } ?: false
}
