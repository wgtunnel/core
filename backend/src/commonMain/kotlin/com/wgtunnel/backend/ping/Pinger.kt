package com.wgtunnel.backend.ping

import co.touchlab.kermit.Logger
import com.wgtunnel.backend.loadBackendNativeLibrary
import com.wgtunnel.backend.util.runSuspendCatching
import java.net.Inet4Address
import java.net.InetAddress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * ICMP echo through the native backend. Requests aren't kept out of a running tunnel.
 */
object Pinger {
    private val log = Logger.withTag("Pinger")
    private val loaded by lazy { loadBackendNativeLibrary() }

    /**
     * Pings [host], an IP address or a name resolved by the system, with [count] echo requests.
     * Unreachable when the name doesn't resolve or no request could be sent.
     */
    suspend fun ping(host: String, count: Int = 3): PingStats =
        withContext(Dispatchers.IO) {
            runSuspendCatching {
                    check(loaded) { "native backend library not loaded" }
                    val ip = resolve(host.trim().removeSurrounding("[", "]"))
                    val raw = pingSync(ip, count)
                    if (raw.startsWith("ERR|")) error(raw.removePrefix("ERR|"))
                    PingStats.of(count, raw.split(',').filter { it.isNotEmpty() }.map(String::toDouble))
                }
                .getOrElse {
                    log.w(it) { "Ping failed" }
                    PingStats(count)
                }
        }

    // An IP literal isn't looked up. A name answers IPv4 first when it has both.
    private fun resolve(host: String): String {
        val addresses = InetAddress.getAllByName(host)
        return (addresses.firstOrNull { it is Inet4Address } ?: addresses.first()).hostAddress
    }

    private external fun pingSync(host: String, count: Int): String
}
