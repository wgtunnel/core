package com.wgtunnel.backend.util

import com.wgtunnel.backend.exception.BackendException
import java.io.IOException
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.UnknownHostException
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.coroutines.delay

object PortUtils {

    private const val MAX_PORT_TRIES = 16

    /**
     * With a host, binds it as the listener would and also checks that nothing accepts there.
     * Windows and macOS let a listener on the wildcard and one on a specific address share a port,
     * and local clients then reach only one of them. A bind can't see that, and turning off
     * SO_REUSEADDR would also fail on our own TIME_WAIT sockets after a restart.
     */
    fun isTcpPortAvailable(port: Int, host: String? = null): Boolean {
        if (port !in 1..65_535) return false
        val address = bindAddress(host, port) ?: return true
        val bound =
            try {
                ServerSocket().use {
                    it.bind(address)
                    true
                }
            } catch (_: IOException) {
                false
            }
        if (!bound) return false
        return host == null || connectTargets(address).none { accepts(it) }
    }

    @Throws(IOException::class)
    fun getAvailableTcpPort(tag: Int = 0): Int =
        withSocketTag(tag) { ServerSocket(0).use { it.localPort } }

    /** A port free for both TCP and UDP, for a SOCKS5 listener whose UDP relay shares the port. */
    @Throws(IOException::class)
    fun getAvailableTcpUdpPort(tag: Int = 0): Int {
        repeat(MAX_PORT_TRIES) {
            val port = getAvailableTcpPort(tag)
            if (isUdpPortAvailable(port)) return port
        }
        throw IOException("No port free for both TCP and UDP")
    }

    @Throws(BackendException::class)
    suspend fun waitForUdpPortAvailable(port: Int, timeoutMs: Long = 3000L) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (isUdpPortAvailable(port)) return
            delay(50.milliseconds)
        }
        throw BackendException.ListenPortUnavailable(
            "UDP ListenPort $port is still in use after waiting $timeoutMs ms",
            port,
        )
    }

    /**
     * Whether a proxy listener can take the port, re-checking for a while as our own listeners from
     * a stopped tunnel close in the background.
     */
    suspend fun awaitProxyPortAvailable(
        port: Int,
        host: String,
        udp: Boolean,
        timeoutMs: Long = 1000L,
    ): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (true) {
            if (isTcpPortAvailable(port, host) && (!udp || isUdpPortAvailable(port, host))) {
                return true
            }
            if (System.currentTimeMillis() >= deadline) return false
            delay(50.milliseconds)
        }
    }

    /** With a host, also tests the addresses that overlap it. Otherwise the wildcard. */
    fun isUdpPortAvailable(port: Int, host: String? = null): Boolean {
        if (port !in 1..65_535) return false
        return overlapping(host, port).all { address ->
            try {
                DatagramSocket(address).use { true }
            } catch (_: SocketException) {
                false
            }
        }
    }

    // A specific address and the wildcard can share a port on Windows and macOS, so a UDP
    // listener on either counts as a conflict. An unrelated address on Linux and Windows also does,
    // as their wildcard bind fails on any address.
    private fun overlapping(host: String?, port: Int): List<InetSocketAddress> {
        val bind = bindAddress(host, port) ?: return emptyList()
        if (host == null) return listOf(bind)
        val address = bind.address
        val related =
            when {
                // Go listens on both families for ::
                address.isAnyLocalAddress && address is Inet6Address ->
                    listOf(IPV4_ANY, IPV4_LOOPBACK)
                address.isAnyLocalAddress -> listOf(IPV4_LOOPBACK)
                address is Inet4Address -> listOf(IPV4_ANY)
                else -> listOf(IPV6_ANY)
            }
        return listOf(bind) + related.map { InetSocketAddress(it, port) }
    }

    // An address that can't be parsed is left for the listener itself to reject
    private fun bindAddress(host: String?, port: Int): InetSocketAddress? {
        if (host == null) return InetSocketAddress(port)
        return try {
            InetSocketAddress(InetAddress.getByName(host.removeSurrounding("[", "]")), port)
        } catch (_: UnknownHostException) {
            null
        }
    }

    // Where local clients of a listener on this address connect
    private fun connectTargets(bind: InetSocketAddress): List<InetSocketAddress> {
        val address = bind.address
        val targets =
            when {
                !address.isAnyLocalAddress -> listOf(address)
                address is Inet6Address -> listOf(IPV6_LOOPBACK, IPV4_LOOPBACK)
                else -> listOf(IPV4_LOOPBACK)
            }
        return targets.map { InetSocketAddress(it, bind.port) }
    }

    private fun accepts(address: InetSocketAddress): Boolean =
        try {
            Socket().use {
                it.connect(address, CONNECT_TIMEOUT_MS)
                true
            }
        } catch (_: IOException) {
            false
        }

    private const val CONNECT_TIMEOUT_MS = 300
    private val IPV4_ANY = InetAddress.getByAddress(byteArrayOf(0, 0, 0, 0))
    private val IPV4_LOOPBACK = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    private val IPV6_ANY = InetAddress.getByAddress(ByteArray(16))
    private val IPV6_LOOPBACK = InetAddress.getByAddress(ByteArray(16).also { it[15] = 1 })
}
