package com.wgtunnel.backend.features

import com.wgtunnel.parser.ActiveConfig
import kotlin.time.Duration

/**
 * Fills in each peer's current speed from the change in its byte counters since the last poll.
 * Includes WireGuard's own overhead, a few percent.
 */
internal class PeerSpeeds {
    private class Counters(val rxBytes: Long, val txBytes: Long)

    private var last: Map<String, Counters> = emptyMap()
    private var lastAtMs = 0L

    /** Starts over, for when polls stop being back to back. */
    fun reset() {
        last = emptyMap()
    }

    fun apply(config: ActiveConfig, atMs: Long, interval: Duration): ActiveConfig {
        val previous = last
        val elapsedMs = atMs - lastAtMs
        last =
            config.peers.associate {
                it.publicKey to Counters(it.rxBytes ?: 0L, it.txBytes ?: 0L)
            }
        lastAtMs = atMs
        // A gap much longer than the interval would show an average instead of the current speed
        if (elapsedMs <= 0 || elapsedMs > interval.inWholeMilliseconds * 3) return config
        return config.copy(
            peers =
                config.peers.map { peer ->
                    val before = previous[peer.publicKey] ?: return@map peer
                    val rx = (peer.rxBytes ?: 0L) - before.rxBytes
                    val tx = (peer.txBytes ?: 0L) - before.txBytes
                    // Counters that went down mean the tunnel restarted
                    if (rx < 0 || tx < 0) return@map peer
                    peer.copy(
                        rxBytesPerSecond = rx * 1000 / elapsedMs,
                        txBytesPerSecond = tx * 1000 / elapsedMs,
                    )
                },
        )
    }
}
