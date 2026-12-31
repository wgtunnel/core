package com.wgtunnel.backend.ping

import kotlin.math.sqrt

/**
 * Round trips in milliseconds over [transmitted] echo requests, of the [received] that came back.
 */
data class PingStats(
    val transmitted: Int,
    val received: Int = 0,
    val rttMin: Double = 0.0,
    val rttAvg: Double = 0.0,
    val rttMax: Double = 0.0,
    val rttStddev: Double = 0.0,
) {
    val isReachable: Boolean
        get() = received > 0

    /** Percentage of the requests that got no reply. */
    val packetLoss: Double
        get() = if (transmitted == 0) 0.0 else (transmitted - received) * 100.0 / transmitted

    companion object {
        fun of(transmitted: Int, rtts: List<Double>): PingStats {
            if (rtts.isEmpty()) return PingStats(transmitted)
            val avg = rtts.average()
            return PingStats(
                transmitted = transmitted,
                received = rtts.size,
                rttMin = rtts.min(),
                rttAvg = avg,
                rttMax = rtts.max(),
                rttStddev = sqrt(rtts.sumOf { (it - avg) * (it - avg) } / rtts.size),
            )
        }
    }
}
