package com.wgtunnel.backend.features

import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * Detects a tunnel whose handshakes complete but whose data gets no answer.
 *
 * WireGuard reports a handshake failure each time it sent data and heard nothing back for
 * 15 seconds, then starts a new handshake. When a path drops the data but still passes the small
 * handshake packets (a router's NAT loopback, a stale mapping), that handshake completes at once
 * and the tunnel reads Healthy again a few milliseconds later. The failure-recovery episode then
 * ends before its bounce delay every time, so the tunnel stays up with no traffic and no warning.
 *
 * This shows as a steady run of HandshakeFailure → Healthy flips that heal within milliseconds,
 * about one every 16 seconds. [onSnapshot] reports a stall once [threshold] of these quick
 * recoveries land within [window] while the tunnel reads Healthy. It reads them from a counter
 * that only goes up, so a flip too short for a state flow to deliver is still counted. A real
 * outage, where handshakes keep failing, is left to the failure-recovery episode.
 *
 * Recoveries less than [minSpacing] apart count as one. Two recoveries a full WireGuard timer
 * apart mean a fresh handshake completed and still no data came back for another 15 seconds,
 * which a lossy but working path rarely does: it recovers on the first new handshake. A burst of
 * flips within a few seconds, as seen while the device switches networks, does not show that.
 */
internal class StalledTrafficDetector(
    private val window: Duration = DEFAULT_WINDOW,
    private val threshold: Int = DEFAULT_THRESHOLD,
    private val minSpacing: Duration = DEFAULT_MIN_SPACING,
) {
    init {
        require(threshold > 0) { "threshold must be positive" }
        require(window.isPositive()) { "window must be positive" }
        require(!minSpacing.isNegative()) { "minSpacing must not be negative" }
    }

    private val failuresAtMs = ArrayDeque<Long>()
    private var lastCount: Long? = null

    /**
     * @param failureCount how many HandshakeFailures healed at once so far, never lower unless
     *   the tunnel was recreated
     * @param healthy whether the tunnel reads Healthy right now
     * @param nowMs a monotonic clock in milliseconds
     * @return true when the tunnel looks stalled
     */
    fun onSnapshot(failureCount: Long, healthy: Boolean, nowMs: Long): Boolean {
        val previous = lastCount
        lastCount = failureCount
        when {
            previous == null -> Unit
            // A recreated tunnel starts its counter again
            failureCount < previous -> failuresAtMs.clear()
            // Several recoveries seen at once happened too close together to tell apart, so
            // they count as one
            failureCount > previous -> {
                val last = failuresAtMs.lastOrNull()
                if (last == null || nowMs - last >= minSpacing.inWholeMilliseconds) {
                    failuresAtMs.addLast(nowMs)
                }
            }
        }
        val cutoff = nowMs - window.inWholeMilliseconds
        while (failuresAtMs.isNotEmpty() && failuresAtMs.first() < cutoff) {
            failuresAtMs.removeFirst()
        }
        // An unhealthy tunnel is a real handshake failure, which the failure-recovery episode
        // already handles
        return healthy && failuresAtMs.size >= threshold
    }

    /** Forgets the failures seen so far, after acting on a stall. */
    fun reset() {
        failuresAtMs.clear()
    }

    companion object {
        /** WireGuard flags a silent peer every ~16 s, so two flags fit well inside a minute */
        val DEFAULT_WINDOW = 60.seconds
        const val DEFAULT_THRESHOLD = 2

        /** Below the ~16 s WireGuard timer, so two consecutive flags of a stall both count */
        val DEFAULT_MIN_SPACING = 10.seconds
    }
}
