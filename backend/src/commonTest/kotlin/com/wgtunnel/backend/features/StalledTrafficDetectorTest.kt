package com.wgtunnel.backend.features

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class StalledTrafficDetectorTest {

    private fun detector() =
        StalledTrafficDetector(window = 60.seconds, threshold = 2, minSpacing = 10.seconds)

    @Test
    fun `quick recoveries every 16 seconds are a stall from the second one`() {
        val d = detector()
        assertFalse(d.onSnapshot(failureCount = 0, healthy = true, nowMs = 0))
        assertFalse(d.onSnapshot(failureCount = 1, healthy = true, nowMs = 16_000))
        assertTrue(d.onSnapshot(failureCount = 2, healthy = true, nowMs = 32_000))
    }

    @Test
    fun `defaults catch a stall on the second recovery`() {
        val d = StalledTrafficDetector()
        d.onSnapshot(0, healthy = true, nowMs = 0)
        assertFalse(d.onSnapshot(1, healthy = true, nowMs = 16_000))
        assertTrue(d.onSnapshot(2, healthy = true, nowMs = 32_000))
    }

    @Test
    fun `spread out quick recoveries are not a stall`() {
        val d = detector()
        d.onSnapshot(0, healthy = true, nowMs = 0)
        assertFalse(d.onSnapshot(1, healthy = true, nowMs = 10_000))
        // the first one has left the window
        assertFalse(d.onSnapshot(2, healthy = true, nowMs = 75_000))
        assertFalse(d.onSnapshot(3, healthy = true, nowMs = 140_000))
    }

    @Test
    fun `recoveries a few seconds apart count as one`() {
        val d = detector()
        d.onSnapshot(0, healthy = true, nowMs = 0)
        // a network switch: two flips three seconds apart
        assertFalse(d.onSnapshot(1, healthy = true, nowMs = 5_000))
        assertFalse(d.onSnapshot(2, healthy = true, nowMs = 8_000))
        // a real second flag a WireGuard timer later still counts
        assertTrue(d.onSnapshot(3, healthy = true, nowMs = 21_000))
    }

    @Test
    fun `several recoveries seen at once count as one`() {
        val d = detector()
        d.onSnapshot(0, healthy = true, nowMs = 0)
        assertFalse(d.onSnapshot(3, healthy = true, nowMs = 40_000))
        assertTrue(d.onSnapshot(4, healthy = true, nowMs = 56_000))
    }

    @Test
    fun `no stall is reported while the tunnel is unhealthy`() {
        val d = detector()
        d.onSnapshot(0, healthy = true, nowMs = 0)
        d.onSnapshot(1, healthy = true, nowMs = 16_000)
        assertFalse(d.onSnapshot(2, healthy = false, nowMs = 32_000))
        // back to Healthy within the window, still stalled
        assertTrue(d.onSnapshot(2, healthy = true, nowMs = 32_050))
    }

    @Test
    fun `first snapshot only sets the baseline`() {
        val d = detector()
        // a tunnel already counting when the job starts
        assertFalse(d.onSnapshot(5, healthy = true, nowMs = 0))
        assertFalse(d.onSnapshot(6, healthy = true, nowMs = 16_000))
    }

    @Test
    fun `reset forgets earlier recoveries`() {
        val d = detector()
        d.onSnapshot(0, healthy = true, nowMs = 0)
        d.onSnapshot(1, healthy = true, nowMs = 16_000)
        d.onSnapshot(2, healthy = true, nowMs = 32_000)
        d.reset()
        assertFalse(d.onSnapshot(3, healthy = true, nowMs = 48_000))
        assertTrue(d.onSnapshot(4, healthy = true, nowMs = 64_000))
    }

    @Test
    fun `a recreated tunnel restarts the count`() {
        val d = detector()
        d.onSnapshot(0, healthy = true, nowMs = 0)
        d.onSnapshot(1, healthy = true, nowMs = 16_000)
        // counter back to zero after the tunnel was recreated
        assertFalse(d.onSnapshot(0, healthy = true, nowMs = 25_000))
        assertFalse(d.onSnapshot(1, healthy = true, nowMs = 36_000))
    }
}
