package com.wgtunnel.backend.features

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class StalledTrafficDetectorTest {

    private fun detector() = StalledTrafficDetector(window = 60.seconds, threshold = 3)

    @Test
    fun `quick recoveries every 16 seconds are a stall from the third one`() {
        val d = detector()
        assertFalse(d.onSnapshot(failureCount = 0, healthy = true, nowMs = 0))
        assertFalse(d.onSnapshot(failureCount = 1, healthy = true, nowMs = 16_000))
        assertFalse(d.onSnapshot(failureCount = 2, healthy = true, nowMs = 32_000))
        assertTrue(d.onSnapshot(failureCount = 3, healthy = true, nowMs = 48_000))
    }

    @Test
    fun `spread out quick recoveries are not a stall`() {
        val d = detector()
        d.onSnapshot(0, healthy = true, nowMs = 0)
        assertFalse(d.onSnapshot(1, healthy = true, nowMs = 10_000))
        assertFalse(d.onSnapshot(2, healthy = true, nowMs = 50_000))
        // the first one has left the window
        assertFalse(d.onSnapshot(3, healthy = true, nowMs = 80_000))
    }

    @Test
    fun `no stall is reported while the tunnel is unhealthy`() {
        val d = detector()
        d.onSnapshot(0, healthy = true, nowMs = 0)
        d.onSnapshot(1, healthy = true, nowMs = 16_000)
        d.onSnapshot(2, healthy = true, nowMs = 32_000)
        assertFalse(d.onSnapshot(3, healthy = false, nowMs = 48_000))
        // back to Healthy within the window, still stalled
        assertTrue(d.onSnapshot(3, healthy = true, nowMs = 48_050))
    }

    @Test
    fun `counts recoveries a state flow skipped`() {
        val d = detector()
        d.onSnapshot(0, healthy = true, nowMs = 0)
        assertTrue(d.onSnapshot(3, healthy = true, nowMs = 40_000))
    }

    @Test
    fun `first snapshot only sets the baseline`() {
        val d = detector()
        // a tunnel already counting when the job starts
        assertFalse(d.onSnapshot(5, healthy = true, nowMs = 0))
        assertFalse(d.onSnapshot(6, healthy = true, nowMs = 1_000))
    }

    @Test
    fun `reset forgets earlier recoveries`() {
        val d = detector()
        d.onSnapshot(0, healthy = true, nowMs = 0)
        d.onSnapshot(3, healthy = true, nowMs = 30_000)
        d.reset()
        assertFalse(d.onSnapshot(4, healthy = true, nowMs = 46_000))
        assertFalse(d.onSnapshot(5, healthy = true, nowMs = 62_000))
        assertTrue(d.onSnapshot(6, healthy = true, nowMs = 78_000))
    }

    @Test
    fun `a recreated tunnel restarts the count`() {
        val d = detector()
        d.onSnapshot(0, healthy = true, nowMs = 0)
        d.onSnapshot(2, healthy = true, nowMs = 20_000)
        // counter back to zero after the tunnel was recreated
        assertFalse(d.onSnapshot(0, healthy = true, nowMs = 25_000))
        assertFalse(d.onSnapshot(1, healthy = true, nowMs = 30_000))
    }
}
