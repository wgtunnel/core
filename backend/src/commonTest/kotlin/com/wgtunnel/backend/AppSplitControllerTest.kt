package com.wgtunnel.backend

import com.wgtunnel.backend.model.split.AppMatch
import com.wgtunnel.backend.model.split.AppSplit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class AppSplitControllerTest {
    private val exclude =
        AppSplit(AppSplit.Mode.EXCLUDE, listOf(AppMatch.executable("/usr/bin/steam")))
    private val include = AppSplit(AppSplit.Mode.INCLUDE, listOf(AppMatch.flatpak("io.mpv.Mpv")))

    private class Recorder(var succeed: Boolean = true) {
        val calls = mutableListOf<AppSplit?>()

        fun apply(rules: AppSplit?): Boolean {
            calls += rules
            return succeed
        }
    }

    @Test
    fun appliesOnStartAndClearsOnStop() {
        val r = Recorder()
        val c = AppSplitController(r::apply)
        c.sync(listOf(1L to exclude), killSwitchEnabled = false)
        c.sync(emptyList(), killSwitchEnabled = false)
        assertEquals(listOf(exclude, null), r.calls)
    }

    @Test
    fun unchangedRulesAreNotReapplied() {
        val r = Recorder()
        val c = AppSplitController(r::apply)
        c.sync(listOf(1L to exclude), killSwitchEnabled = false)
        // A bounce restarts the tunnel with the same rules
        c.sync(listOf(2L to exclude), killSwitchEnabled = false)
        assertEquals(listOf<AppSplit?>(exclude), r.calls)
    }

    @Test
    fun newestTunnelWins() {
        val r = Recorder()
        val c = AppSplitController(r::apply)
        c.sync(listOf(5L to include, 3L to exclude), killSwitchEnabled = false)
        assertEquals(listOf<AppSplit?>(include), r.calls)
    }

    @Test
    fun killSwitchKeepsRulesWithNoTunnelUntilItIsDisabled() {
        val r = Recorder()
        val c = AppSplitController(r::apply)
        c.sync(listOf(1L to include), killSwitchEnabled = true)
        c.sync(emptyList(), killSwitchEnabled = true)
        assertEquals(listOf<AppSplit?>(include), r.calls)
        c.sync(emptyList(), killSwitchEnabled = false)
        assertEquals(listOf(include, null), r.calls)
    }

    @Test
    fun tunnelWithoutRulesClearsEvenUnderKillSwitch() {
        val r = Recorder()
        val c = AppSplitController(r::apply)
        c.sync(listOf(1L to exclude), killSwitchEnabled = true)
        c.sync(listOf(2L to null), killSwitchEnabled = true)
        assertEquals(listOf(exclude, null), r.calls)
    }

    @Test
    fun failedApplyIsRetriedOnNextSync() {
        val r = Recorder(succeed = false)
        val c = AppSplitController(r::apply)
        assertEquals(false, c.sync(listOf(1L to exclude), killSwitchEnabled = false))
        r.succeed = true
        assertEquals(true, c.sync(listOf(1L to exclude), killSwitchEnabled = false))
        c.sync(listOf(1L to exclude), killSwitchEnabled = false)
        assertEquals(listOf<AppSplit?>(exclude, exclude), r.calls)
    }

    @Test
    fun blockOnlyRulesApply() {
        val r = Recorder()
        val c = AppSplitController(r::apply)
        val block = AppSplit(block = listOf(AppMatch.executable("/usr/bin/telemetry")))
        c.sync(listOf(1L to block), killSwitchEnabled = false)
        assertEquals(listOf<AppSplit?>(block), r.calls)
    }

    @Test
    fun appsWithoutAModeAreRejected() {
        assertFailsWith<IllegalArgumentException> {
            AppSplit(apps = listOf(AppMatch.executable("/usr/bin/steam")))
        }
    }
}
