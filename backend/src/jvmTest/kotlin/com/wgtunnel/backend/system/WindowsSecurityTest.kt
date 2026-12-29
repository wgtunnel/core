package com.wgtunnel.backend.system

import kotlin.test.Test
import kotlin.test.assertEquals

class WindowsSecurityTest {
    @Test
    fun `dacl lines parse into entries`() {
        val text =
            "A\t0x0\t0x1f01ff\tS-1-5-18\n" +
                "AI\t0x13\t0x1200a9\tS-1-5-32-545\n" +
                "D\t0x0\t0x10000\tS-1-1-0\n" +
                "garbage\n" +
                "A\t0xzz\t0x1\tS-1-5-11\n"
        assertEquals(
            listOf(
                WindowsSecurity.Ace(true, false, 0, 0x1f01ff, "S-1-5-18"),
                WindowsSecurity.Ace(true, true, 0x13, 0x1200a9, "S-1-5-32-545"),
                WindowsSecurity.Ace(false, false, 0, 0x10000, "S-1-1-0"),
            ),
            WindowsSecurity.parse(text),
        )
    }

    @Test
    fun `generic rights above the sign bit survive`() {
        assertEquals(0x10000000, WindowsSecurity.parse("A\t0x0\t0x10000000\tS-1-1-0").single().mask)
        assertEquals(
            0x80000000.toInt(),
            WindowsSecurity.parse("A\t0x0\t0x80000000\tS-1-1-0").single().mask,
        )
    }
}
