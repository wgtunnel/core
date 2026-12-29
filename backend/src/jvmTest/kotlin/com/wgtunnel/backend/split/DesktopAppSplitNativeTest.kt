package com.wgtunnel.backend.split

import com.wgtunnel.backend.loadBackendNativeLibrary
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

/**
 * Calls the real native library through JNI, so a signature mismatch fails here, not at runtime.
 */
class DesktopAppSplitNativeTest {

    // The build makes the library before compiling, so it must load
    private fun loaded() =
        check(loadBackendNativeLibrary()) { "native backend library didn't load" }

    @Test
    fun `rules go through as UTF-8 bytes`() {
        loaded()
        val path =
            if (System.getProperty("os.name").startsWith("Windows"))
                "C:\\\\Apps\\\\тест 😀\\\\a.exe"
            else "/opt/тест 😀/a"
        val rules = """{"mode":"exclude","apps":[{"kind":"exe","value":"$path"}]}"""
        try {
            assertEquals(0, DesktopAppSplitNative.setAppSplit(rules.encodeToByteArray()))
        } finally {
            assertEquals(0, DesktopAppSplitNative.setAppSplit(ByteArray(0)))
        }
    }

    @Test
    fun `invalid rules are refused`() {
        loaded()
        assertNotEquals(
            0,
            DesktopAppSplitNative.setAppSplit("""{"mode":"sideways"}""".encodeToByteArray()),
        )
        // Only the given length is read: the bytes after a valid prefix aren't part of it
        val bytes = """{"mode":"exclude","apps":[]}""".encodeToByteArray()
        assertNotEquals(0, DesktopAppSplitNative.setAppSplit(bytes.copyOf(bytes.size - 1)))
        assertEquals(0, DesktopAppSplitNative.setAppSplit(ByteArray(0)))
    }

    @Test
    fun `support report comes back`() {
        loaded()
        val support = DesktopAppSplitNative.getAppSplitSupport()
        assert(support.startsWith("{")) { support }
    }
}
