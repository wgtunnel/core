package com.wgtunnel.backend.system

import com.wgtunnel.backend.loadBackendNativeLibrary

internal object FileOwnerNative {
    // UTF-8 bytes both ways: JNI's modified UTF-8 garbles characters outside the BMP.
    @JvmStatic external fun ownerSid(path: ByteArray): ByteArray?
}

/** Reads a file's owner SID through the native backend. Windows only. */
object FileOwner {
    private val isWindows = System.getProperty("os.name").orEmpty().lowercase().contains("win")
    private val available by lazy { isWindows && loadBackendNativeLibrary() }

    /** The owning SID of [path], or null if it can't be read or the platform isn't Windows. */
    fun sidOf(path: String): String? {
        if (!available) return null
        return runCatching { FileOwnerNative.ownerSid(path.encodeToByteArray()) }
            .getOrNull()
            ?.decodeToString()
            ?.takeIf { it.isNotBlank() }
    }
}
