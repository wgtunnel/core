package com.wgtunnel.backend.split

internal object DesktopAppSplitNative {
    /** Applies the rules JSON, or clears them when it's empty. 0 on success. */
    /** @param rulesJson UTF-8, empty to clear. */
    @JvmStatic external fun setAppSplit(rulesJson: ByteArray): Int

    @JvmStatic external fun getAppSplitSupport(): String
}
