package com.wgtunnel.backend.split

import co.touchlab.kermit.Logger
import com.wgtunnel.backend.model.split.AppSplit
import com.wgtunnel.backend.model.split.AppSplitSupport
import kotlinx.serialization.json.Json

/** Desktop per-app split tunneling, enforced by the native backend. */
object DesktopAppSplit {
    private val log = Logger.withTag("AppSplit")
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    /** Whether this host can enforce app rules. Needs the native backend loaded. */
    fun support(): AppSplitSupport = runCatching {
        json.decodeFromString<AppSplitSupport>(DesktopAppSplitNative.getAppSplitSupport())
    }
        .getOrElse {
            log.w(it) { "Failed to read app split support" }
            AppSplitSupport(supported = false, reason = AppSplitSupport.Reason.UNKNOWN)
        }

    internal fun apply(rules: AppSplit?): Boolean = runCatching {
        DesktopAppSplitNative.setAppSplit(
            (rules?.let { json.encodeToString(it) } ?: "").encodeToByteArray(),
        ) == 0
    }
        .getOrElse {
            log.e(it) { "Failed to apply app split rules" }
            false
        }
}
