package com.wgtunnel.backend.model.split

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Desktop per-app rules for the VPN tunnels: which apps use the tunnel, and which reach nothing at
 * all. The daemon enforces them in each VPN tunnel's packet path while it's up.
 *
 * @param mode [Mode.INCLUDE] tunnels only [apps]; [Mode.EXCLUDE] tunnels everything but them; null
 *   splits nothing, for rules that only block.
 * @param block apps cut off from the network, with or without a split. Blocking wins over [apps].
 */
@Serializable
data class AppSplit(
    val mode: Mode? = null,
    val apps: List<AppMatch> = emptyList(),
    val block: List<AppMatch> = emptyList(),
) {
    init {
        require(mode != null || apps.isEmpty()) { "apps without a mode" }
    }

    @Serializable
    enum class Mode {
        @SerialName("include") INCLUDE,
        @SerialName("exclude") EXCLUDE,
    }
}

/**
 * One app identity. [kind] is a string, not an enum, so a daemon older than its client skips kinds
 * it doesn't know instead of rejecting the whole rule set.
 */
@Serializable
data class AppMatch(val kind: String, val value: String) {
    companion object {
        /**
         * An executable's absolute path: the file itself (Linux resolves links), or on macOS and
         * Windows also a folder, matching every program inside it, such as an app bundle.
         */
        const val EXECUTABLE = "exe"

        /** Linux: a desktop entry id (org.mozilla.firefox), matched by its systemd app scope. */
        const val DESKTOP = "desktop"

        /** Linux: a Flatpak app id (io.mpv.Mpv), matched by its app-flatpak-* scope. */
        const val FLATPAK = "flatpak"

        /** Linux: a snap name (httpie), matched by its snap.<name>.* scope. */
        const val SNAP = "snap"

        fun executable(path: String) = AppMatch(EXECUTABLE, path)

        fun desktop(id: String) = AppMatch(DESKTOP, id)

        fun flatpak(id: String) = AppMatch(FLATPAK, id)

        fun snap(name: String) = AppMatch(SNAP, name)
    }
}

/** Whether this host can enforce [AppSplit], and why not when it can't. */
@Serializable
data class AppSplitSupport(val supported: Boolean, val reason: Reason? = null) {
    @Serializable
    enum class Reason {
        @SerialName("unsupported_os") UNSUPPORTED_OS,
        @SerialName("not_implemented") NOT_IMPLEMENTED,
        @SerialName("unknown") UNKNOWN,
    }
}
