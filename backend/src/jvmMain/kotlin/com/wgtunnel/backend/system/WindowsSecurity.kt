package com.wgtunnel.backend.system

import com.wgtunnel.backend.loadBackendNativeLibrary

// UTF-8 bytes both ways: JNI's modified UTF-8 garbles characters outside the BMP, which a path or
// account name may hold.
internal object WindowsSecurityNative {
    @JvmStatic external fun currentUserSid(): ByteArray?

    @JvmStatic external fun fileDacl(path: ByteArray): ByteArray?

    @JvmStatic
    external fun setFileDacl(path: ByteArray, sddl: ByteArray, replace: Boolean): ByteArray?

    @JvmStatic external fun bootId(): Long

    @JvmStatic external fun profiles(): ByteArray?
}

/**
 * Account, file ACL and registry reads through the native backend, so the apps start no `whoami`,
 * `icacls` or `reg` process. Windows only: elsewhere every call returns null or fails.
 */
object WindowsSecurity {
    private val isWindows = System.getProperty("os.name").orEmpty().lowercase().contains("win")

    /** Whether the native backend loaded. Callers may fall back to the system tools without it. */
    val available by lazy { isWindows && loadBackendNativeLibrary() }

    /** One DACL entry. [mask] holds the access rights, [flags] the ACE header flags. */
    data class Ace(
        val allow: Boolean,
        val inherited: Boolean,
        val flags: Int,
        val mask: Int,
        val sid: String,
    )

    /** SID of the account this process runs as, from its token (the user's own when elevated). */
    fun currentUserSid(): String? = call {
        WindowsSecurityNative.currentUserSid()
    }
        ?.decodeToString()
        ?.takeIf { it.isNotBlank() }

    /** [path]'s DACL in order, read from the path itself and never a link's target. */
    fun dacl(path: String): List<Ace>? = call {
        WindowsSecurityNative.fileDacl(path.encodeToByteArray())
    }
        ?.decodeToString()
        ?.let(::parse)

    /**
     * Applies the allow entries of [sddl] (`D:(A;OICI;FA;;;SY)…`) to [path] itself. [replace]: they
     * become the whole DACL, no longer inheriting the parent's. Otherwise they're granted on top of
     * the current entries.
     *
     * @throws IllegalStateException with the OS error if it fails
     */
    fun setDacl(path: String, sddl: String, replace: Boolean) {
        check(available) { "Native backend unavailable" }
        val error =
            WindowsSecurityNative.setFileDacl(
                path.encodeToByteArray(),
                sddl.encodeToByteArray(),
                replace,
            )
        check(error == null) { "Setting the ACL of $path failed: ${error?.decodeToString()}" }
    }

    /** The kernel's boot counter, or null. */
    fun bootId(): Long? = call { WindowsSecurityNative.bootId() }?.takeIf { it >= 0 }

    /** Registered profiles: registry subkey (a SID, or `<sid>.bak`) to expanded profile path. */
    fun profiles(): Map<String, String>? = call {
        WindowsSecurityNative.profiles()
    }
        ?.decodeToString()
        ?.lineSequence()
        ?.mapNotNull { line ->
            val tab = line.indexOf('\t')
            if (tab <= 0) null else line.substring(0, tab) to line.substring(tab + 1)
        }
        ?.toMap()

    private inline fun <T> call(block: () -> T): T? =
        if (!available) null else runCatching { block() }.getOrNull()

    // "A|D[I]\t0x<flags>\t0x<mask>\t<sid>" per line
    internal fun parse(text: String): List<Ace> =
        text
            .lineSequence()
            .filter { it.isNotBlank() }
            .mapNotNull { line ->
                val parts = line.split('\t')
                if (parts.size != 4) return@mapNotNull null
                Ace(
                    allow = parts[0].startsWith("A"),
                    inherited = parts[0].endsWith("I"),
                    flags = parts[1].removePrefix("0x").toIntOrNull(16) ?: return@mapNotNull null,
                    mask =
                        parts[2].removePrefix("0x").toLongOrNull(16)?.toInt()
                            ?: return@mapNotNull null,
                    sid = parts[3],
                )
            }
            .toList()
}
