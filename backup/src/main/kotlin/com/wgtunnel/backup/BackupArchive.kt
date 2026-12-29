package com.wgtunnel.backup

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import javax.crypto.BadPaddingException
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
data class BackupManifest(
    val platform: String,
    val schemaVersion: Int,
    val appVersionName: String,
    val encrypted: Boolean = false,
    // Absent in backups made before format 2
    val formatVersion: Int = 1,
    /**
     * The desktop operating system that made the backup ([BackupArchive.OS_LINUX],
     * [BackupArchive.OS_MACOS] or [BackupArchive.OS_WINDOWS]), as app rules only make sense there.
     * Null from Android, and from desktop backups that didn't record it, which restores treat as
     * another system.
     */
    val os: String? = null,
)

sealed interface DecodedBackup {
    class Ok(val database: ByteArray, val manifest: BackupManifest?) : DecodedBackup

    data object Invalid : DecodedBackup

    data object WrongPassword : DecodedBackup

    /** Made by a newer app, with a schema or format this one can't read */
    data object NewerVersion : DecodedBackup

    /** Made by the app on another platform */
    data object WrongPlatform : DecodedBackup
}

/**
 * A backup is a zip of `manifest.json` and the SQLite database. A password encrypts only the
 * database entry, with the manifest authenticated alongside it (see [BackupEnvelope]).
 *
 * Reading also accepts every format Android wrote before: a bare `.sqlite3`, a whole-file
 * `.sqlite3.aes`, and format v1 zips. Writing always produces format v2.
 */
object BackupArchive {
    const val PLATFORM_ANDROID = "android"
    const val PLATFORM_DESKTOP = "desktop"
    const val OS_LINUX = "linux"
    const val OS_MACOS = "macos"
    const val OS_WINDOWS = "windows"
    const val FORMAT_VERSION = 2
    const val MIN_PASSWORD_LENGTH = 10
    const val MAX_BACKUP_BYTES = 64 * 1024 * 1024

    private const val MANIFEST = "manifest.json"
    private const val DATABASE = "database.sqlite3"
    // Format v1 encrypted entry
    private const val DATABASE_LEGACY = "database.sqlite3.aes"
    // A new name, so older apps report an invalid file instead of a wrong password
    private const val DATABASE_ENCRYPTED = "database.sqlite3.enc"
    private val SQLITE_MAGIC = "SQLite format 3\u0000".encodeToByteArray()

    private val json = Json {
        encodeDefaults = true
        ignoreUnknownKeys = true
    }

    /** Counts characters as people see them, so emoji and accents aren't counted twice. */
    fun isPasswordLongEnough(password: String): Boolean =
        password.codePointCount(0, password.length) >= MIN_PASSWORD_LENGTH

    /**
     * Writes a format v2 backup. A blank [password] writes it unencrypted, anything else must pass
     * [isPasswordLongEnough].
     */
    fun write(out: OutputStream, database: ByteArray, manifest: BackupManifest, password: String?) {
        val secret = password?.takeIf { it.isNotBlank() }
        require(secret == null || isPasswordLongEnough(secret)) {
            "backup passwords need at least $MIN_PASSWORD_LENGTH characters"
        }
        val manifestBytes =
            json
                .encodeToString(
                    BackupManifest.serializer(),
                    manifest.copy(encrypted = secret != null, formatVersion = FORMAT_VERSION),
                )
                .encodeToByteArray()
        ZipOutputStream(out).use { zip ->
            zip.putNextEntry(ZipEntry(MANIFEST))
            zip.write(manifestBytes)
            zip.closeEntry()
            if (secret == null) {
                zip.putNextEntry(ZipEntry(DATABASE))
                zip.write(database)
            } else {
                zip.putNextEntry(ZipEntry(DATABASE_ENCRYPTED))
                zip.write(BackupEnvelope.seal(database, secret, manifestBytes))
            }
            zip.closeEntry()
        }
    }

    /**
     * Reads a backup for [platform]. [displayName] picks the format by extension, as format 1 files
     * were told apart that way. [appSchemaVersion] is this app's database version.
     */
    fun read(
        bytes: ByteArray,
        displayName: String?,
        password: String?,
        platform: String,
        appSchemaVersion: Int,
    ): DecodedBackup {
        if (bytes.size > MAX_BACKUP_BYTES) return DecodedBackup.Invalid
        val extension = extension(displayName) ?: return DecodedBackup.Invalid
        val secret = password?.takeIf { it.isNotBlank() }
        val unpacked =
            when (extension) {
                "zip" -> readZip(bytes, secret)
                "aes" -> {
                    if (secret == null) return DecodedBackup.Invalid
                    val clear = legacyDecrypt(bytes, secret) ?: return DecodedBackup.WrongPassword
                    Unpacked(clear)
                }
                "sqlite3" -> {
                    if (secret != null) return DecodedBackup.Invalid
                    Unpacked(bytes)
                }
                else -> return DecodedBackup.Invalid
            }
        val database = unpacked.database ?: return unpacked.failure ?: DecodedBackup.Invalid
        val manifest = unpacked.manifest
        // Before manifests, only Android made backups
        val backupPlatform = manifest?.platform ?: PLATFORM_ANDROID
        if (backupPlatform != platform) return DecodedBackup.WrongPlatform
        val userVersion = sqliteUserVersion(database) ?: return DecodedBackup.Invalid
        if (manifest != null && manifest.schemaVersion != userVersion) return DecodedBackup.Invalid
        if (userVersion > appSchemaVersion) return DecodedBackup.NewerVersion
        return DecodedBackup.Ok(database, manifest)
    }

    /**
     * A zip backup's manifest, read without a password, so the restore dialog can describe the
     * backup before one is given. Unauthenticated: decisions use the manifest [read] returns.
     */
    fun peekManifest(bytes: ByteArray, displayName: String?): BackupManifest? {
        if (extension(displayName) != "zip" || bytes.size > MAX_BACKUP_BYTES) return null
        return runCatching {
            ZipInputStream(ByteArrayInputStream(bytes)).use { zip ->
                generateSequence { zip.nextEntry }
                    .firstOrNull { it.name == MANIFEST }
                    ?.let { readEntry(zip) }
                    ?.let {
                        json.decodeFromString(BackupManifest.serializer(), it.decodeToString())
                    }
            }
        }
            .getOrNull()
    }

    /** Whether [read] needs a password for this file, so it can be asked for after picking it. */
    fun isEncrypted(bytes: ByteArray, displayName: String?): Boolean =
        when (extension(displayName)) {
            "aes" -> true
            "zip" ->
                runCatching {
                        ZipInputStream(ByteArrayInputStream(bytes)).use { zip ->
                            generateSequence { zip.nextEntry }
                                .any { it.name == DATABASE_LEGACY || it.name == DATABASE_ENCRYPTED }
                        }
                    }
                    .getOrDefault(false)
            else -> false
        }

    /** The database's `user_version`, or null when [bytes] isn't a SQLite file. */
    fun sqliteUserVersion(bytes: ByteArray): Int? {
        if (bytes.size < 64) return null
        if (!bytes.copyOfRange(0, SQLITE_MAGIC.size).contentEquals(SQLITE_MAGIC)) return null
        return ByteBuffer.wrap(bytes).getInt(60)
    }

    private fun readZip(bytes: ByteArray, password: String?): Unpacked {
        var manifestBytes: ByteArray? = null
        var database: ByteArray? = null
        var databaseName: String? = null
        try {
            ZipInputStream(ByteArrayInputStream(bytes)).use { zip ->
                while (true) {
                    val entry = zip.nextEntry ?: break
                    val name = entry.name
                    val data = readEntry(zip) ?: return Unpacked(failure = DecodedBackup.Invalid)
                    when (name) {
                        MANIFEST -> {
                            if (manifestBytes != null) {
                                return Unpacked(failure = DecodedBackup.Invalid)
                            }
                            manifestBytes = data
                        }
                        DATABASE,
                        DATABASE_LEGACY,
                        DATABASE_ENCRYPTED -> {
                            if (database != null) return Unpacked(failure = DecodedBackup.Invalid)
                            database = data
                            databaseName = name
                        }
                        else -> return Unpacked(failure = DecodedBackup.Invalid)
                    }
                }
            }
        } catch (_: java.io.IOException) {
            // ZipException, and EOFException from a truncated file
            return Unpacked(failure = DecodedBackup.Invalid)
        }
        val rawManifest = manifestBytes ?: return Unpacked(failure = DecodedBackup.Invalid)
        val payload = database ?: return Unpacked(failure = DecodedBackup.Invalid)
        val manifest =
            runCatching {
                json.decodeFromString(BackupManifest.serializer(), rawManifest.decodeToString())
            }
                .getOrNull() ?: return Unpacked(failure = DecodedBackup.Invalid)
        if (manifest.formatVersion > FORMAT_VERSION) {
            return Unpacked(failure = DecodedBackup.NewerVersion)
        }

        val encryptedEntry = databaseName != DATABASE
        if (manifest.encrypted != encryptedEntry) return Unpacked(failure = DecodedBackup.Invalid)
        if (!encryptedEntry) {
            if (password != null) return Unpacked(failure = DecodedBackup.Invalid)
            return Unpacked(payload, manifest)
        }
        if (password == null) return Unpacked(failure = DecodedBackup.Invalid)
        val clear =
            when (databaseName) {
                DATABASE_LEGACY -> {
                    if (manifest.formatVersion != 1) {
                        return Unpacked(failure = DecodedBackup.Invalid)
                    }
                    legacyDecrypt(payload, password)
                }
                else -> {
                    if (manifest.formatVersion < 2) return Unpacked(failure = DecodedBackup.Invalid)
                    try {
                        BackupEnvelope.open(payload, password, rawManifest)
                    } catch (_: BackupEnvelope.MalformedException) {
                        return Unpacked(failure = DecodedBackup.Invalid)
                    }
                }
            } ?: return Unpacked(failure = DecodedBackup.WrongPassword)
        return Unpacked(clear, manifest)
    }

    private fun legacyDecrypt(data: ByteArray, password: String): ByteArray? =
        try {
            LegacyCipher.decrypt(data, password)
        } catch (_: BadPaddingException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }

    private fun readEntry(zip: ZipInputStream): ByteArray? {
        val out = ByteArrayOutputStream()
        val chunk = ByteArray(DEFAULT_BUFFER_SIZE)
        var total = 0
        while (true) {
            val read = zip.read(chunk)
            if (read < 0) break
            total += read
            if (total > MAX_BACKUP_BYTES) return null
            out.write(chunk, 0, read)
        }
        return out.toByteArray()
    }

    private fun extension(name: String?): String? {
        if (name.isNullOrBlank()) return null
        val dot = name.lastIndexOf('.')
        if (dot < 0 || dot == name.length - 1) return ""
        return name.substring(dot + 1).lowercase(Locale.US)
    }

    private class Unpacked(
        val database: ByteArray? = null,
        val manifest: BackupManifest? = null,
        val failure: DecodedBackup? = null,
    )
}
