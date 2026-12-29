package com.wgtunnel.backup

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

class BackupArchiveTest {

    private val password = "correct horse battery"
    private val database = fakeDatabase(10)
    private val manifest =
        BackupManifest(
            platform = BackupArchive.PLATFORM_DESKTOP,
            schemaVersion = 10,
            appVersionName = "2.9.0",
        )

    private fun fakeDatabase(userVersion: Int): ByteArray {
        val bytes = ByteArray(4096) { (it % 251).toByte() }
        "SQLite format 3\u0000".encodeToByteArray().copyInto(bytes)
        ByteBuffer.wrap(bytes).putInt(60, userVersion)
        return bytes
    }

    private fun backup(password: String?, manifest: BackupManifest = this.manifest): ByteArray =
        ByteArrayOutputStream()
            .also { BackupArchive.write(it, database, manifest, password) }
            .toByteArray()

    private fun read(
        bytes: ByteArray,
        password: String?,
        name: String = "backup.zip",
        platform: String = BackupArchive.PLATFORM_DESKTOP,
        schema: Int = 10,
    ) = BackupArchive.read(bytes, name, password, platform, schema)

    private fun entries(zip: ByteArray): Map<String, ByteArray> = buildMap {
        ZipInputStream(ByteArrayInputStream(zip)).use {
            while (true) {
                val entry = it.nextEntry ?: break
                put(entry.name, it.readBytes())
            }
        }
    }

    private fun zipOf(entries: Map<String, ByteArray>): ByteArray =
        ByteArrayOutputStream()
            .also { out ->
                ZipOutputStream(out).use { zip ->
                    entries.forEach { (name, data) ->
                        zip.putNextEntry(ZipEntry(name))
                        zip.write(data)
                        zip.closeEntry()
                    }
                }
            }
            .toByteArray()

    private fun fixture(name: String): ByteArray =
        checkNotNull(javaClass.getResourceAsStream("/fixtures/$name")) { name }.readBytes()

    @Test
    fun `encrypted backup round trips`() {
        val result = read(backup(password), password)
        assertIs<DecodedBackup.Ok>(result)
        assertContentEquals(database, result.database)
        assertEquals(BackupArchive.FORMAT_VERSION, result.manifest?.formatVersion)
        assertTrue(result.manifest?.encrypted == true)
    }

    @Test
    fun `plain backup round trips`() {
        val result = read(backup(null), null)
        assertIs<DecodedBackup.Ok>(result)
        assertContentEquals(database, result.database)
    }

    @Test
    fun `encrypted backups use an entry older apps reject`() {
        val names = entries(backup(password)).keys
        assertEquals(setOf("manifest.json", "database.sqlite3.enc"), names)
    }

    @Test
    fun `wrong password is reported`() {
        assertEquals(DecodedBackup.WrongPassword, read(backup(password), "not the password"))
    }

    @Test
    fun `missing password for an encrypted backup is invalid`() {
        assertEquals(DecodedBackup.Invalid, read(backup(password), null))
    }

    @Test
    fun `edited manifest fails authentication`() {
        val files = entries(backup(password)).toMutableMap()
        files["manifest.json"] =
            files
                .getValue("manifest.json")
                .decodeToString()
                .replace("\"2.9.0\"", "\"9.9.9\"")
                .encodeToByteArray()
        assertEquals(DecodedBackup.WrongPassword, read(zipOf(files), password))
    }

    @Test
    fun `edited envelope header fails authentication`() {
        val files = entries(backup(password)).toMutableMap()
        val sealed = files.getValue("database.sqlite3.enc").copyOf()
        // A salt byte, after magic, version, KDF id, memory, passes, lanes and salt length
        sealed[17] = (sealed[17].toInt() xor 1).toByte()
        files["database.sqlite3.enc"] = sealed
        assertEquals(DecodedBackup.WrongPassword, read(zipOf(files), password))
    }

    private fun withMemoryKiB(memoryKiB: Int): ByteArray {
        val files = entries(backup(password)).toMutableMap()
        val sealed = files.getValue("database.sqlite3.enc").copyOf()
        ByteBuffer.wrap(sealed).putInt(6, memoryKiB)
        files["database.sqlite3.enc"] = sealed
        return zipOf(files)
    }

    @Test
    fun `excessive KDF parameters are rejected before deriving`() {
        for (memoryKiB in listOf(64 * 1024 + 1, 256 * 1024, Int.MAX_VALUE)) {
            assertEquals(DecodedBackup.Invalid, read(withMemoryKiB(memoryKiB), password))
        }
    }

    @Test
    fun `the largest accepted KDF memory is derived`() {
        // Derived, then fails authentication as the header was edited
        assertEquals(DecodedBackup.WrongPassword, read(withMemoryKiB(64 * 1024), password))
    }

    @Test
    fun `short passwords are refused when writing`() {
        assertFailsWith<IllegalArgumentException> { backup("too short") }
        assertTrue(BackupArchive.isPasswordLongEnough("ten chars!"))
        // Five emoji are ten UTF-16 units but five characters
        assertTrue(!BackupArchive.isPasswordLongEnough("\uD83D\uDD12".repeat(5)))
    }

    @Test
    fun `backups from the other platform are rejected`() {
        val android = backup(null, manifest.copy(platform = BackupArchive.PLATFORM_ANDROID))
        assertEquals(DecodedBackup.WrongPlatform, read(android, null))
    }

    @Test
    fun `newer schema or format is reported`() {
        assertEquals(DecodedBackup.NewerVersion, read(backup(null), null, schema = 9))
        val files = entries(backup(null)).toMutableMap()
        files["manifest.json"] =
            files
                .getValue("manifest.json")
                .decodeToString()
                .replace("\"formatVersion\":2", "\"formatVersion\":3")
                .encodeToByteArray()
        assertEquals(DecodedBackup.NewerVersion, read(zipOf(files), null))
    }

    @Test
    fun `truncated backups are invalid, not a crash`() {
        val whole = backup(password)
        for (size in listOf(whole.size / 2, 196, 40)) {
            assertEquals(DecodedBackup.Invalid, read(whole.copyOf(size), password), "size $size")
        }
    }

    @Test
    fun `unexpected entries and garbage are invalid`() {
        val files = entries(backup(null)).toMutableMap()
        files["extra.txt"] = byteArrayOf(1)
        assertEquals(DecodedBackup.Invalid, read(zipOf(files), null))
        assertEquals(DecodedBackup.Invalid, read(byteArrayOf(1, 2, 3), null))
        assertEquals(DecodedBackup.Invalid, read(backup(null), null, name = "backup.txt"))
    }

    @Test
    fun `tells encrypted files apart before a password is given`() {
        assertTrue(BackupArchive.isEncrypted(backup(password), "backup.zip"))
        assertTrue(!BackupArchive.isEncrypted(backup(null), "backup.zip"))
        assertTrue(BackupArchive.isEncrypted(fixture("v1-encrypted.zip"), "old.zip"))
        assertTrue(!BackupArchive.isEncrypted(fixture("v1-plain.zip"), "old.zip"))
        assertTrue(BackupArchive.isEncrypted(fixture("legacy.sqlite3.aes"), "old.sqlite3.aes"))
        assertTrue(!BackupArchive.isEncrypted(byteArrayOf(1, 2), "junk.zip"))
    }

    @Test
    fun `the operating system round trips and is authenticated`() {
        val windows = manifest.copy(os = BackupArchive.OS_WINDOWS)
        val plain = assertIs<DecodedBackup.Ok>(read(backup(null, windows), null))
        assertEquals(BackupArchive.OS_WINDOWS, plain.manifest?.os)
        val files = entries(backup(password, windows)).toMutableMap()
        assertEquals(
            BackupArchive.OS_WINDOWS,
            assertIs<DecodedBackup.Ok>(read(zipOf(files), password)).manifest?.os,
        )
        // Changing it to dodge the app rule reset breaks the encrypted backup
        files["manifest.json"] =
            files
                .getValue("manifest.json")
                .decodeToString()
                .replace("\"windows\"", "\"linux\"")
                .encodeToByteArray()
        assertEquals(DecodedBackup.WrongPassword, read(zipOf(files), password))
    }

    @Test
    fun `manifest can be read before a password is given`() {
        val bytes = backup(password, manifest.copy(os = BackupArchive.OS_MACOS))
        val peeked = BackupArchive.peekManifest(bytes, "backup.zip")
        assertEquals(BackupArchive.OS_MACOS, peeked?.os)
        assertEquals(true, peeked?.encrypted)
        assertEquals(null, BackupArchive.peekManifest(backup(null), "backup.zip")?.os)
        assertEquals(null, BackupArchive.peekManifest(bytes, "backup.sqlite3"))
        assertEquals(null, BackupArchive.peekManifest(byteArrayOf(1, 2), "junk.zip"))
        assertEquals(null, BackupArchive.peekManifest(fixture("legacy.sqlite3.aes"), "x.aes"))
    }

    // Fixtures were written the way Android did before format 2, so these guard old backups

    @Test
    fun `format 1 encrypted zip restores`() {
        val result =
            read(
                fixture("v1-encrypted.zip"),
                "fixture-password",
                platform = BackupArchive.PLATFORM_ANDROID,
                schema = 52,
            )
        assertIs<DecodedBackup.Ok>(result)
        assertEquals(52, BackupArchive.sqliteUserVersion(result.database))
        assertEquals(1, result.manifest?.formatVersion)
    }

    @Test
    fun `format 1 encrypted zip reports a wrong password`() {
        assertEquals(
            DecodedBackup.WrongPassword,
            read(
                fixture("v1-encrypted.zip"),
                "wrong",
                platform = BackupArchive.PLATFORM_ANDROID,
                schema = 52,
            ),
        )
    }

    @Test
    fun `format 1 plain zip restores`() {
        val result =
            read(
                fixture("v1-plain.zip"),
                null,
                platform = BackupArchive.PLATFORM_ANDROID,
                schema = 52,
            )
        assertIs<DecodedBackup.Ok>(result)
    }

    @Test
    fun `whole file aes and bare sqlite backups restore`() {
        val aes =
            read(
                fixture("legacy.sqlite3.aes"),
                "fixture-password",
                name = "wgtunnel.sqlite3.aes",
                platform = BackupArchive.PLATFORM_ANDROID,
                schema = 52,
            )
        assertIs<DecodedBackup.Ok>(aes)
        val bare =
            read(
                fixture("legacy.sqlite3"),
                null,
                name = "wgtunnel.sqlite3",
                platform = BackupArchive.PLATFORM_ANDROID,
                schema = 52,
            )
        assertIs<DecodedBackup.Ok>(bare)
        assertContentEquals(aes.database, bare.database)
    }

    @Test
    fun `legacy formats are android only`() {
        assertEquals(
            DecodedBackup.WrongPlatform,
            read(fixture("legacy.sqlite3"), null, name = "wgtunnel.sqlite3", schema = 52),
        )
    }
}
