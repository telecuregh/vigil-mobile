package app.vigil.security.vault

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream

/** The backup that carries the attached files. */
class VaultBackupTest {
    private val password = "correct horse battery".toCharArray()
    private val salt = ByteArray(32) { 5 }
    private val key by lazy { VaultCrypto.deriveKey(password, salt, 10, 8, 1) }
    private val vault by lazy { VaultCrypto.seal(key, """{"items":[]}""".toByteArray(), salt, 10, 8, 1) }
    private val files = linkedMapOf("1_passport.pdf" to ByteArray(300_000) { (it * 31).toByte() }, "2_empty.txt" to ByteArray(0), "3_card.jpg" to ByteArray(10) { 9 })
    private fun make(v: ByteArray = vault, k: ByteArray = key, ids: Map<String, ByteArray?> = files) = ByteArrayOutputStream().let { o -> VaultBackup.write(o, v, k, ids.keys.toList()) { ids[it]?.copyOf() } to o.toByteArray() }
    private fun open(b: ByteArray, k: ByteArray? = null): Triple<ByteArray, Map<String, ByteArray>, Boolean> {
        val d = DataInputStream(ByteArrayInputStream(b)); val v = VaultBackup.vault(d); val got = LinkedHashMap<String, ByteArray>()
        val h = VaultCrypto.readHeader(v); val whole = VaultBackup.files(d, v, k ?: VaultCrypto.deriveKey(password, h.salt, h.logN, h.r, h.p)) { id, c -> got[id] = c.copyOf() }
        return Triple(v, got, whole)
    }
    private fun same(got: Map<String, ByteArray>, n: Int = 3) { assertEquals(files.keys.take(n), got.keys.toList()); got.forEach { (k, v) -> assertArrayEquals(files[k], v) } }

    @Test fun thereAndBackWithOnePassword() {
        val (report, b) = make(); assertEquals(3, report.files); assertEquals(0, report.left)
        val (v, got, whole) = open(b); assertArrayEquals(vault, v); assertEquals("""{"items":[]}""", String(VaultCrypto.open(key, v))); same(got); assertTrue(whole)
    }
    @Test fun neitherKindIsTakenForTheOther() {
        val (_, b) = make(); assertTrue(VaultBackup.isOne(b)); assertFalse("a plain or old backup is still the vault file", VaultBackup.isOne(vault))
        assertThrows("an old version says it does not know the file", IllegalArgumentException::class.java) { VaultCrypto.readHeader(b) }; assertThrows(IllegalArgumentException::class.java) { VaultBackup.vault(DataInputStream(ByteArrayInputStream(vault))) }
    }
    @Test fun namesAndContentCannotBeRead() { val s = String(make().second, Charsets.ISO_8859_1); assertFalse("passport" in s); assertFalse(String(ByteArray(10) { 9 }) in s) }
    @Test fun damagedFilesAreCountedAndLeftOut() { val (r, b) = make(ids = linkedMapOf("1_passport.pdf" to files["1_passport.pdf"], "x" to null, "y" to ByteArray(11 * 1024 * 1024))); assertEquals(1, r.files); assertEquals(2, r.left); assertTrue(open(b).third) }
    @Test fun aCutBackupGivesWhatIsWholeAndSaysSo() {
        val b = make().second
        for (cut in listOf(1, 40, 60, 100, 400, 150_000)) { val (_, got, whole) = open(b.copyOf(b.size - cut)); assertFalse("cut by $cut", whole); got.forEach { (k, v) -> assertArrayEquals(files[k], v) } }
        assertThrows(java.io.EOFException::class.java) { open(b.copyOf(50)) }
    }
    @Test fun nothingCanBeMovedOrChanged() {
        val b = make().second; val at = 10 + vault.size
        val changed = b.copyOf().also { it[at + 200] = (it[at + 200] + 1).toByte() }; assertTrue(open(changed).second.isEmpty()); assertFalse(open(changed).third)
        fun block(from: Int) = 5 + ((b[from + 1].toInt() and 255 shl 24) or (b[from + 2].toInt() and 255 shl 16) or (b[from + 3].toInt() and 255 shl 8) or (b[from + 4].toInt() and 255))
        val one = block(at); val two = block(at + one)
        val swapped = b.copyOf(at) + b.copyOfRange(at + one, at + one + two) + b.copyOfRange(at, at + one) + b.copyOfRange(at + one + two, b.size); assertTrue(open(swapped).second.isEmpty())
        val dropped = b.copyOf(at) + b.copyOfRange(at + one, b.size); assertFalse(open(dropped).third)
        val other = make(v = VaultCrypto.seal(key, "{}".toByteArray(), salt, 10, 8, 1)).second; val mixed = b.copyOf(at) + other.copyOfRange(10 + VaultBackup.vault(DataInputStream(ByteArrayInputStream(other))).size, other.size); assertTrue("files of another backup", open(mixed).second.isEmpty())
        assertTrue(open(b, ByteArray(32)).second.isEmpty())
    }
    @Test fun sizesFromAStrangerAreNotBelieved() {
        assertThrows(IllegalArgumentException::class.java) { VaultBackup.vault(DataInputStream(ByteArrayInputStream("VGLB".toByteArray() + byteArrayOf(0, 1, 127, -1, -1, -1)))) }
        assertThrows(IllegalArgumentException::class.java) { VaultBackup.vault(DataInputStream(ByteArrayInputStream("VGLB".toByteArray() + byteArrayOf(0, 2, 0, 0, 0, 1, 0)))) }
        val huge = make().second.copyOf(10 + vault.size) + byteArrayOf(1, 127, -1, -1, -1); assertFalse(open(huge).third)
    }

    @Test fun itemsKeepTheFilesThatCameWithThem() {
        val a = VaultItem(id = "a", type = ItemType.IDENTITY, title = "Passport", attachments = listOf("1_x", "2_y"))
        assertSame(a, VaultVersions.withFiles(a, setOf("1_x", "2_y", "3_z"))); assertEquals(listOf("2_y"), VaultVersions.withFiles(a, setOf("2_y")).attachments); assertEquals(VaultVersions.withoutFiles(a), VaultVersions.withFiles(a, emptySet()))
    }
}
