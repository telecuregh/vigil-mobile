package app.vigil.security.vault

import app.vigil.security.vault.BackupCopy.End
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/** An older good backup must never be lost to a new one that did not work. */
class BackupCopyTest {
    private lateinit var dir: File; private lateinit var new: File; private lateinit var old: File
    private val fresh = ByteArray(200_000) { (it * 7).toByte() }; private val good = ByteArray(150_000) { (it * 3).toByte() }
    @Before fun start() { dir = kotlin.io.path.createTempDirectory().toFile(); new = File(dir, "new").apply { writeBytes(fresh) }; old = File(dir, "old") }
    @After fun end() { dir.deleteRecursively() }

    /** [breaksAt]: bytes after which a write fails, one entry per write. */
    private class Spot(var data: ByteArray?, val breaksAt: ArrayDeque<Int> = ArrayDeque(), var readable: Boolean = true, val refuses: Boolean = false, val garbles: Boolean = false, val says: Long? = null) : BackupCopy.Place {
        var deleted = false; var opened = 0
        override fun input(): InputStream? = if (readable) (data ?: ByteArray(0)).inputStream() else throw IOException("no")
        override fun size() = says
        override fun output(): OutputStream {
            opened++; if (refuses) throw IOException("read only")
            data = ByteArray(0); val stop = breaksAt.removeFirstOrNull() ?: Int.MAX_VALUE; val buf = ByteArrayOutputStream()
            return object : OutputStream() {
                override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
                override fun write(b: ByteArray, off: Int, len: Int) { val n = minOf(len, stop - buf.size()); buf.write(b, off, n); data = buf.toByteArray(); if (n < len) throw IOException("full") }
                override fun close() { if (garbles && opened == 1) data = buf.toByteArray().also { it[5] = 99 } }
            }
        }
        override fun delete() { deleted = true; data = null }
    }
    private fun put(s: Spot, room: Long = 1_000_000) = BackupCopy.put(new, s, old, room).also { assertFalse("the copy of the old file is gone", old.exists()) }

    @Test fun newAndReplaced() {
        val a = Spot(ByteArray(0)); assertEquals(End.SAVED, put(a)); assertArrayEquals(fresh, a.data)
        val b = Spot(good); assertEquals(End.SAVED, put(b)); assertArrayEquals(fresh, b.data); assertFalse(b.deleted)
    }
    @Test fun aFailedWriteBringsTheOldOneBack() {
        for (at in listOf(0, 10, 70_000, 199_999)) { val s = Spot(good, ArrayDeque(listOf(at))); assertEquals(End.OLD_KEPT, put(s)); assertArrayEquals(good, s.data); assertFalse(s.deleted) }
        val g = Spot(good, garbles = true); assertEquals("written wrong without an error", End.OLD_KEPT, put(g)); assertArrayEquals(good, g.data)
    }
    @Test fun whenEvenThatFailsItIsSaidAndNothingIsDeleted() { val s = Spot(good, ArrayDeque(listOf(10, 10))); assertEquals(End.OLD_DAMAGED, put(s)); assertFalse(s.deleted) }
    @Test fun onlyAnEmptyNewFileIsDeleted() { val s = Spot(ByteArray(0), ArrayDeque(listOf(10))); assertEquals(End.FAILED, put(s)); assertTrue(s.deleted) }
    @Test fun noRoomForTheOldOneMeansItIsNotTouched() { val s = Spot(good); assertEquals(End.NO_ROOM, put(s, room = 1000)); assertEquals(0, s.opened); assertArrayEquals(good, s.data) }
    @Test fun aPlaceThatCannotBeRead() {
        val s = Spot(ByteArray(0), readable = false); assertEquals(End.UNCHECKED, put(s)); assertArrayEquals(fresh, s.data)
        val f = Spot(good, ArrayDeque(listOf(10)), readable = false); assertEquals(End.OLD_DAMAGED, put(f)); assertFalse("it may have held something", f.deleted)
        val held = Spot(good, readable = false, says = 150_000); assertEquals(End.NO_ROOM, put(held)); assertEquals(0, held.opened)
    }
    @Test fun aPlaceThatRefusesWriting() { val s = Spot(good, refuses = true); assertEquals("nothing changed", End.OLD_KEPT, put(s)); assertArrayEquals(good, s.data); assertFalse(s.deleted) }

    // ---- Which files come back ------------------------------------------------------------------------------------------------

    private fun item(id: String, vararg files: String) = VaultItem(id = id, type = ItemType.IDENTITY, title = id, attachments = files.toList())
    @Test fun afterAPlainRestoreTheFilesAreOffered() {
        val theirs = listOf(item("a", "1_x", "2_y"), item("b", "3_z")); val mine = theirs.map { VaultVersions.withoutFiles(it) }
        val p = RestorePlan(mine, theirs); assertEquals(mapOf("a" to listOf("1_x", "2_y"), "b" to listOf("3_z")), p.offers); assertTrue(p.added.isEmpty()); assertEquals(RestorePlan.Use.ASK, p.use("1_x"))
    }
    @Test fun eachFileHasOneUse() {
        val p = RestorePlan(listOf(item("a", "1_x", "9_mine")), listOf(item("a", "1_x", "2_removed"), item("new", "3_z")))
        assertEquals("still named here: only mended if it does not open", RestorePlan.Use.MEND, p.use("1_x")); assertEquals(RestorePlan.Use.ASK, p.use("2_removed")); assertEquals(RestorePlan.Use.NEW, p.use("3_z")); assertEquals(RestorePlan.Use.NONE, p.use("4_nobody"))
        assertEquals(mapOf("a" to listOf("2_removed")), p.offers); assertEquals(setOf("3_z"), p.added)
    }
    @Test fun nothingIsOfferedTwice() {
        val theirs = listOf(item("a", "1_x")); assertTrue(RestorePlan(theirs, theirs).offers.isEmpty())
        assertTrue("another item here has it", RestorePlan(listOf(item("a"), item("b", "1_x")), theirs).offers.isEmpty())
        val first = RestorePlan(emptyList(), theirs); assertEquals(setOf("1_x"), first.added); assertTrue(first.offers.isEmpty())
    }

    // ---- Words ------------------------------------------------------------------------------------------------------------------

    @Test fun whatThePersonIsTold() {
        assertTrue("without attached files" in BackupWords.saved(End.SAVED, "plain")); assertTrue("Files in it: 3." in BackupWords.saved(End.SAVED, "3,0")); assertTrue("not in it: 2" in BackupWords.saved(End.SAVED, "3,2"))
        assertTrue("may be damaged" in BackupWords.saved(End.OLD_DAMAGED, "3,0")); assertTrue("back as it was" in BackupWords.saved(End.OLD_KEPT, "3,0"))
        fun said(items: Int, lost: Int = 0, back: Int = 0, offered: Int = 0, restored: Boolean = false, again: Boolean = false) = BackupWords.opened(VaultStore.Imported(items, lost, back, offered), restored, again)
        assertTrue(said(0).startsWith("Nothing new")); assertFalse("there is something: files", said(0, offered = 2).startsWith("Nothing new")); assertEquals("Files put back: 2.", said(0, back = 2, again = true)); assertEquals("No files were put back.", said(0, again = true))
        assertTrue(said(5, lost = 1, restored = true).let { "Items: 5." in it && "could not be read: 1." in it })
    }
}
