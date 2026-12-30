package app.vigil.security.safeshare

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class SafeFilesTest {
    @get:Rule val tmp = TemporaryFolder()
    private val hour = 3_600_000L

    @Test fun aCopyIsNotInTheOpenFolderBeforeItsCheck() {
        val root = tmp.root; val w = SafeFiles.newWork(root); File(w, "photo.jpg").writeText("x")
        assertEquals("work", w.parentFile!!.name); assertFalse(File(root, "out").exists())
        val o = SafeFiles.offer(root, w); assertEquals("out", o.parentFile!!.name); assertEquals("x", File(o, "photo.jpg").readText()); assertFalse(w.exists())
    }
    /** After Vigil was killed no work folder is known, however new it is. */
    @Test fun unfinishedWorkGoesAtTheNextStart() {
        val w = SafeFiles.newWork(tmp.root); File(w, "document.pdf").writeText("x"); val now = System.currentTimeMillis()
        SafeFiles.sweep(tmp.root, setOf(w.name), now); assertTrue(w.exists())
        SafeFiles.sweep(tmp.root, emptySet(), now); assertFalse(w.exists())
    }
    @Test fun finishedCopiesGoAfterTheirHours() {
        val o = SafeFiles.offer(tmp.root, SafeFiles.newWork(tmp.root)); val now = System.currentTimeMillis()
        SafeFiles.sweep(tmp.root, emptySet(), now + 5 * hour); assertTrue(o.exists()); SafeFiles.sweep(tmp.root, emptySet(), now + 6 * hour + 1); assertFalse(o.exists())
    }
}
