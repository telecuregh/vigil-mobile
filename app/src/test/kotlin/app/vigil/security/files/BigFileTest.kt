package app.vigil.security.files

import app.vigil.security.core.Severity
import app.vigil.security.files.FileScanner.Finding
import app.vigil.security.files.FileScanner.Level
import app.vigil.security.knowledge.PackIndicator
import app.vigil.security.threatintel.ThreatIntelEngine
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.security.MessageDigest

class BigFileTest {
    @After fun clean() = ThreatIntelEngine.resetForTest()
    private fun sha(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }

    /** Hands out odd-sized pieces, the way a content provider may. */
    private class Slow(private val b: ByteArray) : InputStream() {
        private var i = 0
        override fun read(): Int = if (i < b.size) b[i++].toInt() and 0xFF else -1
        override fun read(o: ByteArray, off: Int, len: Int): Int {
            if (i >= b.size) return -1
            val n = minOf(len, 7_001, b.size - i); System.arraycopy(b, i, o, off, n); i += n; return n
        }
    }

    @Test fun `the fingerprint covers the whole file and memory only the start`() {
        val b = ByteArray(300_000) { (it * 31).toByte() }
        for (keep in listOf(0L, 1L, 65_536L, 100_000L, 299_999L, 300_000L, 999_999L)) {
            val r = FileHash.read(Slow(b), keep)
            assertEquals(sha(b), r.sha256); assertEquals(300_000L, r.size)
            assertArrayEquals(b.copyOf(minOf(keep, 300_000L).toInt()), r.head)
            assertEquals(keep >= 300_000, r.whole)
        }
    }

    @Test fun `a file that never ends gets no fingerprint instead of a wrong one`() {
        val r = FileHash.read(ByteArrayInputStream(ByteArray(200_000)), 1000, maxTotal = 150_000)
        assertNull(r.sha256); assertFalse(r.whole)
        val v = FileScanner.scanBytes(null, "movie.bin", r.head, r)
        assertEquals("", v.sha256)
        assertTrue(v.findings.any { "could not be compared with malware lists" in it.text })
        assertTrue(v.weakReport && !v.summary.startsWith("No threats found"))
    }

    @Test fun `a big listed file is found and a big unlisted one is not called fully checked`() {
        val text = "%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n".toByteArray() + ByteArray(200_000) { ' '.code.toByte() } + "%%EOF".toByteArray()
        val r = FileHash.read(ByteArrayInputStream(text), 50_000)
        val clean = FileScanner.scanBytes(null, "big.pdf", r.head, r)
        assertEquals(Level.CLEAN, clean.level)
        assertEquals(text.size.toLong(), clean.size)
        assertTrue(clean.summary, clean.weakReport && "Not fully checked" in clean.summary)
        ThreatIntelEngine.applyPack(listOf(PackIndicator("sha256", sha(text), 95, listOf("Malware list"))), 1)
        assertEquals(Level.DANGEROUS, FileScanner.scanBytes(null, "big.pdf", r.head, r).level)
    }

    @Test fun `a cut off picture is not accused of hiding data`() {
        // The end mark of the small preview inside a photo is the last one seen when the photo is cut off.
        val jpg = byteArrayOf(-1, -40, -1, -32) + ByteArray(50) + byteArrayOf(-1, -39) + ByteArray(20_000) { 7 }
        val r = FileHash.read(ByteArrayInputStream(jpg + byteArrayOf(-1, -39)), jpg.size.toLong())
        assertEquals(listOf("Not fully checked"), FileScanner.scanBytes(null, "photo.jpg", r.head, r).findings.map { it.text.substringBefore(':') })
        assertEquals("a complete one with a tail still is", Level.SUSPICIOUS, FileScanner.scanBytes(null, "photo.jpg", jpg).level)
    }

    // ---- what the manifest adds ----

    private val apk = FileScanner.Verdict("x.apk", 10, "Android app (APK)", sha(ByteArray(0)), Level.SUSPICIOUS,
        listOf(Finding("Android app (APK). Only install apps from stores or makers you trust.", Severity.MEDIUM)))
    private fun facts(perms: Set<String> = emptySet(), a11y: Boolean = false, installed: String? = null, maker: SameMaker = SameMaker.UNKNOWN) =
        ApkFacts("a.b", perms, a11y, false, Signers(setOf("AA"), listOf("AA"), false), installedAs = installed, sameMaker = maker)
    private val theft = setOf("android.permission.READ_SMS", "android.permission.SYSTEM_ALERT_WINDOW")

    @Test fun `being an app is a note, a theft set is a caution, and an unreadable app stays a caution`() {
        assertEquals(Level.CLEAN, FileScanner.withApk(apk, facts()).level)
        assertTrue(FileScanner.withApk(apk, facts()).weakReport)
        assertEquals(Level.SUSPICIOUS, FileScanner.withApk(apk, facts(theft, a11y = true)).level)
        val unreadable = FileScanner.withApk(apk, null)
        assertEquals(apk.level, unreadable.level)
        assertTrue(unreadable.partial)
        assertTrue(unreadable.findings.containsAll(apk.findings))
    }

    @Test fun `the maker's own update is clean and a listed file stays dangerous`() {
        val update = facts(theft, a11y = true, installed = "ShieldLark", maker = SameMaker.YES)
        assertEquals(listOf("Update for ShieldLark, signed by the same developer as the version already on this phone."), FileScanner.withApk(apk, update).findings.map { it.text })
        assertEquals(Level.CLEAN, FileScanner.withApk(apk, update).level)
        val listed = apk.copy(level = Level.DANGEROUS, findings = apk.findings + Finding("Known malicious file, listed", Severity.CRITICAL))
        for (f in listOf(update, facts())) assertEquals(Level.DANGEROUS, FileScanner.withApk(listed, f).level)
        assertEquals(Level.DANGEROUS, FileScanner.withApk(apk.copy(knownMalware = "Joker"), facts()).level)
    }

    @Test fun `a weaker listing alone does not raise a plain app`() {
        val v = apk.copy(findings = apk.findings + FileScanner.supportFinding("This exact file is listed by 1 threat source: X (medium confidence).", apk.findings))
        assertEquals(Level.CLEAN, FileScanner.withApk(v, facts()).level)
        assertEquals(listOf(Severity.MEDIUM, Severity.MEDIUM), FileScanner.withApk(v, facts(theft, a11y = true)).findings.map { it.severity })
    }
}
