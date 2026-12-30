package app.vigil.security.files

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Code downloads are not malware; the malware pattern (a lone script dressed as a bill) still is. */
class FileScannerAccuracyTest {
    private fun zip(vararg files: Pair<String, String>): ByteArray { val bo = ByteArrayOutputStream(); ZipOutputStream(bo).use { z -> files.forEach { (n, c) -> z.putNextEntry(ZipEntry(n)); z.write(c.toByteArray()); z.closeEntry() } }; return bo.toByteArray() }
    private fun v(name: String, b: ByteArray) = FileScanner.scanBytes(null, name, b)

    @Test fun sourceCodeArchivesAreNotDangerous() {
        val repo = zip("app-main/README.md" to "# App", "app-main/package.json" to "{}", "app-main/src/index.js" to "console.log(1)", "app-main/scripts/build.sh" to "npm run build")
        assertEquals(FileScanner.Level.CLEAN, v("app-main.zip", repo).level)
        assertEquals(FileScanner.Level.CLEAN, v("deploy.sh", "#!/bin/sh\necho hi\n".toByteArray()).level)
    }

    @Test fun malwareDropsStillAre() {
        assertEquals(FileScanner.Level.DANGEROUS, v("invoice.zip", zip("Invoice_88213.js" to "var x=new ActiveXObject('WScript.Shell')")).level)
        assertEquals(FileScanner.Level.DANGEROUS, v("Invoice_2026.js", "var s=new ActiveXObject('WScript.Shell');".toByteArray()).level)
        assertEquals(FileScanner.Level.SUSPICIOUS, v("tool.js", "console.log('hi')".toByteArray()).level)
        assertEquals(FileScanner.Level.SUSPICIOUS, v("stuff.zip", zip("readme-first.txt" to "hi", "setup.msi" to "x")).level)
    }
}
