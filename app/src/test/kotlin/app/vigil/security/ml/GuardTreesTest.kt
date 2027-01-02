package app.vigil.security.ml

import java.io.File
import org.junit.Assert.*
import org.junit.Test

class GuardTreesTest {
    private val models = File("src/main/assets/models/security")

    @Test fun trainedModelParity() {
        for (name in listOf("file_pdf", "file_apk", "file_elf", "file_pe", "request", "host")) {
            val tree = GuardTrees.parse(models.resolve("$name.trees").readLines())
            val rows = File("src/test/resources/security/$name.check").readLines()
            assertEquals(20, rows.size)
            for (row in rows) {
                val terms = row.split(' ')
                val expected = terms[0].toDouble()
                val x = terms.drop(1).map(String::toInt).toIntArray()
                val actual = tree.score(x)
                assertEquals(name, expected, actual, 1e-8)
                assertEquals(expected >= tree.cutoff, actual >= tree.cutoff)
            }
        }
    }

    @Test fun invalidTreesAreRejectedBeforeInference() {
        for (node in listOf("0 1 0 1|0.0", "1 0 1 2|0|0", "NaN", "0 1 1 2|3"))
            assertTrue(runCatching { GuardTrees.parse(listOf("1 0 1", node)) }.isFailure)
    }

    @Test fun featureFormats() {
        val line = ThreatSignals.fileFeatures(ByteArray(256) { it.toByte() })
        assertEquals(74, line.size)
        assertEquals(256, line[0])
        assertEquals(256, line[1])
        assertTrue(line.slice(2..33).all { it == 31250 })
        assertTrue(line.drop(34).all { it == 3906 })
        val terms = models.resolve("host_terms.txt").readLines()
        val host = ThreatSignals.hostFeatures("a-22.example", terms)
        assertArrayEquals(intArrayOf(12,2,7,9,1,2,2,0,7,4), host.copyOf(10))
        val words = ThreatSignals.requestFeatures("prize / SCRATCH-CARD", models.resolve("message_terms.txt").readLines())
        assertEquals(35, words.size)
        assertEquals(1, words[18])
        assertEquals(1, words.sum())
        assertFalse(ThreatSignals.file(null, "PDF", "pdf", ByteArray(512), 1024))
        assertFalse(ThreatSignals.file(null, "ZIP", "docx", ByteArray(512), 512))
    }
}
