package app.vigil.security.threatintel

import java.io.File
import java.nio.ByteBuffer
import java.security.MessageDigest
import org.junit.Assert.*
import org.junit.Test

class ReportSnapshotTest {
    @Test fun pinnedAndSearchable() {
        val bytes = File("src/main/assets/reputation/history.vhs").readBytes()
        assertEquals("d71ee468984b6cb1137af2676e02be9d16b99306e466fef6adab5e38c6a1d8fa",
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) })
        val table=ByteBuffer.wrap(bytes)
        assertEquals(387265,bytes.size/32)
        for (i in listOf(0,bytes.size/64,bytes.size/32-1)) assertTrue(ReportSnapshot.contains(table,bytes.copyOfRange(i*32,i*32+32)))
        assertFalse(ReportSnapshot.contains(table,ByteArray(32)))
        assertFalse(ReportSnapshot.contains(table,ByteArray(32){-1}))
    }
}
