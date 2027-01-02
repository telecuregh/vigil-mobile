package app.vigil.security.files

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class DownloadChecksTest {
    @get:Rule val temp = TemporaryFolder()

    @Test fun incompleteOrChangingContentCanBeRetried() {
        val file = temp.newFile()
        val checks = DownloadChecks()
        assertNull(checks.stable(file) { it.length() })
        file.writeBytes(byteArrayOf(1))
        assertNull(checks.stable(file) { _: java.io.File -> throw java.io.IOException() })
        assertNull(checks.stable(file) { it.appendBytes(byteArrayOf(2)); 1 })
        assertEquals(2L, checks.stable(file) { it.length() })
    }

    @Test fun onlyRepeatedCompletedFindingsAreQuiet() {
        val checks = DownloadChecks()
        assertFalse(checks.duplicate("file","a","LOW",0))
        assertTrue(checks.duplicate("file","a","LOW",1))
        assertFalse(checks.duplicate("file","b","LOW",2))
        assertFalse(checks.duplicate("file","b","HIGH",3))
        assertFalse(checks.duplicate("other","b","HIGH",4))
        assertFalse(checks.duplicate("file","a","LOW",120_000))
        repeat(2) { assertFalse(checks.duplicate("file","","HIGH",1)) }
    }
}
