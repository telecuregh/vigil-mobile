package app.vigil.security.identity

import org.junit.Assert.*
import org.junit.Test

class PrivacyActivityTest {
    @Test fun sessionKeepsOnlySitesAndHasABound() {
        PrivacyActivity.clear()
        val use = PrivacyActivity.Use.NOTICE
        PrivacyActivity.note(use,"https://example.org/profile?private=1")
        assertEquals("",PrivacyActivity.entries.value.single().site)
        repeat(60) { PrivacyActivity.note(use,"$it.example.org") }
        PrivacyActivity.note(use,"59.example.org")
        assertEquals(50,PrivacyActivity.entries.value.size)
        assertEquals("59.example.org",PrivacyActivity.entries.value.first().site)
        assertEquals("10.example.org",PrivacyActivity.entries.value.last().site)
        PrivacyActivity.clear()
        assertTrue(PrivacyActivity.entries.value.isEmpty())
    }
}
