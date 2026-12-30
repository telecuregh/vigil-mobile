package app.vigil.security.files

import app.vigil.security.guardian.Guardian
import app.vigil.security.radar.SpyAdvice
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class AppWatchNoticeTest {
    @Test fun `the spyware notice and Protection watch never replace each other`() = assertNotEquals(Guardian.NOTICE_ID, AppWatch.NOTICE_ID)

    @Test fun `outside the app a spyware entry names nothing`() {
        assertEquals(SpyAdvice.NOTICE_TITLE, SpyAdvice.outsideTitle("Stalkerware detected", listOf("package:x", SpyAdvice.TAG_PRIVATE)))
        assertEquals("Scam call blocked", SpyAdvice.outsideTitle("Scam call blocked", listOf("story")))
    }
}
