package app.vigil.security.radar

import app.vigil.security.radar.SpyList.How
import app.vigil.security.radar.SpyList.Origin
import org.junit.Assert.*
import org.junit.Test
import java.io.File

/** The list that ships in the app, read by the code that ships in the app. */
class SpyListTest {
    private val assets = listOf(File("src/main/assets"), File("app/src/main/assets"), File(System.getProperty("vigil.assets") ?: "-")).first { it.isDirectory }
    private val list = SpyList.parse(File(assets, SpyList.ASSET).readText())
    private val truthSpyCert = "31A6ECECD97CF39BC4126B8745CD94A7C30BF81C"
    private val other = "0000000000000000000000000000000000000001"

    @Test fun `the shipped list is complete and dated`() {
        assertTrue(list.loaded)
        assertEquals("2026-10-20", list.date)
        assertEquals(611, list.stalkerwareIds)
        assertEquals(472, list.stalkerwareCertificates)
        val credit = File(assets, "stalkerware/CREDIT.txt").readText()
        for (needed in listOf("Echap", "CC BY 4.0", "https://creativecommons.org/licenses/by/4.0/", list.date, "426156175adc84af7fbdd41486c046f9ecb40436")) assertTrue(needed, needed in credit)
    }

    @Test fun `names the old list did not have are found`() {
        for ((id, family) in mapOf("core.framework" to "mSpy", "android.sys.process" to "mSpy", "com.thetruth" to "TheTruthSpy", "com.android.core.mngi" to "Snoopza"))
            assertEquals(SpyList.Match(family, false, How.APP_ID), list.match(id, setOf(other), Origin.INSTALLED))
    }

    @Test fun `names nobody published are gone`() {
        for (id in listOf("com.spy.on.wife", "com.lovers.spy", "com.android.settings.manager", "com.sec.android.provider", "com.android.providers.security"))
            assertNull(id, list.match(id, setOf(other), Origin.INSTALLED))
    }

    @Test fun `a renamed app is found by its certificate`() {
        assertEquals(SpyList.Match("TheTruthSpy", false, How.CERTIFICATE), list.match("com.flashlight.free", setOf(truthSpyCert), Origin.INSTALLED))
        assertEquals(How.BOTH, list.match("com.thetruth", setOf(truthSpyCert), Origin.INSTALLED)!!.how)
    }

    @Test fun `a phone maker's own app with a listed name is never called spyware`() {
        assertNotNull(list.match("com.android.services", setOf(other), Origin.INSTALLED))
        assertNull(list.match("com.android.services", setOf(other), Origin.SYSTEM_PARTITION))
        assertNull(list.match("com.android.services", setOf(other), Origin.SYSTEM_SIGNED))
        assertNull(list.match("com.android.services", setOf(truthSpyCert), Origin.SYSTEM_SIGNED))
        // Spyware put on the system partition of a rooted phone still carries its own certificate.
        assertEquals(How.CERTIFICATE, list.match("com.android.services", setOf(truthSpyCert), Origin.SYSTEM_PARTITION)!!.how)
    }

    @Test fun `family apps that show themselves are notes and never stalkerware`() {
        for (id in listOf("com.life360.android.safetymapd", "com.microsoft.familysafety", "org.findmykids.app", "org.findmykids.child"))
            assertTrue(id, list.match(id, emptySet(), Origin.INSTALLED)!!.visible)
    }

    @Test fun `a public example key matches nobody`() {
        val text = "#vigil-stalkerware-1\n#date\t2026-01-01\nP\ta.b\tS\tX\n" + SpyList.PUBLIC_TEST_KEYS.joinToString("") { "C\t$it\tS\tX\n" }
        val l = SpyList.parse(text)
        for (k in SpyList.PUBLIC_TEST_KEYS) assertNull(l.match("org.hobby.app", setOf(k), Origin.INSTALLED))
    }

    @Test fun `an ordinary app and an unsigned one match nothing`() {
        assertNull(list.match("com.whatsapp", setOf(other), Origin.INSTALLED))
        assertNull(list.match("com.whatsapp", emptySet(), Origin.INSTALLED))
        assertNull(SpyList.EMPTY.match("com.thetruth", setOf(truthSpyCert), Origin.INSTALLED))
        assertFalse(SpyList.EMPTY.loaded)
    }

    @Test fun `a damaged list is refused whole`() {
        val good = File(assets, SpyList.ASSET).readText()
        for (bad in listOf("", "hello", good.replace("#date\t2026-10-20", "#date\t"), good + "P\tcom.x\n", good + "C\tXYZ\tS\tFoo\n", good + "P\tcom.x\tQ\tFoo\n"))
            assertThrows(IllegalArgumentException::class.java) { SpyList.parse(bad) }
    }

    @Test fun `the notice gives nothing away and the advice comes before removal`() {
        for (word in listOf("spy", "stalk", "track", "app", "remove")) assertFalse(word, word in (SpyAdvice.NOTICE_TITLE + SpyAdvice.NOTICE_TEXT).lowercase())
        assertTrue(SpyAdvice.BEFORE_REMOVAL.startsWith("Before you remove it"))
        assertEquals("Its app ID is on Echap's public stalkerware list (2026-10-20) as mSpy.", SpyAdvice.reason(SpyList.Match("mSpy", false, How.APP_ID), list.date))
    }
}
