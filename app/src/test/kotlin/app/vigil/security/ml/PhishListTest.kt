package app.vigil.security.ml

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import app.vigil.security.license.License
import app.vigil.security.license.Licensing
import app.vigil.security.license.Tier
import java.io.File
import java.util.Base64

/**
 * The phone must read the server's phishing filter exactly as the server wrote it. This filter was produced by the
 * server's algorithm (server/src/routes/links.ts buildPhishFilter) for two entries: the host "evil-phish.example" and
 * the single link "docs.google.com/forms/d/e/xyz/viewform".
 */
class PhishListTest {
    private val serverFilter = "VkJGMQEgAAAAAAQAAAAAAgAAAaHHmCeAgAABAwQJECBAgAAhAiQIECAAAAAEAAQAAACAAIAAAAAAAAAQABAAAAAAAAACAAIAAABAAEAAAAAAAAAIAAgAAAAAAAABAAEAAAAgACAAAAAAAAAEAAQAAAAAAIAAgAAAAAAQABAAAAAAAAACAEKAAAECBEgQYECAAAEKBAgQIEA="

    private var entitled = false
    private fun check(host: String, url: String) = PhishList.checkEntitled(host, url, entitled)
    private fun loaded(tier: Tier = Tier.PREMIUM): Boolean {
        entitled = Licensing.permits(Licensing.effectiveTier(if (tier == Tier.FREE) null else License(tier, 1, 0, "test", "test"), true), Licensing.Feature.LIVE_LINKS)
        val f = File.createTempFile("phish", ".bf"); f.deleteOnExit()
        f.writeBytes(Base64.getDecoder().decode(serverFilter))
        return PhishList.loadForTest(f)
    }

    @Test fun warningRequiresFreshHighQualitySnapshot() {
        assertTrue(loaded())
        fun hit(t: Long) = PhishList.match("evil-phish.example", "https://evil-phish.example/", t, true)!!
        assertTrue(hit(PhishList.builtAt+1000L).actionable)
        assertTrue(!hit(PhishList.builtAt-1L).actionable)
        assertTrue(!hit(PhishList.builtAt+PhishPolicy.MAX_BLOCK_AGE_MS+1).actionable)
    }

    @Test fun readsTheServerFormat() {
        assertTrue(loaded())
        assertEquals(2L, PhishList.entries)
    }

    @Test fun flagsListedHostAndItsSubdomains() {
        assertTrue(loaded())
        assertNotNull(check("evil-phish.example", "https://evil-phish.example/"))
        assertNotNull(check("login.evil-phish.example", "https://login.evil-phish.example/verify"))
    }

    @Test fun sharedHostOnlyExactLink() {
        assertTrue(loaded())
        assertNotNull(check("docs.google.com", "https://docs.google.com/forms/d/e/xyz/viewform"))
        assertNotNull(check("docs.google.com", "HTTPS://Docs.Google.com/forms/d/e/xyz/viewform/"))
        assertNull(check("docs.google.com", "https://docs.google.com/document/d/abc/edit"))
    }

    @Test fun leavesOtherSitesAlone() {
        assertTrue(loaded())
        for (h in listOf("example.org", "phish.example", "evil-phish.example.org", "google.com", "paypal.com"))
            assertNull(h, check(h, "https://$h/"))
    }

    @Test fun freePlanDoesNotUseTheLiveList() {
        assertTrue(loaded(Tier.FREE))
        assertNull(check("evil-phish.example", "https://evil-phish.example/"))
    }

    @Test fun familyAndPremiumBothUseIt() {
        for (t in listOf(Tier.PREMIUM, Tier.FAMILY, Tier.ENTERPRISE)) {
            assertTrue(loaded(t))
            assertNotNull(t.name, check("evil-phish.example", "https://evil-phish.example/"))
        }
    }

    @Test fun networkGuardBlocksListedSitesWhileTheListIsFresh() {
        assertTrue(loaded())
        val now = PhishList.builtAt + 3_600_000L
        assertTrue(PhishList.blocksSiteEntitled("evil-phish.example", true, now))
        assertTrue(PhishList.blocksSiteEntitled("login.evil-phish.example", true, now))
        for (h in listOf("docs.google.com", "google.com", "phish.example", "example.org", "evil-phish.example.org"))
            assertTrue(h, !PhishList.blocksSiteEntitled(h, true, now))
        assertTrue("not in this plan", !PhishList.blocksSiteEntitled("evil-phish.example", false, now))
        assertTrue("three weeks old", !PhishList.blocksSiteEntitled("evil-phish.example", true, now + 21 * 86_400_000L))
    }

    @Test fun aDamagedListThatMatchesEverythingBlocksNothing() {
        val bytes = Base64.getDecoder().decode(serverFilter)
        for (i in 24 until bytes.size) bytes[i] = -1
        val f = File.createTempFile("phish", ".bf"); f.deleteOnExit(); f.writeBytes(bytes)
        assertTrue(PhishList.loadForTest(f))
        assertTrue(!PhishList.blocksSiteEntitled("example.org", true, PhishList.builtAt + 1000))
    }
}
