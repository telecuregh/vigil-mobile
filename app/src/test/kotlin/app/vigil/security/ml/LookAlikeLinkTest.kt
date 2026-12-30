package app.vigil.security.ml

import app.vigil.security.autofill.PublicSuffixes
import app.vigil.security.core.Severity
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/** A bare link that is written to be read as another one is named as that, and trust in one page says nothing about its neighbors. */
class LookAlikeLinkTest {
    companion object {
        @BeforeClass @JvmStatic fun load() = FreshMessagesTest.load()
        private val list by lazy { PublicSuffixes.parse(File("src/main/assets/autofill/public_suffix_list.dat").readText()) }
    }
    @Before fun suffixes() { UrlFeaturizer.suffixes = { list } }
    @After fun none() { UrlFeaturizer.suffixes = { null } }

    @Test fun aLookAlikeIsNeverSafe() {
        for (u in listOf("arnazon.com", "rnicrosoft.com", "steamcommunlty.com/gift", "hmrc.gov.uk.refund-form.co", "amazon.co.uk.order-check.info", "ezdrivema.com-tollpqx.vip/pay", "irs.gov.taxpay.help", "paypall.com")) {
            val v = UrlAnalyzer.analyze(null, u); assertTrue("$u ${v.severity} ${v.reasons}", v.severity >= Severity.HIGH)
        }
        assertEquals("The address begins like amazon.co.uk, but it opens order-check.info", UrlAnalyzer.analyze(null, "amazon.co.uk.order-check.info").reasons.first())
    }

    @Test fun honestNamesAreNotTakenForCopies() {
        for (u in listOf("specify.com", "payback.com", "paypay.ne.jp", "goggles.com", "stream.com", "phase.com", "maple.com", "amazon.com.au", "google.com.hk", "www.gov.uk", "service.gov.uk", "my.co-op.com",
            "shop.org-chem.org", "www-nytimes-com.translate.goog", "www.jstor.org.proxy.lib.duke.edu", "www.apple.com.edgekey.net", "discard.com", "robinwood.com", "horizon.com", "net-a-porter.com"))
            // The real sites are let through before the question is asked.
            assertTrue(u, UrlFeaturizer.parse(u).let { UrlFeaturizer.isAllowlisted(it) || BrandNames.copy(it) == null })
    }

    @Test fun trustIsForOneSite() {
        assertEquals("alice.github.io", TrustedSites.regOf("https://alice.github.io/x"))
        assertEquals("ecitizen.go.ke", TrustedSites.regOf("https://accounts.ecitizen.go.ke"))
        assertEquals("example.co.uk", TrustedSites.regOf("shop.example.co.uk"))
        for (open in listOf("github.io", "go.ke", "co.uk", "sites.google.com", "s3.amazonaws.com")) assertNull(open, TrustedSites.regOf(open))
        assertTrue(TrustedSites.covers("holysteps.org", "www.holysteps.org")); assertFalse(TrustedSites.covers("alice.github.io", "mallory.github.io"))
        // Stored by an earlier version: they no longer speak for everybody there.
        assertFalse(TrustedSites.covers("github.io", "mallory.github.io")); assertFalse(TrustedSites.covers("go.ke", "evil.go.ke"))
        assertTrue(TrustedSites.covers("google.com", "mail.google.com")); assertFalse(TrustedSites.covers("google.com", "sites.google.com"))
        // A list that cannot be read trusts one host and nobody else.
        UrlFeaturizer.suffixes = { null }
        assertEquals("a.shop.example", TrustedSites.regOf("a.shop.example"))
    }
}
