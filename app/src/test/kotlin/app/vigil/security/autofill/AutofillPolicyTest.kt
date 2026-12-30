package app.vigil.security.autofill

import app.vigil.security.autofill.AutofillPolicy.Ask
import app.vigil.security.autofill.AutofillPolicy.Login
import app.vigil.security.autofill.AutofillPolicy.SavePlan
import app.vigil.security.autofill.AutofillPolicy.Target
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class AutofillPolicyTest {
    private val certA = "A".repeat(64); private val certB = "B".repeat(64); private val certC = "C".repeat(64)
    private fun certs(c: String, history: Set<String> = emptySet()) = AppCerts(setOf(c), history, multiple = false)
    private val psl: PublicSuffixes = PublicSuffixes.parse(asset("autofill/public_suffix_list.dat")!!.readText())

    private fun asset(path: String): File? = listOf("src/main/assets/$path", "app/src/main/assets/$path").map(::File).firstOrNull { it.isFile }

    private val chase = Login("chase", "https://www.chase.com/login", "sam", "pw1")

    private fun app(pkg: String, c: AppCerts, domain: String? = null) = AutofillPolicy.target(pkg, c, trustedBrowser = false, opensAnyWebsite = false, webDomain = domain, webScheme = "https")
    private fun site(domain: String, scheme: String? = "https") = AutofillPolicy.target("com.android.chrome", certs(certA), trustedBrowser = true, opensAnyWebsite = true, webDomain = domain, webScheme = scheme)
    private fun ids(t: Target, vararg l: Login) = AutofillPolicy.matches(t, l.toList(), psl).map { it.id }

    // ── who is asking ──

    @Test fun anAppThatClaimsABanksAddressIsOfferedNothing() {
        assertEquals(emptyList<String>(), ids(app("com.evil.game", certs(certB), "chase.com"), chase))
    }

    @Test fun aTrustedBrowserOnTheSameSiteIsOfferedTheLogin() {
        assertEquals(listOf("chase"), ids(site("secure.chase.com"), chase))
    }

    @Test fun aBrowserThatIsNotOnTheListIsOfferedNothingEvenWhenLinked() {
        val linked = chase.copy(apps = listOf(AppLink("org.other.browser", setOf(certB))))
        val t = AutofillPolicy.target("org.other.browser", certs(certB), trustedBrowser = false, opensAnyWebsite = true, webDomain = "chase.com", webScheme = "https")
        assertTrue(t is Target.Unknown)
        assertEquals(emptyList<String>(), ids(t, linked))
    }

    @Test fun aTrustedBrowserWithoutAnAddressIsOfferedNothing() {
        assertEquals(Target.Unknown(AutofillPolicy.Why.NO_ADDRESS), AutofillPolicy.target("com.android.chrome", certs(certA), true, true, null, null))
    }

    // ── sites ──

    @Test fun lookAlikesAndPartsOfWordsNeverMatch() {
        for (host in listOf("chase.com.evil.example", "mychase.com", "chase.co", "chase-com.example", "evil.example", "com", "chasecom"))
            assertEquals(host, emptyList<String>(), ids(site(host), chase))
    }

    @Test fun separatePeopleUnderOneSuffixAreSeparateSites() {
        val alice = Login("alice", "https://alice.github.io", "a", "x")
        assertEquals(emptyList<String>(), ids(site("mallory.github.io"), alice))
        assertEquals(listOf("alice"), ids(site("alice.github.io"), alice))
        val uk = Login("uk", "https://bank.co.uk", "a", "x")
        assertEquals(emptyList<String>(), ids(site("evil.co.uk"), uk))
        assertEquals(listOf("uk"), ids(site("online.bank.co.uk"), uk))
    }

    @Test fun namesSharedByOneCompanyAreNotTreatedAsOneSite() {
        val gh = Login("gh", "https://github.com", "a", "x")
        assertEquals(emptyList<String>(), ids(site("mallory.github.io"), gh))
        assertEquals(emptyList<String>(), ids(site("twitch.tv"), Login("az", "amazon.com", "a", "x")))
    }

    @Test fun withoutTheSuffixListOnlyTheSameHostCounts() {
        assertEquals(1, AutofillPolicy.matches(site("chase.com"), listOf(chase), null).size)
        assertEquals(0, AutofillPolicy.matches(site("secure.chase.com"), listOf(chase), null).size)
    }

    @Test fun aPageWithoutEncryptionNeedsAYes() {
        assertEquals(Ask.NOT_ENCRYPTED, AutofillPolicy.matches(site("chase.com", "http"), listOf(chase), psl).single().ask)
        assertEquals(Ask.NOTHING, AutofillPolicy.matches(site("chase.com", "HTTPS"), listOf(chase), psl).single().ask)
        for (unknown in listOf(null, "", "ftp", "about")) assertEquals("scheme $unknown", Ask.NOT_ENCRYPTED, AutofillPolicy.matches(site("chase.com", unknown), listOf(chase), psl).single().ask)
    }

    @Test fun hostsAreReadTheWayABrowserReadsThem() {
        assertEquals("chase.com", SiteHosts.hostOf("HTTPS://Chase.com:443/login?a=b"))
        assertEquals("evil.example", SiteHosts.hostOf("https://chase.com@evil.example/"))
        assertEquals("evil.example", SiteHosts.hostOf("https://evil.example\\@chase.com/"))
        assertEquals("evil.example", SiteHosts.hostOf("https://evil.example/?u=,chase.com"))
        assertEquals("xn--bcher-kva.example", SiteHosts.hostOf("bücher.example"))
        assertEquals("192.168.1.1", SiteHosts.hostOf("http://192.168.1.1/admin"))
        for (bad in listOf(null, "", "  ", "android://hash@com.chase/", "ftp://a.com", "a..b", "https://")) assertNull(bad, SiteHosts.hostOf(bad))
    }

    @Test fun registrableDomainsFollowThePublishedRules() {
        // Cases from the list's own published test data (https://github.com/publicsuffix/list/blob/main/tests/test_psl.txt).
        val cases = mapOf("example.com" to "example.com", "b.example.com" to "example.com", "uk.com" to null, "b.example.uk.com" to "example.uk.com",
            "c.kobe.jp" to null, "b.c.kobe.jp" to "b.c.kobe.jp", "city.kobe.jp" to "city.kobe.jp", "www.city.kobe.jp" to "city.kobe.jp",
            "ck" to null, "test.ck" to null, "b.test.ck" to "b.test.ck", "www.ck" to "www.ck", "www.www.ck" to "www.ck",
            "test.k12.ak.us" to "test.k12.ak.us", "k12.ak.us" to null, "a.b.example.example" to "example.example", "xn--85x722f.xn--55qx5d.cn" to "xn--85x722f.xn--55qx5d.cn")
        for ((h, want) in cases) assertEquals(h, want, psl.registrable(h))
        assertNull(psl.registrable("192.168.1.1"))
        assertFalse(SiteHosts.sameSite("10.0.0.1", "10.1.0.1", psl))
    }

    // ── apps ──

    @Test fun aLinkedAppIsOfferedItsLoginOnlyWithItsOwnCertificate() {
        val l = chase.copy(apps = listOf(AppLink("com.chase.app", setOf(certA))), barePackage = "com.chase.app")
        assertEquals(Ask.NOTHING, AutofillPolicy.matches(app("com.chase.app", certs(certA)), listOf(l), psl).single().ask)
        assertEquals(emptyList<String>(), ids(app("com.chase.app", certs(certB)), l))
        assertEquals("a rotated key still counts", listOf("chase"), ids(app("com.chase.app", certs(certB, setOf(certA))), l))
        assertEquals(emptyList<String>(), ids(app("com.chase.app2", certs(certA)), l))
    }

    @Test fun aPackageNameAloneNeedsAYes() {
        assertEquals(Ask.APP_NOT_CONFIRMED, AutofillPolicy.matches(app("com.chase.app", certs(certB)), listOf(chase.copy(barePackage = "com.chase.app")), psl).single().ask)
    }

    @Test fun aLinkedAppShowingAnotherSiteNeedsAYes() {
        val l = chase.copy(apps = listOf(AppLink("com.chase.app", setOf(certA))))
        assertEquals(Ask.NOTHING, AutofillPolicy.matches(app("com.chase.app", certs(certA), "chase.com"), listOf(l), psl).single().ask)
        assertEquals(Ask.OTHER_SITE_IN_APP, AutofillPolicy.matches(app("com.chase.app", certs(certA), "evil.example"), listOf(l), psl).single().ask)
    }

    @Test fun severalSignersMustAllBeKnown() {
        val both = AppCerts(setOf(certA, certB), emptySet(), multiple = true)
        assertFalse(both.matches(setOf(certA))); assertTrue(both.matches(setOf(certA, certB, certC)))
        assertFalse(AppCerts(emptySet(), emptySet(), false).matches(setOf(certA)))
    }

    @Test fun appLinksSurviveStorage() {
        val f = AppLinks.add(AppLinks.add(emptyMap(), "a.b", certs(certA)), "c.d", certs(certB))
        assertEquals(listOf(AppLink("a.b", setOf(certA)), AppLink("c.d", setOf(certB))), AppLinks.decode(f[AppLinks.FIELD]))
        assertEquals(setOf(certC), AppLinks.decode(AppLinks.add(f, "a.b", certs(certC))[AppLinks.FIELD]).single { it.packageName == "a.b" }.certs)
        assertEquals(emptyList<AppLink>(), AppLinks.decode("a.b\na.b short\n\n"))
    }

    // ── browser list ──

    private val list = """{"apps":[{"type":"android","info":{"package_name":"com.android.chrome","signatures":[
        {"build":"release","cert_fingerprint_sha256":"${certA.chunked(2).joinToString(":")}"},{"build":"userdebug","cert_fingerprint_sha256":"${certB.chunked(2).joinToString(":")}"}]}},
        {"type":"ios","info":{"package_name":"x","signatures":[{"build":"release","cert_fingerprint_sha256":"$certA"}]}}]}"""

    @Test fun aBrowserNeedsBothNameAndCertificate() {
        val b = BrowserTrust.parse(list)
        assertTrue(b.trusts("com.android.chrome", certs(certA)))
        assertFalse(b.trusts("com.android.chrome", certs(certC)))
        assertFalse(b.trusts("com.fake.chrome", certs(certA)))
        assertFalse("a test build's certificate counts only on a test phone", b.trusts("com.android.chrome", certs(certB)))
        assertTrue(BrowserTrust.parse(list, debugSystem = true).trusts("com.android.chrome", certs(certB)))
        assertEquals(1, b.size)
        assertFalse(BrowserTrust.NONE.trusts("com.android.chrome", certs(certA)))
    }

    @Test(expected = IllegalArgumentException::class) fun aDamagedBrowserListIsRefused() { BrowserTrust.parse("{}") }

    /** The list is shared with passkeys (assets/passkey); this check runs wherever that file is in the tree. */
    @Test fun theShippedBrowserListIsReadable() {
        val f = asset("passkey/privileged_browsers.json")
        org.junit.Assume.assumeNotNull(f)
        val chromeRelease = "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83"
        val b = BrowserTrust.parse(f!!.readText())
        assertTrue(b.size >= 50)
        assertTrue(b.trusts("com.android.chrome", certs(chromeRelease)))
        assertFalse(b.trusts("com.android.chrome", certs(certA)))
    }

    // ── saving ──

    private fun plan(t: Target, user: String, pw: String, vararg l: Login) = AutofillPolicy.savePlan(t, user, pw, l.toList(), psl)

    @Test fun savingFollowsWhatIsAlreadyThere() {
        val t = site("chase.com")
        assertEquals(SavePlan.AlreadySaved, plan(t, "SAM", "pw1", chase))
        assertEquals(SavePlan.Update("chase"), plan(t, "sam", "pw2", chase))
        assertEquals(SavePlan.New, plan(t, "ann", "pw2", chase))
        assertEquals(SavePlan.Choose(listOf("chase")), plan(t, "", "pw2", chase))
        assertEquals(SavePlan.AlreadySaved, plan(t, "", "pw1", chase))
        assertEquals("another site's login is never changed", SavePlan.New, plan(site("evil.example"), "sam", "pw1", chase))
    }

    @Test fun savingInAnAppLinksTheLoginOnlyAfterItWasTypedThere() {
        val t = app("com.chase.app", certs(certA))
        assertEquals(SavePlan.Link("chase"), plan(t, "sam", "pw1", chase))
        assertEquals(SavePlan.New, plan(t, "sam", "other", chase))
        assertEquals(SavePlan.Link("chase"), plan(t, "sam", "pw1", chase.copy(barePackage = "com.chase.app")))
        assertEquals(SavePlan.AlreadySaved, plan(t, "sam", "pw1", chase.copy(apps = listOf(AppLink("com.chase.app", setOf(certA))))))
    }

    @Test fun assetListIsTheOneInTheNotice() {
        val f = asset("autofill/public_suffix_list.dat"); assertNotNull(f)
        val sha = java.security.MessageDigest.getInstance("SHA-256").digest(f!!.readBytes()).joinToString("") { "%02x".format(it) }
        assertTrue(asset("autofill/NOTICE.txt")!!.readText().contains(sha))
    }
}
