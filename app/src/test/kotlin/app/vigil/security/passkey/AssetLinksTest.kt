package app.vigil.security.passkey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** The check that a website really names the app that is asking for its passkey. */
class AssetLinksTest {
    private val fpA = "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5"
    private val fpB = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
    private val a = fpA.replace(":", "")
    private val b = fpB.replace(":", "")
    private val one = AppSigners(setOf(a), allRequired = false)

    private fun statement(pkg: String, fingerprints: List<String>, relations: List<String> = listOf("delegate_permission/common.handle_all_urls", AssetLinks.RELATION), namespace: String = "android_app") =
        """{"relation":[${relations.joinToString(",") { "\"$it\"" }}],"target":{"namespace":"$namespace","package_name":"$pkg","sha256_cert_fingerprints":[${fingerprints.joinToString(",") { "\"$it\"" }}]}}"""

    private fun linked(json: String, pkg: String = "com.example.shop", signers: AppSigners = one) = AssetLinks.read(json, pkg, signers).linked

    @Test fun wellKnownUrlAndFingerprintForm() {
        assertEquals("https://example.com/.well-known/assetlinks.json", AssetLinks.url("example.com"))
        assertEquals("00FF10AB", AssetLinks.fingerprint(byteArrayOf(0, -1, 16, -85)))
    }

    @Test fun anAppNamedWithItsCertificateIsLinked() {
        assertTrue(linked("[${statement("com.example.shop", listOf(fpA))}]"))
        // Among other statements, with several fingerprints, and with lower-case hex.
        assertTrue(linked("[${statement("com.other", listOf(fpB))},${statement("com.example.shop", listOf(fpB, fpA.lowercase()))}]"))
    }

    @Test fun everythingElseIsNotLinked() {
        assertFalse("another package", linked("[${statement("com.example.other", listOf(fpA))}]"))
        assertFalse("another certificate", linked("[${statement("com.example.shop", listOf(fpB))}]"))
        assertFalse("only the app-links relation", linked("[${statement("com.example.shop", listOf(fpA), relations = listOf("delegate_permission/common.handle_all_urls"))}]"))
        assertFalse("a website target", linked("[${statement("com.example.shop", listOf(fpA), namespace = "web")}]"))
        assertFalse("package name is case sensitive", linked("[${statement("com.example.Shop", listOf(fpA))}]"))
        assertFalse("no fingerprints listed", linked("[${statement("com.example.shop", emptyList())}]"))
        assertFalse("empty list", linked("[]"))
        assertFalse("statements of the wrong shape are skipped", linked("""[1,"x",null,{"relation":"${AssetLinks.RELATION}"},{"relation":["${AssetLinks.RELATION}"]},{"relation":["${AssetLinks.RELATION}"],"target":7}]"""))
        assertFalse("an app whose certificate could not be read is never linked", linked("[${statement("com.example.shop", listOf(fpA))}]", signers = AppSigners(emptySet(), false)))
    }

    @Test fun aRotatedKeyMatchesThroughAnyCertificateInItsHistory() {
        val rotated = AppSigners(setOf(b, a), allRequired = false)
        assertTrue(linked("[${statement("com.example.shop", listOf(fpA))}]", signers = rotated))
    }

    @Test fun anAppWithSeveralSignersNeedsAllOfThemListed() {
        val both = AppSigners(setOf(a, b), allRequired = true)
        assertFalse(linked("[${statement("com.example.shop", listOf(fpA))}]", signers = both))
        assertTrue(linked("[${statement("com.example.shop", listOf(fpB, fpA))}]", signers = both))
    }

    @Test fun somethingThatIsNotAStatementListIsAnError() {
        assertThrows(IllegalArgumentException::class.java) { AssetLinks.read("<html>Not found</html>", "com.example.shop", one) }
        assertThrows(IllegalArgumentException::class.java) { AssetLinks.read("""{"relation":[]}""", "com.example.shop", one) }
        assertThrows(IllegalArgumentException::class.java) { AssetLinks.read("", "com.example.shop", one) }
    }

    @Test fun includesAreReportedAndOnlyHttpsNamedHostsAreFollowed() {
        val doc = AssetLinks.read("""[{"include":"https://static.example.com/links.json"},{"include":"http://example.com/x.json"},{"include":7}]""", "com.example.shop", one)
        assertFalse(doc.linked)
        assertEquals(listOf("https://static.example.com/links.json", "http://example.com/x.json"), doc.includes)
        assertTrue(AssetLinks.includeAllowed("https://static.example.com/links.json"))
        for (bad in listOf("http://example.com/x.json", "https://192.168.1.1/x.json", "https://localhost/x.json", "https://user@example.com/x.json", "file:///x.json", "not a url", "https:///x.json"))
            assertFalse(bad, AssetLinks.includeAllowed(bad))
    }

    private class FakeWeb(private val pages: Map<String, AssetLinkFetch>) {
        val asked = ArrayList<String>()
        fun fetch(url: String): AssetLinkFetch { asked += url; return pages[url] ?: AssetLinkFetch.Unusable }
    }

    private val root = "https://example.com/.well-known/assetlinks.json"
    private fun check(web: FakeWeb, signers: AppSigners = one) = AssetLinkChecker(web::fetch).check("example.com", "com.example.shop", signers)

    @Test fun checkerAsksOnlyTheSitesOwnWellKnownFile() {
        val web = FakeWeb(mapOf(root to AssetLinkFetch.Ok("[${statement("com.example.shop", listOf(fpA))}]")))
        assertEquals(AssetLinkChecker.Outcome.LINKED, check(web))
        assertEquals(listOf(root), web.asked)
    }

    @Test fun checkerOutcomesForTheFirstFile() {
        assertEquals(AssetLinkChecker.Outcome.NOT_LINKED, check(FakeWeb(mapOf(root to AssetLinkFetch.Ok("[${statement("com.someone.else", listOf(fpA))}]")))))
        assertEquals("no file, a redirect or the wrong content type", AssetLinkChecker.Outcome.NOT_LINKED, check(FakeWeb(emptyMap())))
        assertEquals("a page that is not a statement list", AssetLinkChecker.Outcome.NOT_LINKED, check(FakeWeb(mapOf(root to AssetLinkFetch.Ok("<html></html>")))))
        assertEquals(AssetLinkChecker.Outcome.UNREACHABLE, check(FakeWeb(mapOf(root to AssetLinkFetch.Unreachable))))
    }

    @Test fun checkerFollowsIncludes() {
        val inc = "https://static.example.com/more.json"
        val web = FakeWeb(mapOf(
            root to AssetLinkFetch.Ok("""[{"include":"$inc"},{"include":"http://example.com/plain.json"},{"include":"$root"}]"""),
            inc to AssetLinkFetch.Ok("[${statement("com.example.shop", listOf(fpA))}]"),
        ))
        assertEquals(AssetLinkChecker.Outcome.LINKED, check(web))
        assertEquals("plain http is never fetched and nothing is fetched twice", listOf(root, inc), web.asked)
    }

    @Test fun anUnreachableIncludeLeavesTheAnswerOpenRatherThanNo() {
        val inc = "https://static.example.com/more.json"
        val web = FakeWeb(mapOf(root to AssetLinkFetch.Ok("""[{"include":"$inc"}]"""), inc to AssetLinkFetch.Unreachable))
        assertEquals(AssetLinkChecker.Outcome.UNREACHABLE, check(web))
        val missing = FakeWeb(mapOf(root to AssetLinkFetch.Ok("""[{"include":"$inc"}]""")))
        assertEquals(AssetLinkChecker.Outcome.NOT_LINKED, check(missing))
    }

    @Test fun checkerStopsAfterTenIncludes() {
        val pages = HashMap<String, AssetLinkFetch>()
        fun url(i: Int) = "https://static.example.com/$i.json"
        pages[root] = AssetLinkFetch.Ok("""[{"include":"${url(1)}"}]""")
        for (i in 1..30) pages[url(i)] = AssetLinkFetch.Ok("""[{"include":"${url(i + 1)}"}]""")
        pages[url(31)] = AssetLinkFetch.Ok("[${statement("com.example.shop", listOf(fpA))}]")
        val web = FakeWeb(pages)
        assertEquals(AssetLinkChecker.Outcome.NOT_LINKED, check(web))
        assertEquals(1 + AssetLinks.MAX_INCLUDES, web.asked.size)
    }

    @Test fun checkerGivesUpWhenItsTimeBudgetIsSpent() {
        var clock = 0L
        val inc = "https://static.example.com/more.json"
        val pages = mapOf(root to AssetLinkFetch.Ok("""[{"include":"$inc"}]"""), inc to AssetLinkFetch.Ok("[${statement("com.example.shop", listOf(fpA))}]"))
        val asked = ArrayList<String>()
        val checker = AssetLinkChecker({ url -> asked += url; clock += 20_000; pages.getValue(url) }, { clock })
        assertEquals(AssetLinkChecker.Outcome.UNREACHABLE, checker.check("example.com", "com.example.shop", one, budgetMs = 12_000))
        assertEquals(listOf(root), asked)
    }

    @Test fun memoKeepsOnlyRecentYesAnswers() {
        val now = 1_780_000_000_000L
        val hour = 60L * 60 * 1000
        assertTrue(AssetLinkMemo.isFresh(now - 23 * hour, now))
        assertFalse(AssetLinkMemo.isFresh(now - 25 * hour, now))
        assertFalse("a time in the future is not trusted", AssetLinkMemo.isFresh(now + hour, now))
        assertFalse(AssetLinkMemo.isFresh(null, now))
        assertTrue(AssetLinkMemo.usableOffline(now - 6 * 24 * hour, now))
        assertFalse(AssetLinkMemo.usableOffline(now - 8 * 24 * hour, now))
        assertFalse(AssetLinkMemo.usableOffline(now + hour, now))
        assertFalse(AssetLinkMemo.usableOffline(null, now))

        val old = mapOf("stale" to now - 9 * 24 * hour, "recent" to now - hour)
        val updated = AssetLinkMemo.remember(old, "new", now)
        assertEquals(setOf("recent", "new"), updated.keys)
        assertEquals(now, updated["new"])
        assertEquals(updated, AssetLinkMemo.decode(AssetLinkMemo.encode(updated)))
        assertTrue(AssetLinkMemo.decode("not json").isEmpty())
        assertTrue(AssetLinkMemo.decode("[1,2]").isEmpty())
        assertEquals(mapOf("ok" to 5L), AssetLinkMemo.decode("""{"ok":5,"bad":"x","worse":{}}"""))

        var many: Map<String, Long> = emptyMap()
        for (i in 0 until 250) many = AssetLinkMemo.remember(many, "k$i", now + i)
        assertEquals(AssetLinkMemo.MAX_ENTRIES, many.size)
        assertTrue("the newest are the ones kept", many.containsKey("k249") && !many.containsKey("k0"))
    }

    @Test fun memoKeyDependsOnSitePackageAndCertificatesButDoesNotSpellThemOut() {
        val k = AssetLinkMemo.key("example.com", "com.example.shop", one)
        assertEquals(64, k.length)
        assertFalse(k.contains("example", ignoreCase = true))
        assertEquals(k, AssetLinkMemo.key("example.com", "com.example.shop", AppSigners(setOf(a), false)))
        assertNotEquals(k, AssetLinkMemo.key("example.org", "com.example.shop", one))
        assertNotEquals(k, AssetLinkMemo.key("example.com", "com.example.shop2", one))
        assertNotEquals(k, AssetLinkMemo.key("example.com", "com.example.shop", AppSigners(setOf(b), false)))
        assertNotEquals(k, AssetLinkMemo.key("example.com", "com.example.shop", AppSigners(setOf(a), true)))
        assertEquals(AssetLinkMemo.key("e.com", "p", AppSigners(setOf(a, b), false)), AssetLinkMemo.key("e.com", "p", AppSigners(setOf(b, a), false)))
    }
}
