package app.vigil.security.identity

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class BrokerDiscoveryTest {
    private val me = BrokerProfile("ShieldLark Nosuchfixture","43","123 Example Street","Testville","IL",
        "+1 (202) 555-0143","qa@example.org")
    private val url = "https://www.spokeo.com/Vigil-Nosuchfixture/Testville"
    private val hit = BrokerHit(url, "ShieldLark Nosuchfixture, age 43", "123 Example St, Testville IL. 202-555-0143 qa@example.org")

    @Test fun optionalBrowserScopeUsesOnlySupportedSitesAndPublicTerms() {
        assertEquals(me.query(), BrokerMatching.browserQuery(me,null))
        assertTrue("spokeo.com" in BrokerMatching.supportedSites)
        for (site in BrokerMatching.supportedSites) {
            val query = BrokerMatching.browserQuery(me,site)
            assertTrue(query.startsWith("site:$site "))
            for (value in listOf(me.age, me.phone, me.email, me.street)) assertFalse(value in query)
        }
        assertTrue(runCatching { BrokerMatching.browserQuery(me,"other.example") }.isFailure)
    }

    @Test fun privacyAndValidation() {
        assertEquals(listOf(me.name,me.city,me.region), me.terms())
        assertEquals(listOf(me.street,me.city,me.region), me.copy(name="").terms())
        assertFalse(me.street in me.query())
        for (p in listOf(me, me.copy(name=""))) {
            for (value in listOf(me.age,me.phone,me.email)) assertFalse(value in p.query())
        }
        for (s in listOf(me.toString(), hit.toString(), BrokerMatching.match(me, hit).toString())) {
            assertFalse(s.contains("Nosuchfixture") || s.contains("example.org"))
        }
        listOf(BrokerProfile(), me.copy(name="",city=""), me.copy(age="0"), me.copy(age="130"),
            me.copy(name="ShieldLark"), me.copy(name="a site:invalid.com"), me.copy(street="Tel 202-555-0143"), me.copy(region="1234567"),
            me.copy(city="bad@site.org"), me.copy(email="invalid"), me.copy(phone="5")
        ).forEach { assertFalse(it.canSearch) }
    }

    @Test fun confirmationRequiresEvidence() {
        val candidate = requireNotNull(BrokerMatching.fromBrowser(url))
        assertNull(candidate.preview)
        assertTrue(candidate.fields.isEmpty())
        assertFalse(candidate.corroborated)
        assertTrue(runCatching { candidate.confirmed(emptyList(),10) }.isFailure)
        assertTrue(runCatching { candidate.confirmed(listOf("Fake"),10) }.isFailure)
        val saved = candidate.confirmed(listOf("Name", "Phone"),10)
        assertEquals("Spokeo", saved.holder)
        assertEquals("visible", saved.lastAction?.kind)
        assertNull(saved.requestAt)
        assertFalse(saved.watching)
    }

    @Test fun reviewShowsThePublicRecordAndConfirmationDropsTheExcerpt() {
        val match = requireNotNull(BrokerMatching.match(me, hit))
        val preview = requireNotNull(match.preview)
        assertEquals(hit.title, preview.title)
        assertEquals(hit.snippet, preview.excerpt)
        assertFalse(preview.toString().contains(me.name))
        assertFalse(match.toString().contains("555"))
        val saved = match.confirmed(match.fields, 5)
        assertEquals(url, saved.url)
        assertEquals(match.fields, saved.types)
        assertFalse("555-0143" in saved.toString() || me.email in saved.toString())
        val address = requireNotNull(BrokerMatching.match(me.copy(name = ""), hit))
        assertEquals(hit.title, address.preview?.title)
        assertFalse("Name" in address.fields)
    }

    @Test fun previewNeverFillsGapsFromTheProfileOrAnotherListing() {
        val minimal = hit.copy(title = me.name.uppercase(), snippet = "")
        val records = BrokerMatching.matches(me, listOf(minimal.copy(url = "$url/second"), hit))
        assertEquals(2, records.size)
        val second = records.single { it.url.endsWith("/second") }
        assertEquals(listOf("Name"), second.fields)
        assertEquals(BrokerPreview(minimal.title, ""), second.preview)
        assertNull(BrokerMatching.match(me, hit.copy(title = "ShieldLark", snippet = "Nosuchfixture")))
        val split = hit.copy(title = me.name + " 202-555", snippet = "0143")
        assertFalse("Phone" in requireNotNull(BrokerMatching.match(me, split)).fields)
    }

    @Test fun previewUsesPlainBoundedTextFromTheSameResult() {
        val result = hit.copy(title = "<b>ShieldLark</b> Nosuchfixture\u202e\nage 43",
            snippet = "Testville<script>hidden</script> " + "x".repeat(900))
        val preview = requireNotNull(BrokerMatching.match(me, result)?.preview)
        assertEquals("ShieldLark Nosuchfixture age 43", preview.title)
        assertTrue(preview.excerpt.startsWith("Testville"))
        assertTrue(preview.excerpt.length <= 640)
        assertFalse("hidden" in preview.excerpt || "<" in preview.excerpt)
        val snippetOnly = hit.copy(title = "", snippet = me.name)
        assertEquals(me.name, BrokerMatching.match(me, snippetOnly)?.preview?.excerpt)
    }

    @Test fun matchOnlyRealBrokerHostsAndPublicPaths() {
        for (bad in listOf("http://spokeo.com/profile", "https://www.spokeo.com.attacker.test/u/test",
            "https://www.spokeo.com@evil.test/a","https://evil.test@www.spokeo.com/profile",
            "https://www.spokeo.com/","https://spokeo.com/login/profile","https://spokeo.com/optout",
            "https://spokeo.com/reset/link","https://spokeo.com/abc.apk","https://spokeo.com/privacy",
            "https://attacker.test","$url?secret=foo","$url#private","$url/%2e%2e","$url/../me")) {
            assertNull(bad, BrokerMatching.fromBrowser(bad))
            assertNull(bad, BrokerMatching.match(me,hit.copy(url=bad)))
        }
    }

    @Test fun corroborationIsPerListing() {
        val match = requireNotNull(BrokerMatching.match(me,hit))
        assertEquals("Spokeo",match.broker.name)
        assertTrue(match.corroborated)
        assertEquals(setOf("Name","Age","Address","City","State or region","Phone","Email"), match.fields.toSet())
        val address = requireNotNull(BrokerMatching.match(me.copy(name=""),hit))
        assertFalse("Name" in address.fields)
        assertNull(BrokerMatching.match(me.copy(name="",city="Another"),hit))
        assertNull(BrokerMatching.match(me.copy(name="ShieldLark Nosuch"),hit))
        assertNull(BrokerMatching.match(me, hit.copy(title=me.name + " age 78",snippet=me.city)))
        val weak = hit.copy(title=me.name,snippet="",url="https://www.whitepages.com/name/Sample")
        val hits = BrokerMatching.matches(me,listOf(weak, hit, hit.copy(url="$url/"),hit.copy(title="Other")))
        assertEquals(2, hits.size)
        assertEquals(match,hits.first())
        assertFalse(hits.last().corroborated)
        assertEquals(listOf("Name"),hits.last().fields)
    }

    @Test fun publicIndexDropsSponsoredLinksAndHandlesRedirectEncoding() {
        val html = """<div class="result result--ad"><a class="result__a" href="$url">Ad</a></div>
            <div class="result"><a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.spokeo.com%2FVigil-Nosuchfixture%2FTestville&amp;foo=bar">
            ShieldLark <b>Nosuchfixture</b></a><div class="result__snippet">Testville, age 43</div></div>"""
        val hits = BrokerMatching.parsePage(html)
        assertEquals(url,hits.single().url)
        assertTrue(BrokerMatching.matches(me,hits).single().corroborated)
    }

    @Test fun unavailableIsDifferentFromNoResults() = runBlocking {
        val empty = BrokerSearch.discover(me) { BrokerMatching.parsePage("""<div class="no-results"></div>""") }
        assertTrue(empty.matches.isEmpty())
        assertFalse(empty.unavailable)
        for (body in listOf("""<form id="challenge-form"></form>""", "<h1>Unexpected markup</h1>", "")) {
            assertTrue(BrokerSearch.discover(me) { BrokerMatching.parsePage(body) }.unavailable)
        }
        assertTrue(BrokerSearch.discover(me) { throw java.io.IOException() }.unavailable)
        assertTrue(runCatching { BrokerSearch.discover(me) { throw CancellationException() } }.exceptionOrNull() is CancellationException)
    }

    @Test fun blockedChecksAllowManualReviewWithoutAssumingRemoval() {
        val saved = requireNotNull(BrokerMatching.match(me, hit)).confirmed(listOf("Phone"),1).record("requested",10)
        for (code in listOf(0,302,403,429,503)) {
            val blocked = saved.record("check",11,code)
            assertTrue(blocked.inconclusive)
            assertEquals("requested",blocked.lastAction?.kind)
            assertEquals(10+30*Listing.DAY,blocked.followUpAt)
            assertFalse(blocked.needsFollowUp(9+30*Listing.DAY))
            assertTrue(blocked.needsFollowUp(10+30*Listing.DAY))
            val sent = blocked.record("followup",11+30*Listing.DAY)
            assertEquals(11+60*Listing.DAY,sent.followUpAt)
            val reviewed = sent.record("absent",12+30*Listing.DAY)
            assertFalse(reviewed.inconclusive)
            assertNull(reviewed.followUpAt)
            assertFalse(reviewed.status(12+30*Listing.DAY).contains("confirmation"))
        }
    }
}
