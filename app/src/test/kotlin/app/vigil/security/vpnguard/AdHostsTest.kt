package app.vigil.security.vpnguard

import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.security.MessageDigest

class AdHostsTest {
    private fun asset(name: String) = listOf("src/main/assets/", "app/src/main/assets/").map { File(it + name) }.first { it.exists() }
    private val list by lazy { asset(AdHosts.ASSET).useLines { AdHosts.parse(it) } }

    @Test fun `the shipped list is exactly the credited public one`() {
        val credit = asset(AdHosts.CREDIT_ASSET).readText()
        val sha = MessageDigest.getInstance("SHA-256").digest(asset(AdHosts.ASSET).readBytes()).joinToString("") { "%02x".format(it) }
        assertEquals(AdHosts.credit(credit, "SHA-256"), sha)
        assertTrue(AdHosts.credit(credit, "List date")!!.matches(Regex("""\d{4}-\d\d-\d\d""")))
        assertTrue(AdHosts.credit(credit, "License")!!.contains("CC BY 3.0"))
        assertTrue(asset(AdHosts.ASSET).readText().contains("CC Attribution 3.0"))
        assertTrue("${list.size}", list.size in 5000..7000)
    }

    @Test fun `blocks ads and leaves ordinary sites alone`() {
        for (h in listOf("ads.google.com", "an.facebook.com", "ads.linkedin.com")) assertTrue(h, h in list)
        for (h in listOf("google.com", "www.facebook.com", "linkedin.com", "chase.com", "localhost", "amazonaws.com", "edgekey.net")) assertFalse(h, h in list)
    }

    /** The audit's examples, plus others the source list itself contains. */
    @Test fun `never blocks fraud checks, push or support`() {
        for (h in listOf("threatmetrix.com", "h.online-metrix.net", "iovation.com", "connect.facebook.net", "zdassets.com", "static.zdassets.com",
            "config.push.samsung.com", "beacon.riskified.com", "api3.siftscience.com", "b.stats.paypal.com", "device-api.urbanairship.com",
            "lptag.liveperson.net", "sdk.iad-01.braze.com", "acaciumgroup.com")) assertFalse(h, h in list)
        val raw = asset(AdHosts.ASSET).readText()
        assertTrue("the filter has work to do", "beacon.riskified.com" in raw && "lptag.liveperson.net" in raw)
    }

    @Test fun `reads a hosts file and skips what isn't one`() {
        val a = AdHosts.parse(sequenceOf("127.0.0.1 localhost", "# 0.0.0.0 no.example", "0.0.0.0\tAds.Example.  two.example # x", "8.8.8.8 redirect.example", "alone.example", "", "127.0.0.1 10.0.0.1"))
        assertEquals(2, a.size); assertTrue("ads.example" in a && "two.example" in a)
        assertFalse("exact names only", "sub.ads.example" in a)
    }

    // ---- order of the rules ----

    private fun decide(p: Boolean = false, a: Boolean = false, b: Boolean = false, t: Boolean = false, f: Boolean = false, ad: Boolean = false, mal: Boolean = true, ads: Boolean = true) =
        DnsRules.decide({ p }, { a }, { b }, { t }, { f }, { ad }, mal, ads)

    @Test fun `the person's rules come before ShieldLark's and parental before all`() {
        assertEquals(BlockReason.PARENTAL, decide(p = true, a = true))
        assertNull(decide(a = true, b = true, t = true, f = true, ad = true))
        assertEquals(BlockReason.PERSON, decide(b = true, mal = false, ads = false))
        assertEquals(BlockReason.THREAT_LIST, decide(t = true, f = true, ad = true)); assertEquals(BlockReason.PHISHING, decide(f = true, ad = true))
        assertNull(decide())
    }

    @Test fun `ads and malicious sites have separate switches`() {
        assertNull(decide(t = true, f = true, mal = false)); assertEquals(BlockReason.ADS, decide(t = true, ad = true, mal = false))
        assertNull(decide(ad = true, ads = false)); assertEquals(BlockReason.PHISHING, decide(f = true, ad = true, ads = false))
    }

    @Test fun `a rule covers a site and its parts only`() {
        val s = setOf("example.com")
        assertTrue(DnsRules.covered(s, "example.com")); assertTrue(DnsRules.covered(s, "a.b.example.com"))
        assertFalse(DnsRules.covered(s, "notexample.com")); assertFalse(DnsRules.covered(s, "example.com.evil.net")); assertFalse(DnsRules.covered(emptySet(), "x.y"))
    }
}
