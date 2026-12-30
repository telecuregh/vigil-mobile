package app.vigil.security.ml

import app.vigil.security.core.Severity
import app.vigil.security.knowledge.PackIndicator
import app.vigil.security.threatintel.ThreatIntelEngine
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Test
import java.io.File
import java.net.URLEncoder
import java.util.Base64

/** An address inside a link may make the verdict worse, never better. */
class UrlRedirectsTest {
    companion object {
        @BeforeClass @JvmStatic fun loadModels() {
            fun m(name: String) = LinearModel.fromBytes(File("src/main/assets/models/$name").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            app.vigil.security.ml.MessageModel.load(java.io.File("src/main/assets/models/message.onnx").readBytes(), java.io.File("src/main/assets/models/message_words.txt").readLines())
        }
        private const val PHISH = "https://paypal-secure-login.account-check.top/login/verify"
        private val PAD = "a".repeat(5_000)
        private const val LISTED = "https://account-check.top/signin"
    }

    @Before fun list() { ThreatIntelEngine.resetForTest(); ThreatIntelEngine.applyPack(listOf(PackIndicator("domain", "account-check.top", 95, listOf("URL list"))), 1) }
    @After fun clean() = ThreatIntelEngine.resetForTest()

    private fun enc(s: String): String = URLEncoder.encode(s, "UTF-8")
    private fun b64(s: String): String = Base64.getUrlEncoder().withoutPadding().encodeToString(s.toByteArray())
    private fun check(u: String) = UrlAnalyzer.analyze(null, u)
    private fun show(v: UrlVerdict) = "${v.url.take(140)} -> ${v.severity} ${v.score} ${v.host} ${v.reasons}"

    @Test fun `the four rows of the audit`() {
        ThreatIntelEngine.resetForTest()        // the first pair must not need any list
        for (u in listOf(PHISH, "$PHISH?next=https://www.google.com/")) check(u).let {
            assertEquals(show(it), Severity.CRITICAL, it.severity)
            assertEquals("paypal-secure-login.account-check.top", it.host)
            assertEquals("the link to open is the original", u, it.url)
        }
        assertEquals("adding an address changes nothing about the site itself", check(PHISH).score, check("$PHISH?next=https://www.google.com/").score, 0f)
        list()
        for (u in listOf(LISTED, "$LISTED?r=https://www.paypal.com/")) check(u).let {
            assertEquals(show(it), Severity.CRITICAL, it.severity)
            assertTrue(it.reasons.first(), it.reasons.first().startsWith("This site is listed by"))
            assertTrue(it.reasons.none { r -> "allowlist" in r })
        }
    }

    /** Ways to dress up a link to the listed site. All must stay at least HIGH, naming the bad site. */
    private val bypasses: List<String> by lazy {
        val good = "https://www.google.com/"
        val g = enc(good); val bad = enc(LISTED)
        listOf(
            // the bad site outside
            "$LISTED?next=$good", "$LISTED?next=$g", "$LISTED?next=${enc(g)}", "$LISTED?NEXT=$g", "$LISTED?%6Eext=$g", "$LISTED?url=$good&url=$good&u=$good",
            "$LISTED?next=HTTPS://WWW.GOOGLE.COM/", "$LISTED?a=1&amp;next=$g", "$LISTED?next=//www.google.com/", "$LISTED?u=${b64(good)}",
            "$LISTED#next=$good", "$LISTED#/?next=$good", "$LISTED?next=${enc("https://www.google.com/url?q=" + enc("https://www.paypal.com/"))}",
            "https://account-check.top?next=$good", "https://account-check.top#@www.google.com/",
            "account-check.top/signin?next=$good", "//account-check.top/signin?next=$good", "ACCOUNT-CHECK.top/?next=$good",
            "HTTPS://Account-Check.TOP/signin?r=$good", "https:account-check.top/?next=$good", "https:/account-check.top/?next=$good", "https:\\\\account-check.top\\signin?next=$good",
            "https://account-check.top\\@www.google.com/", "https://account-check.top./signin?next=$good", "https://account-check.top:443/?next=$good",
            "https://www.google.com@account-check.top/?next=$good", "https://www.google.com%2F@account-check.top/", "https://www.google.com:443@account-check.top/url?q=$good",
            "https://account%2Dcheck%2Etop/?next=$good", "https://account-check\u3002top/?next=$good", "https://\uFF41ccount-check.top/?next=$good",
            "https://account-\u00ADcheck.top/?next=$good", "https://acc\tount-check.top/?ne\nxt=$good", "https://account-check.top/https://www.google.com/",
            "https://account-check.top/url?q=$good", "https://account-check.top/l.php?u=$good", "https://account-check.top/v2/url?u=https-3A__www.google.com_&d=x",
            // the real host pushed out of sight by a very long "user name"
            "https://www.google.com:$PAD@account-check.top/signin", "https://www.google.com%2F$PAD@account-check.top/signin", "https://$PAD:x@account-check.top/signin",
            "https://www.google.com:${PAD.repeat(8)}@account-check.top/signin", "https://www.google.com/url?q=https://www.google.com:$PAD@account-check.top/signin",
            "https://account\uFE0F-check.top/", "https://x@www.google.com/amp/s/account-check.top/signin",
            // the bad site inside
            "https://www.google.com/url?q=$LISTED", "https://www.google.com/url?q=$bad&url=$g", "https://www.google.com/url?q=$g&url=$bad", "https://www.google.com/url?q=$g&q=$bad",
            "https://www.google.com/url?q=${enc(bad)}", "https://www.google.com/url?q=account-check.top/signin&url=account-check.top/signin", "https://www.google.com/amp/s/account-check.top/signin",
            "https://www.google.co.uk/amp/s/account-check.top/signin", "https://google.de/amp/account-check.top/signin", "https://www.google.com.au/amp/s/account-check.top/", "https://www.google.com/amp/s/account%2Dcheck%2Etop/signin",
            "https://www.google.com/url?q=${enc("https://www.google.com/url?q=" + enc("https://l.facebook.com/l.php?u=$bad"))}",
            "https://l.facebook.com/l.php?u=$bad&h=AT0", "https://www.bing.com/ck/a?!&&p=1&u=a1${b64(LISTED)}&ntb=1", "https://www.linkedin.com/redir/redirect?url=$bad",
            "https://accounts.google.com/signin?continue=//account-check.top/signin", "https://accounts.google.com/signin?continue=/%5Caccount-check.top/",
            "https://nam02.safelinks.protection.outlook.com/?url=$bad&data=05%7C02", "https://accounts.google.com/#/login?redirect=$bad",
            "https://www.youtube.com/redirect?event=video&q=$bad", "https://www.google.com/url?a=1;q=$LISTED",
            "https://urldefense.com/v3/__${LISTED}__;!!abc!def\$", "https://urldefense.com/v3/__https://acc*unt-check.top/signin__;bw!!abc!def\$",
            "https://urldefense.proofpoint.com/v2/url?u=https-3A__account-2Dcheck.top_signin&d=DwMFaQ&c=x", "https://urldefense.com/v2/url?u=https-3A__account-2Dcheck.top_signin&d=x",
        )
    }

    @Test fun `no way of writing the link hides the listed site`() {
        assertTrue(bypasses.size >= 25)
        val missed = bypasses.map(::check).filter { it.severity < Severity.HIGH || it.host != "account-check.top" }
        assertTrue("missed ${missed.size}:\n" + missed.joinToString("\n", transform = ::show), missed.isEmpty())
    }

    @Test fun `a look-alike site is caught without any list`() {
        ThreatIntelEngine.resetForTest()
        val good = "https://www.google.com/"
        for (u in listOf("http://www.google.com:$PAD@paypa1-login.com/signin", "http://www.google.com:$PAD@paypal-secure-login.account-check.top/login/verify"))
            assertEquals(Severity.CRITICAL, check(u).severity)
        val links = listOf("http://xn--pypal-4ve.com/login?next=$good", "http://p\u0430ypal.com/login?next=$good", "http://paypa1-login.com/signin?url=$good&u=$good",
            "http://3405803783/chase/login.php?next=$good", "http://0xCB.0.0x71.7/chase/login.php?next=$good", "https://appleid.apple.com.verify-account.ru/?continue=$good",
            "https://evil-facebook.com-login.top/l.php?u=https://www.facebook.com/", "https://www.google.com/url?q=http://paypa1-login.com/signin")
        val missed = links.map(::check).filter { it.severity < Severity.HIGH }
        assertTrue(missed.joinToString("\n", transform = ::show), missed.isEmpty())
        assertEquals("203.0.113.7", check("http://3405803783/chase/login.php?next=$good").host)
    }

    @Test fun `only the exact documented service host is skipped`() {
        for (h in listOf("evil-urldefense.com", "urldefense.com.account-check.top", "urldefense.proofpoint.com.account-check.top", "l.facebook.com.account-check.top")) {
            val v = check("https://$h/v3/__https://www.google.com/__;!!a!b\$")
            assertEquals(show(v), h, v.host)
        }
        // Even the real service is reported when a list names it.
        ThreatIntelEngine.applyPack(listOf(PackIndicator("domain", "urldefense.com", 95, listOf("URL list"))), 2)
        assertEquals(Severity.CRITICAL, check("https://urldefense.com/v3/__https://www.google.com/__;!!a!b\$").severity)
    }

    /** Links people get every day. */
    private val ordinary = listOf(
        "https://shop.example.com/login?next=https://shop.example.com/account", "https://shop.example.com/login?next=%2Faccount%2Forders", "https://shop.example.com/login?next=//shop.example.com/account",
        "https://www.nytimes.com/login?redirect_uri=https%3A%2F%2Fwww.nytimes.com%2Fsection%2Ftechnology", "https://riverside-library.org/signin?return=https://riverside-library.org/holds",
        "https://accounts.google.com/v3/signin/identifier?continue=https%3A%2F%2Fmail.google.com%2Fmail%2Fu%2F0%2F&service=mail",
        "https://accounts.google.com/o/oauth2/v2/auth?client_id=1.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fapp.acme-crm.com%2Foauth%2Fcallback&response_type=code",
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=1&redirect_uri=http%3A%2F%2Flocalhost%3A8400%2Fauth%2Fcallback",
        "https://github.com/login?return_to=https%3A%2F%2Fgithub.com%2Ftermux%2Ftermux-app", "https://www.amazon.com/ap/signin?openid.return_to=https%3A%2F%2Fwww.amazon.com%2Fgp%2Fyour-account",
        "https://www.paypal.com/signin?returnUri=https%3A%2F%2Fwww.paypal.com%2Fmyaccount%2Fsummary", "https://cas.stateuniversity.edu/cas/login?service=https%3A%2F%2Fcanvas.stateuniversity.edu%2Flogin%2Fcas",
        "https://www.google.com/url?q=https://my-church-events.org/christmas&sa=D", "https://www.google.com/search?q=church+events+near+me", "https://www.youtube.com/redirect?q=https%3A%2F%2Fwww.theverge.com%2F",
        "https://l.facebook.com/l.php?u=https%3A%2F%2Fmy-church-events.org%2F&h=AT0abc", "https://www.facebook.com/sharer/sharer.php?u=https%3A%2F%2Fwww.theguardian.com%2Fworld",
        "https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fwww.nytimes.com%2F&data=05%7C02%7Cme%40work.com%7C1&reserved=0",
        "https://urldefense.com/v3/__https://google.com:443/search?q=a*test&gs=ps__;Kw!-612Flbf0JvQ3kNJkRi5Jg!Ue6tQudNKaShHg93\$",
        "https://urldefense.proofpoint.com/v2/url?u=https-3A__www.paypal.com_myaccount_security&d=DwMFaQ&c=x&r=y&m=z&s=w&e=",
        "https://click.mailer-service.com/track?url=https%3A%2F%2Fwww.amazon.com%2Fgp%2Fyour-account%2Forder-details", "https://links.acme-news.com/c?u=https%3A%2F%2Fwww.paypal.com%2Fmyaccount&utm_source=mail",
        "https://web.archive.org/web/2020/https://www.nytimes.com/", "https://images.acme-news.com/resize?src=https%3A%2F%2Fcdn.acme-news.com%2Fa.png&w=300", "https://twitter.com/intent/tweet?url=https%3A%2F%2Fmy-church-events.org%2F&text=Join",
        "https://calendar.google.com/calendar/render?action=TEMPLATE&text=Meeting&location=https%3A%2F%2Fzoom.us%2Fj%2F123", "https://translate.google.com/translate?sl=en&tl=es&u=https://www.bbc.com/news",
        "http://192.168.1.1/login?next=http://192.168.1.1/admin", "https://www.ups.com/track?tracknum=1Z999AA10123456784&requester=ST/trackdetails", "https://docs.example.org/index.php?goto=index.html&u=42&to=ann@example.org",
        "https://shop.example.com?email=ann@example.org", "https://app.acme-crm.com/sso?RelayState=https%3A%2F%2Fapp.acme-crm.com%2Fhome&SAMLRequest=fZJNT8Mw",
    )

    @Test fun `ordinary links stay clean`() {
        assertTrue(ordinary.size >= 25)
        val flagged = ordinary.map(::check).filter { !it.safe }
        assertTrue("flagged ${flagged.size}:\n" + flagged.joinToString("\n", transform = ::show), flagged.isEmpty())
    }

    @Test fun `returning to the same site changes nothing`() {
        for (u in listOf("https://riverside-library.org/signin", "https://my-church-events.org/signin", "http://paypa1-login.com/signin")) {
            val alone = check(u); val with = check("$u?next=${enc(u.substringBeforeLast('/') + "/home")}")
            assertEquals(u, alone.severity, with.severity); assertEquals(u, alone.host, with.host); assertEquals(u, alone.reasons, with.reasons)
        }
    }

    @Test fun `both sites are named and the original address is kept`() {
        val u = "https://www.google.com/url?q=${enc(LISTED)}"
        val v = check(u)
        assertEquals(u, v.url); assertEquals(LISTED, v.finalUrl)
        assertEquals("www.google.com", v.openHost); assertEquals("account-check.top", v.displayHost)
        assertEquals(listOf("www.google.com", "account-check.top"), v.hosts)
        assertTrue(v.reasons.any { it == "This link opens www.google.com first and can send you on to account-check.top" })
        val w = check("$LISTED?next=https://www.google.com/")
        assertEquals("account-check.top", w.openHost)
        assertTrue(show(w), w.reasons.any { it == "The address of www.google.com inside this link does not make it safe" })
    }

    @Test fun `a message check never takes the link for the brand hidden inside it`() {
        val v = check("https://quiet-meadow-notes.com/a?next=https://www.google.com/")
        assertEquals("quiet-meadow-notes.com", UrlFeaturizer.parse(v.finalUrl).host)
        assertEquals("a well-known site that forwards is not the destination", "quiet-meadow-notes.com",
            check("https://www.google.com/url?q=https://quiet-meadow-notes.com/a").host)
        assertEquals("a home address inside a link is never the site it is judged as", "quiet-meadow-notes.com",
            check("https://quiet-meadow-notes.com/a?next=http://192.168.1.1/login").host)
        assertEquals("nor is a picture", "www.linkedin.com", check("https://www.linkedin.com/share?image=https://quiet-meadow-notes.com/a.png").host)
    }

    @Test fun `hidden too deep or too many is never called safe`() {
        var deep = LISTED
        repeat(20) { deep = "https://www.google.com/url?q=" + deep.replace("%", "%25").replace("&", "%26") }
        val many = "https://www.google.com/url?" + (1..40).joinToString("&") { "q=https://www.google.com/$it" } + "&q=$LISTED"
        val long = "https://www.google.com/url?x=" + "a".repeat(40_000) + "&q=$LISTED"
        for (u in listOf(deep, many, long)) check(u).let { assertFalse(show(it), it.safe) }
        assertTrue(UrlRedirects.expand(many).addresses.size <= UrlRedirects.MAX_ADDRESSES)
        val padded = "https://www.google.com/url?x=" + "a".repeat(5_000) + "&q=$LISTED"
        assertEquals("padding past the old 4096 limit", Severity.CRITICAL, check(padded).severity)
        val hostile = listOf("https://a.com/?" + "&".repeat(32_000), "https://a.com/?u=" + "%25".repeat(10_000), "https://a.com/" + "https:/".repeat(4_500), "https://a.com/?" + "q=http://a.com/?".repeat(2_000))
        val t = System.nanoTime(); hostile.forEach(::check); val ms = (System.nanoTime() - t) / 1_000_000
        assertTrue("$ms ms", ms < 5_000)
    }

    @Test fun `documented Proofpoint examples decode`() {
        fun inner(u: String) = UrlRedirects.expand(u).addresses.drop(1).map { it.url }
        assertEquals(listOf("https://google.com:443/search?q=a+test&gs=ps"), inner("https://urldefense.com/v3/__https://google.com:443/search?q=a*test&gs=ps__;Kw!-612Flbf0JvQ3kNJkRi5Jg!Ue6tQudNKaShHg93trcdjqDP8se2ySE65jyCIe2K1D_uNjZ1Lnf6YLQERujngZv9UWf66ujQIQ\$"))
        assertEquals(listOf("https://media.mnn.com/assets/images/2016/06/jupiter-nasa.jpg.638x0_q80_crop-smart.jpg"),
            inner("https://urldefense.proofpoint.com/v2/url?u=https-3A__media.mnn.com_assets_images_2016_06_jupiter-2Dnasa.jpg.638x0-5Fq80-5Fcrop-2Dsmart.jpg&amp;d=DwMBaQ&amp;c=Vx"))
        assertEquals(listOf("http://www.bouncycastle.org/"), inner("https://urldefense.proofpoint.com/v1/url?u=http://www.bouncycastle.org/&amp;k=oIvRg1%2BdGAgOoM1BIlLLqw%3D%3D%0A"))
    }

    @Test fun `opening keeps the address and only adds a missing scheme`() {
        assertEquals("https://a.com/x?next=https://b.com", UrlRedirects.openable("a.com/x?next=https://b.com"))
        for (u in listOf("HTTP://a.com/?q=1", "https://a.com/x?next=https://b.com", "intent://a#Intent;end")) assertEquals(u, UrlRedirects.openable(u))
    }

    @Test fun theServerNeverGetsWhatALinkCarriesInSecret() {
        fun sent(u: String) = UrlRedirects.withoutPrivateParts(u)
        assertEquals("https://shop.example/reset", sent("https://shop.example/reset?token=abc123&u=me@x.com#top"))
        assertEquals("https://shop.example/a/b", sent("https://me:secret@shop.example/a/b#access_token=xyz"))
        assertEquals("https://shop.example", sent("https://shop.example?code=1").trimEnd('/'))
        for (u in listOf("shop.example/login?otp=99", "HTTPS://Shop.example/p?q=a?b", "https://shop.example/p#x?y", "https://a@b@shop.example/p")) sent(u).let { s ->
            assertFalse(s, '?' in s || '#' in s || '@' in s); assertTrue(s, "shop.example/" in s.lowercase()) }
        assertTrue("UrlRedirects.withoutPrivateParts(url)" in java.io.File("src/main/kotlin/app/vigil/security/enterprise/EnterpriseClient.kt").readText().substringAfter("fun checkLinkOnline").substringBefore("fun "))
    }
}
