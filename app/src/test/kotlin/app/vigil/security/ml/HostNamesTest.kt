package app.vigil.security.ml

import app.vigil.security.core.Severity
import app.vigil.security.knowledge.PackIndicator
import app.vigil.security.threatintel.ThreatIntelEngine
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File
import java.net.URLEncoder
import java.util.Random

/** The site Vigil judges must be the site a browser opens. */
class HostNamesTest {
    companion object {
        @BeforeClass @JvmStatic fun loadModels() {
            fun m(name: String) = LinearModel.fromBytes(File("src/main/assets/models/$name").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            app.vigil.security.ml.MessageModel.load(java.io.File("src/main/assets/models/message.onnx").readBytes(), java.io.File("src/main/assets/models/message_words.txt").readLines())
        }
        private const val BAD = "account-check.top"
    }
    private fun list() { ThreatIntelEngine.resetForTest(); ThreatIntelEngine.applyPack(listOf(PackIndicator("domain", BAD, 95, listOf("URL list"))), 1) }
    @After fun clean() = ThreatIntelEngine.resetForTest()

    private fun check(u: String) = UrlAnalyzer.analyze(null, u)
    private fun show(u: String) = u.map { if (it.code in 33..126) it.toString() else "\\u%04x".format(it.code) }.joinToString("").let { if (it.length > 160) it.take(60) + "[...]" + it.takeLast(90) else it }

    /** Results of the WHATWG URL parser in Node 22 for the same links ("" = refused). */
    @Test fun `reads a host as browsers do`() {
        val expected = mapOf(
            "https:/\\evil.top" to "evil.top", "http://a%2eb.com" to "a.b.com", "https://exa mple.com" to "", "https://\u2460\u2461.com" to "12.com", "http://[::1]/" to "[::1]",
            "https://1.2.3" to "1.2.0.3", "https://foo.0x4" to "", "https://a_b.com" to "a_b.com", "https://m\u00fcnchen.de" to "xn--mnchen-3ya.de", "http://a.com:99999/" to "",
            "https://ex\u200bample.com" to "example.com", "https://\u00df.de" to "xn--zca.de", "http://a.com:/" to "a.com", "https://a\uFE0Fb.com" to "ab.com", "https://3232235777/" to "192.168.1.1",
            "https://0xC0.0xA8.1.1" to "192.168.1.1", "https://1.2.3.4.5/" to "", "https://a%6\uFF11.com" to "", "https://a%00b.com" to "", "https://\u039F\u0394\u039F\u03A3.gr" to "xn--pxavbq.gr",
            "https://xn--mller-kva.de/" to "xn--mller-kva.de", "https://0xC0.0x+A8.1.1" to "", "http://[:::1]/" to "", "https://a\u200db.com" to "", "https://\u202ea.com" to "",
        )
        for ((u, host) in expected) assertEquals(show(u), host, UrlRedirects.expand(u).addresses.first().host ?: "")
    }

    @Test fun `stricter than a browser where the two could be read apart`() {
        // Accepted by some parsers but never a site on the internet, or read differently by different browser versions.
        for (h in listOf("a..b", "evil.top..", "a!b.com", "stra\u1E9Ee.de", "x\u2024y.com", "\u13A0.com", "a".repeat(64) + ".com", ("a".repeat(60) + ".").repeat(5) + "com")) assertNull(show(h), HostNames.read(h))
        assertEquals("evil.top", HostNames.read("evil.top."))
    }

    @Test fun `codes and decodes international names`() {
        for ((plain, coded) in listOf("m\u00fcller" to "xn--mller-kva", "\u65e5\u672c\u8a9e" to "xn--wgv71a119e", "fa\u00df" to "xn--fa-hia", "\u043f\u0440\u0435\u0437\u0438\u0434\u0435\u043d\u0442" to "xn--d1abbgf6aiiy", "\ud83d\udca9" to "xn--ls8h")) {
            assertEquals(coded, HostNames.read(plain)); assertEquals(plain, HostNames.display(coded))
        }
        for (broken in listOf("xn--", "xn--a", "xn--abc-", "xn--9999999999999")) { assertNull(broken, HostNames.read(broken)); assertEquals(broken, HostNames.display(broken)) }
    }

    /** Thousands of ways to dress up a link to a listed site: whatever is put around the name, it is named, or the link is at least suspicious. */
    @Test fun `generated links never hide the site that opens`() {
        list()
        val r = Random(20261223)
        fun <T> pick(l: List<T>) = l[r.nextInt(l.size)]
        val schemes = listOf("https://", "http://", "HTTPS://", "https:", "https:/", "https:\\\\", "https:/\\", "http:////", " https://", "ht\ntps://", "")
        val users = listOf("", "www.google.com@", "www.google.com:x@", "www.google.com:${"a".repeat(5_000)}@", "www.google.com%2F${"a".repeat(9_000)}@", "${"a".repeat(40_000)}@", "a@b@", "%40@", "x:y:z@", "@")
        val ports = listOf("", ":443", ":", ":00443", ":8080", ".")
        val tails = listOf("", "/", "/signin", "?next=https://www.google.com/", "#@www.google.com/", "\\@www.google.com/", "/https://www.google.com/", "/@www.google.com")
        fun dress(host: String): String {
            val sb = StringBuilder()
            for (c in host) {
                if (r.nextInt(12) == 0) sb.append(pick(listOf("\t", "\n", "\u00AD", "\u200B", "\u2060", "\uFEFF", "\uFE0F")))
                sb.append(when (r.nextInt(14)) {
                    0 -> c.uppercase()
                    1 -> "%%%02x".format(c.code)
                    2 -> if (c == '.') pick(listOf("\u3002", "\uFF0E", "\uFF61", "%E3%80%82")) else if (c in 'a'..'z') (c.code - 'a'.code + 0xFF41).toChar().toString() else c.toString()
                    else -> c.toString()
                })
            }
            return sb.toString()
        }
        var wrong = 0; val bad = ArrayList<String>()
        repeat(4_000) {
            val u = pick(schemes) + pick(users) + dress(BAD) + pick(ports) + pick(tails)
            val link = if (r.nextInt(3) == 0 && u.trim().startsWith("ht", true)) "https://www.google.com/url?q=" + URLEncoder.encode(u, "UTF-8") else u
            // Long ones may be cut and are then at least suspicious; all others must name the listed site.
            val v = check(link)
            val named = v.severity == Severity.CRITICAL && v.host == BAD
            if (!named && v.safe) { wrong++; bad += show(link) + " -> " + v.severity + " " + v.host }
            if (!named && v.severity >= Severity.MEDIUM && link.length < 30_000) { wrong++; bad += "not named: " + show(link) + " -> " + v.severity + " " + v.host }
        }
        assertEquals(bad.take(15).joinToString("\n"), 0, wrong)
    }

    @Test fun `a link nobody can read is never safe`() {
        for (u in listOf("https://www.google.com:99999/", "https://www.google.com%00.evil.top/", "https://www.google.com\u200D/", "https://${"a.".repeat(300)}google.com/", "https://www.google.com..evil..top/",
            "https://www.google.com/url?q=https://exa%20mple.com/", "https://xn--google-.com/", "https://${"google.com.".repeat(1_000)}evil.top/")) assertFalse(show(u), check(u).safe)
    }

    @Test fun `international names are ordinary, imitations are not`() {
        val ordinary = listOf("https://www.m\u00fcller.de/", "https://xn--mller-kva.de/login", "https://\u65e5\u672c\u8a9e.jp/", "https://www.k\u00f6lner-dom.de/besuch", "https://sch\u00f6ningen.de/login",
            "https://\u043f\u0440\u0435\u0437\u0438\u0434\u0435\u043d\u0442.\u0440\u0444/", "https://\u043f\u0440\u0435\u0437\u0438\u0434\u0435\u043d\u0442.com/", "https://taller-caf\u00e9.es/contacto", "https://\u5317\u4eacbeer.cn/", "https://\u03b5\u03bb\u03bb\u03ac\u03b4\u03b1.gr/")
        for (u in ordinary) check(u).let { assertTrue(show(u) + " ${it.severity} ${it.reasons}", it.safe) }
        val fake = listOf("http://p\u0430ypal.com/login", "http://\u0440\u0430\u0443\u0440\u0430l.com/", "https://\u0430\u0440\u0440\u04CF\u0435.com/", "https://\u00e1pple.com/login", "https://xn--pypal-4ve.com/",
            "https://www.paypal\u043e.com/", "https://g\u03bfogle.com/", "https://\u0455\u0441\u043e\u0440\u0435.com/")
        for (u in fake) check(u).let { assertEquals(show(u) + " ${it.reasons}", Severity.CRITICAL, it.severity) }
        assertEquals("the person sees real letters", "www.m\u00fcller.de", check("https://www.xn--mller-kva.de/").displayHost)
    }

    @Test fun `words that contain a brand are not the brand`() {
        val ordinary = listOf("https://purchase.acme.com/order/1", "https://bookings.hotelroma.com/confirm", "https://booking.hotelroma.com/confirm", "https://pineapplehouse.com/account/login", "https://target-sports.com/login",
            "https://targetsportsusa.com/account/login", "https://steamboat.com/login", "https://smile-dental-care.com/account", "https://my-doctor-portal.com/login", "https://customer-portal.my-water-utility.com/billing/payment",
            "https://outlook.acme.com/owa/auth/logon.aspx", "https://zoom.university.edu/login", "https://gazelle.com/account/login", "https://revolution.com/account/login", "https://medicloud.com/login",
            "https://email.com/login", "https://stream.com/login", "https://finance.com/login", "https://steam7.com/login", "https://pick-ups.com/login", "https://wise-owl-books.com/login")
        for (u in ordinary) check(u).let { assertTrue("$u ${it.severity} ${it.reasons}", it.safe) }
        val phishing = listOf("https://paypalsecure.com/login", "https://appleid-verify.com/", "https://apple-support-login.com/", "https://chase-secure-login.com/verify", "https://securechase.com/login", "https://chase-online.org/pay",
            "https://amazon-account-verify.top/login", "https://target.com.evil-shop.ru/login", "https://coinbasse.com/login", "https://netfllx.com/login", "https://g00gle.com/login", "https://discordnitro.com/login", "https://steam869.info/login")
        for (u in phishing) check(u).let { assertTrue("$u ${it.severity} ${it.reasons}", it.severity >= Severity.HIGH) }
        for (u in listOf("https://steamcommunlty.com/login", "https://googel.com/login", "https://amazom.com/login", "https://applle.com/login")) check(u).let { assertFalse("$u ${it.reasons}", it.safe) }
    }
}
