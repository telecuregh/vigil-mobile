package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.email.LinkText.Verdict.*
import app.vigil.security.ml.LinearModel
import app.vigil.security.ml.Models
import app.vigil.security.ml.UrlFeaturizer
import app.vigil.security.ml.UrlRedirects
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/** An email can't hide "the text shows another site than the link opens" by writing the shown address into its link. */
class LinkTextTest {
    companion object {
        @BeforeClass @JvmStatic fun loadModels() {
            fun m(name: String) = LinearModel.fromBytes(File("src/main/assets/models/$name").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            app.vigil.security.ml.MessageModel.load(java.io.File("src/main/assets/models/message.onnx").readBytes(), java.io.File("src/main/assets/models/message_words.txt").readLines())
        }
    }
    private val brand = "www.paypal.com"
    private fun judge(shown: String, href: String, clean: Boolean = false, vouched: Boolean = false) =
        LinkText.judge(shown, UrlRedirects.expand(href).addresses.first().host.orEmpty(), href, true, clean, vouched)

    @Test fun `the brand's address inside the link hides nothing`() {
        for (tail in listOf("", "?x=https://www.paypal.com/", "#https://www.paypal.com/", "/https://www.paypal.com/", "?url=https://www.paypal.com/", "?u=https%3A%2F%2Fwww.paypal.com%2F",
            "?x=" + "https%3A%2F%2Fwww.google.com%2Furl%3Fq%3Dhttps%3A%2F%2Fwww.paypal.com%2F"))
            assertEquals(tail, MISMATCH, judge(brand, "https://quiet-meadow.com/a$tail"))
        assertEquals("a sender can confirm its own domain, so this is still noted", DETOUR, judge(brand, "https://quiet-meadow.com/a?url=https://www.paypal.com/", clean = true))
        assertEquals("not a redirect parameter", MISMATCH, judge(brand, "https://quiet-meadow.com/a?x=https://www.paypal.com/", clean = true, vouched = true))
    }
    @Test fun `honest detours stay quiet`() {
        assertEquals(SAME, judge(brand, "https://paypal.com/activity"))
        assertEquals("a sender ShieldLark knows", SAME, judge(brand, "https://click.mailer-service.com/t?url=https://www.paypal.com/", clean = true, vouched = true))
        assertEquals("a company mail filter rewrote the link", SAME, judge(brand, "https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fwww.paypal.com%2Factivity&data=05"))
        assertEquals(SAME, judge(brand, "https://urldefense.com/v3/__https://www.paypal.com/activity__;!!a!b\$"))
        assertEquals("a small site's newsletter", DETOUR, judge("riverside-library.org", "https://click.mailer-service.com/t?url=https://riverside-library.org/news"))
        assertEquals("the same name in its two spellings", SAME, judge(UrlFeaturizer.parse(UrlRedirects.canonical("https://m\u00fcller.de")).host, "https://www.xn--mller-kva.de/x"))
    }
    @Test fun `the whole email scan keeps its verdict`() {
        fun scan(link: String) = EmailScanner.scanMail(null, "Your account activity", "Accounts <notice@quiet-meadow.com>", "Please review your account activity.", "", emptyList(),
            "Please review your account activity: <a href=\"$link\">https://www.paypal.com/activity</a>")
        val plain = scan("https://quiet-meadow.com/a")
        assertEquals("${plain.findings}", Severity.HIGH, plain.severity)
        for (tail in listOf("?x=https://www.paypal.com/", "#https://www.paypal.com/", "/https://www.paypal.com/", "?url=https://www.paypal.com/")) scan("https://quiet-meadow.com/a$tail").let {
            assertTrue("$tail ${it.severity} ${it.findings}", it.severity >= Severity.HIGH && it.findings.any { f -> f.startsWith("Link text shows www.paypal.com") })
        }
    }
}
