package app.vigil.security.proof

import app.vigil.security.email.EmailScanner
import app.vigil.security.ml.Genuine
import app.vigil.security.ml.LinearModel
import app.vigil.security.ml.MessageModel
import app.vigil.security.ml.Models
import app.vigil.security.ml.ScamAnalyzer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/** Every part of a message is held against a genuine one: address, sender check, answer address, links, files and what it asks for. */
class InvestigationTest {
    companion object {
        @BeforeClass @JvmStatic fun load() {
            fun m(n: String) = LinearModel.fromBytes(File("src/main/assets/models/$n").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            MessageModel.load(File("src/main/assets/models/message.onnx").readBytes(), File("src/main/assets/models/message_words.txt").readLines())
        }
    }
    private fun CaseFile.step(part: String) = steps.first { it.part == part }
    private fun CaseFile.asks() = steps.filter { it.part == "What it asks for" }

    @Test fun aFakeCompanyEmailIsComparedPartByPart() {
        val r = EmailScanner.scanMail(null, "Your account is limited", "PayPal Support <help@account-review.top>", "Dear customer,\nWe limited your PayPal account. Verify now: https://paypal.com.account-review.top/login or it will be closed within 24 hours.\nReply with your card number and PIN.",
            replyTo = "desk4471@gmail.com", auth = "mx.example.com; spf=fail smtp.mailfrom=account-review.top; dkim=none; dmarc=fail header.from=account-review.top", returnPath = "<bounce@mailer77.click>", lookup = { 4 }, mailbox = "me@example.com")
        val c = Proofs.mail(null, r)
        c.step("The sender's address").let { assertEquals(Fit.DIFFERS, it.fit); assertEquals("help@account-review.top", it.saw); assertTrue(it.real, "@paypal.com" in it.real && "account-review.top" in it.real) }
        assertEquals(Fit.DIFFERS, c.step("Domain authentication").fit)
        c.step("Where your answer goes").let { assertEquals(Fit.DIFFERS, it.fit); assertEquals("desk4471@gmail.com", it.saw) }
        assertEquals("bounce@mailer77.click", c.step("Hidden return address").saw)
        assertEquals(Fit.DIFFERS, c.step("Age of the sender's domain").fit)
        c.step("A link").let { assertEquals(Fit.DIFFERS, it.fit); assertTrue(it.saw, "account-review.top" in it.saw); assertTrue(it.marks.isNotEmpty()) }
        assertTrue("${c.asks()}", c.asks().any { a -> "PIN" in a.saw && a.marks.any { "PIN" in c.text.substring(it.start, it.end) } })
        // The whole email is there to read, with its lines.
        assertTrue(c.text, "Your account is limited" in c.text && "Dear customer,\nWe limited" in c.text)
        assertTrue(c.way.isNotBlank() && c.about.isNotBlank())
    }

    @Test fun aGenuineEmailFitsInEveryPartThatCanBeChecked() {
        val r = EmailScanner.scanMail(null, "Receipt for your payment to Blue Cafe", "PayPal <service@paypal.com>", "Hello Ama Mensah,\nYou sent \$14.20 USD to Blue Cafe. Transaction ID 7XK22019AA. See it in your account: https://www.paypal.com/activity\nPayPal will never ask for your password in an email.",
            auth = "mx.example.com; spf=pass smtp.mailfrom=paypal.com; dkim=pass header.d=paypal.com; dmarc=pass header.from=paypal.com", returnPath = "<bounce@paypal.com>", mailbox = "me@example.com")
        val c = Proofs.mail(null, r)
        assertEquals("${c.steps}", 0, Investigation.count(c).first)
        assertTrue("${c.steps}", c.steps.count { it.fit == Fit.FITS } >= 4)
    }

    private fun text(t: String, from: String) = ScamAnalyzer.analyze(null, t).let { Proofs.message(null, t, it, from) }

    @Test fun aTextIsComparedToo() {
        val bad = text("USPS: your parcel is on hold, the address is incomplete. Pay the 0.99 fee today: https://usps-fix.top/a", "+1 555 201 3344")
        assertEquals("A delivery message", bad.about)
        assertEquals(Fit.DIFFERS, bad.step("Who sent it").fit); assertEquals(Fit.DIFFERS, bad.step("A link").fit); assertEquals(Fit.DIFFERS, bad.asks().first().fit)
        val good = text("USPS: Your item was delivered at the front door on December 24 at 1:12 pm.", "28777")
        assertEquals(0, Investigation.count(good).first); assertEquals(Fit.FITS, good.step("Who sent it").fit)
    }

    @Test fun callsAreComparedWithoutKeepingTheirWords() {
        val c = Proofs.plain(Place.CALL, listOf("Police, a court or an agency threatens you or wants money"), Sure.STRONG)
        assertEquals("", c.text); assertEquals(Fit.DIFFERS, c.steps.single().fit); assertEquals(Genuine.Kind.POLICE.never, c.steps.single().real)
    }

    @Test fun adviceIsNotARequestAndABaitWarningDoesNotHideOne() {
        fun ids(t: String) = Genuine.hits(t, emptyList()).map { it.never.id }
        assertEquals(emptyList<String>(), ids("Your bank will never ask for your PIN. Do not share your PIN or code with anyone."))
        assertEquals(emptyList<String>(), ids("There is no such thing as digital arrest. If anyone threatens you on a video call, disconnect and dial 1930."))
        assertTrue("n-secret" in ids("Beware of fraudsters. Send us the PIN and the code you just got to keep your wallet."))
    }

    @Test fun messagesAreRecognizedForWhatTheyAre() {
        for ((t, k) in listOf(
            "Your electricity will be disconnected tonight because last month's bill was not paid." to Genuine.Kind.POWER,
            "Hi mum, it's me, this is my new number" to Genuine.Kind.FAMILY, "482913 is your verification code" to Genuine.Kind.CODE,
            "You have an unpaid toll on your vehicle" to Genuine.Kind.ROAD, "We are hiring, remote part-time job, 200 dollars per day" to Genuine.Kind.JOB,
            "This is the police. There is a warrant for your arrest" to Genuine.Kind.POLICE)) assertEquals(t, k, Genuine.kind(t))
    }
}
