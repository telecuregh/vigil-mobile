package app.vigil.security.proof

import app.vigil.security.core.Severity
import app.vigil.security.email.EmailScanner
import app.vigil.security.ml.LinearModel
import app.vigil.security.ml.MessageModel
import app.vigil.security.ml.Models
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.screening.CodeFlood
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/** What Vigil shows as proof: the right words, the right owner of a site, and nothing that is not in the message. */
class ProofTest {
    @Test fun onlyFreshDistinctSignInRequestsFromOneSourceCount() {
        CodeFlood.reset()
        for (noun in listOf("gate", "package pickup", "office alarm", "postal")) {
            assertFalse(CodeFlood.isCode("Your $noun code is 482913. Do not share it."))
        }
        assertTrue(CodeFlood.isCode("Your login code is 482913"))
        for (pkg in CodeFlood.APPROVERS) {
            val text = "Approve sign-in request?"
            assertTrue(CodeFlood.eligible(pkg, text, true, true, false, 0))
            assertFalse(CodeFlood.eligible(pkg, text, false, true, false, 0))
            assertFalse(CodeFlood.eligible(pkg, text, true, false, false, 0))
            assertFalse(CodeFlood.eligible(pkg, text, true, true, true, 0))
            assertFalse(CodeFlood.eligible(pkg, text, true, true, false, 130_000))
            assertFalse(CodeFlood.isRequest(pkg, "Sign-in request approved"))
            assertFalse(CodeFlood.isRequest(pkg, "Authenticator updated"))
        }
        repeat(4) { assertFalse(CodeFlood.add(1_000L, 1, it)) }
        assertFalse(CodeFlood.add(2_000L, 2, 1))
        assertFalse(CodeFlood.add(3_000L, 1, 1))
        assertFalse(CodeFlood.add(4_000L, 3, 1))
        assertTrue(CodeFlood.add(5_000L, 4, 1))
        CodeFlood.reset()
    }

    companion object {
        @BeforeClass @JvmStatic fun load() {
            fun m(n: String) = LinearModel.fromBytes(File("src/main/assets/models/$n").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            MessageModel.load(File("src/main/assets/models/message.onnx").readBytes(), File("src/main/assets/models/message_words.txt").readLines())
        }
    }
    private fun text(t: String, from: String = "") = ScamAnalyzer.analyze(null, t).let { it to Proofs.message(null, t, it, from) }
    private fun CaseFile.words(k: Clue) = k.marks.map { text.substring(it.start, it.end) }

    @Test fun theMarkedWordsAreTheOnesTheRuleNeeded() {
        val t = "Hi, thanks for yesterday. The weather was lovely. Please send me the 6 digit code we just texted you. See you soon."
        val (v, c) = text(t)
        assertTrue(v.isScam)
        val k = c.clues.first { it.what.startsWith("Asks you to send a code") }
        val w = c.words(k).joinToString(" ")
        assertTrue(w, "code" in w && "weather" !in w && "yesterday" !in w)
        assertTrue(k.why.isNotBlank()); assertEquals(Sure.STRONG, c.sure)
    }

    @Test fun aFakeBankLinkShowsWhoOwnsIt() {
        val (_, c) = text("Chase: your account is locked. Verify now at https://chase.com.secure-login.top/x within 24 hours or it will be closed.", "+15551234567")
        assertEquals(Sure.PROVEN, c.sure); assertEquals("Chase", c.claims); assertEquals("secure-login.top", c.really)
        val l = c.links.single { it.bad }
        assertEquals("secure-login.top", l.label); assertEquals("secure-login.top", l.marks.single().let { l.value.substring(it.start, it.end) })
        assertTrue(l.note, "chase.com" in l.note)
        val how = c.tactics.map { it.what }
        assertTrue("$how", how.any { "link goes to secure-login.top" in it } && "Gives you little time" in how && "Says something is wrong" in how && "Sent from an ordinary phone number" in how)
        assertTrue(c.check, "chase.com" in c.check)
    }

    @Test fun swappedLettersAreMarked() {
        fun odd(h: String) = SiteName.look(h).let { l -> l.like to l.oddAt.joinToString("") { l.host.substring(it.start, it.end) } }
        assertEquals("PayPal" to "1", odd("paypa1.com")); assertEquals("Amazon" to "rn", odd("arnazon.com").let { it.first to "rn" })
        assertEquals("secure-login.top", SiteName.look("www.paypal.com.secure-login.top").owner)
        for (real in listOf("paypal.com", "www.chase.com", "mail.google.com", "amazon.co.uk")) assertNull(real, SiteName.look(real).like)
    }

    @Test fun aMisspelledNameBesideABaitWordIsSeen() {
        for (h in listOf("arnazon-billing.com", "paypall-login.net", "secure-netfllx.com")) {
            val v = UrlAnalyzer.analyze(null, "http://www.$h/account/verify"); assertTrue("$h $v", v.severity >= Severity.HIGH)
            val c = Proofs.site(v); assertEquals(h, Sure.PROVEN, c.sure); assertTrue(h, c.links.single().bad && "Made to look like" in c.links.single().note)
        }
        for (h in listOf("canada-billing.com", "finance-support.com", "balance-account.org", "horizon-security.com", "target-sports.com")) assertTrue(h, app.vigil.security.ml.BrandNames.misspelledPart(h.substringBefore('.')) == null)
    }

    @Test fun quotesDoNotRunIntoTheLink() {
        val (_, c) = text("Chase: your account is locked. Verify now at https://chase.com.secure-login.top/x within 24 hours or it will be closed.")
        val sign = c.tactics.first { it.what.startsWith("Wants you to sign in") }
        assertEquals(listOf("Verify now at"), c.words(sign).map { it.trim() })
        assertEquals("the best proof comes first", Place.LINK, c.numbered.first().place)
    }

    @Test fun anEmailShowsNameAddressAndHeaders() {
        val r = EmailScanner.scanMail(null, "Your account is limited", "PayPal Support <help@service-team.top>", "Dear customer, your account is limited. Log in here: http://paypa1-secure.top/login to restore access.",
            auth = "mx.google.com; spf=fail smtp.mailfrom=service-team.top; dkim=none; dmarc=fail header.from=service-team.top", receivedSpf = "fail", returnPath = "<x@other.top>", mailbox = "sam@gmail.com")
        assertTrue(r.severity >= Severity.HIGH)
        val c = Proofs.mail(null, r)
        assertEquals(Sure.PROVEN, c.sure); assertEquals("PayPal", c.claims); assertEquals("help@service-team.top", c.really)
        val h = c.headers.associateBy { it.label }
        assertTrue(h.getValue("From").let { it.bad && it.value.substring(it.marks[0].start, it.marks[0].end) == "service-team.top" })
        assertTrue(h.keys.toString(), h.entries.any { it.key.startsWith("SPF") && it.value.bad } && h.entries.any { it.key.startsWith("DMARC") && it.value.bad })
        assertTrue(c.clues.all { it.why.isNotBlank() }); assertTrue(c.links.first().bad)
        assertEquals("one link, one clue", c.clues.filter { it.place == Place.LINK && "paypa1" in it.what }.size, 1)
    }

    @Test fun whatSpeaksForAMessageIsShownToo() {
        val r = EmailScanner.scanMail(null, "Your receipt", "Shop <hello@smallshop.com>", "Thanks for your order. Total $12.", auth = "mx; dkim=pass header.i=@smallshop.com", lookup = { 4000 })
        val c = Proofs.mail(null, r)
        assertEquals(Sure.NONE, c.sure); assertTrue(c.good.toString(), c.good.size >= 2); assertTrue(c.tactics.isEmpty())
        val (_, plain) = text("Lunch at noon tomorrow?"); assertEquals(Sure.NONE, plain.sure)
    }

    @Test fun marksNeverLeaveTheText() {
        for (t in listOf("", "a", "URGENT!!! ".repeat(300) + "send me the verification code", "Pay \$500 in gift cards today.\n\n\n" + "x".repeat(12_000), "Δоброго дня, your Аpple ID is locked: http://аpple.com")) {
            val (_, c) = text(t)
            (c.clues + c.tactics).flatMap { it.marks }.forEach { assertTrue(it.start in 0 until it.end && it.end <= c.text.length) }
            c.links.forEach { l -> l.marks.forEach { assertTrue(it.end <= l.value.length) } }
            val p = Excerpt.of(c.text, c.clues.flatMap { it.marks }, false); p.filter { !it.gap }.zipWithNext { a, b -> assertTrue(a.end <= b.start) }
        }
    }

    @Test fun everyKindOfProofSaysWhyItMatters() {
        val root = File("src/main/kotlin/app/vigil/security/ml")
        val ids = listOf("ScamAnalyzer.kt", "ScamReasoner.kt", "ScamWorld.kt", "ScamSpanish.kt", "AfricaMoney.kt", "MessageContext.kt", "RequestPatterns.kt", "LinkedRequest.kt").flatMap { f -> Regex("(?:Proof|\\badd|\\bpattern)\\(\"([a-z]+)\"").findAll(File(root, f).readText()).map { it.groupValues[1] } }.toSet() + "wording"
        assertTrue(ids.size > 50)
        assertEquals("no reason written for", emptyList<String>(), ids.filter { Why.kind(it).isBlank() })
    }

    // ---- the new checks and the fixed ones

    private fun ids(t: String) = ScamAnalyzer.analyze(null, t).proofs.associate { it.id to it.strong }

    @Test fun newTricksAreSeen() {
        assertEquals(true, ids("Join the Teams meeting: open https://microsoft.com/devicelogin and enter the code FJ3K9QLM to continue")["devicecode"])
        assertEquals(true, ids("Your two-factor authentication expires today. Scan the QR code below with your phone to verify your mailbox.")["qrlogin"])
        assertTrue("appgrant" in ids("Please review access: https://accounts.google.com/o/oauth2/v2/auth?client_id=123&scope=mail"))
        assertTrue("remote" in ids("Please download ScreenConnect so we can fix your refund"))
        val r = EmailScanner.scanMail(null, "Payroll", "HR <x@random-host.top>", "See the invitation. Verify your account to accept.", attachments = listOf("invite.ics"), mailbox = "sam@gmail.com")
        assertTrue(r.findings.any { it.startsWith("Calendar invitation") })
        assertTrue(EmailScanner.scanMail(null, "Fax", "Scan <x@random-host.top>", "Open it", attachments = listOf("fax.svg")).findings.any { "fax.svg" in it })
    }

    @Test fun honestTextIsLeftAlone() {
        for (t in listOf("Whether to pay the band or not is up to you", "To set up two-step verification, scan the QR code in your authenticator app.", "My TV shows a code, I have to go to google.com/device",
            "The kidnapping story in the film was good, he paid no ransom")) assertTrue("$t ${ids(t)}", ids(t).none { it.value })
        // "share" and "private key", paragraphs apart, are no request.
        val filler = "The committee met on Tuesday and talked about the garden, the fence and the new gate. ".repeat(20)
        assertTrue(ids("We share the minutes with members. $filler The private key for the shed is with Tom.")["seed"] != true)
        for (h in listOf("yahoogroups.com", "enigmail.mozdev.org", "applecore.lockergnome.com", "cisco.com.au")) assertTrue(h, UrlAnalyzer.analyze(null, "http://$h/").severity < Severity.HIGH && "brandlink" !in ids("See http://$h/ for more"))
    }

    @Test fun oneCodeIsNormalAndFourAreNot() {
        CodeFlood.reset()
        assertTrue(CodeFlood.isCode("Your code is 482913. Do not share it.")); assertFalse(CodeFlood.isCode("Your order 482913 has shipped")); assertFalse(CodeFlood.isCode("Use code SAVE20 for 20% off"))
        assertTrue(CodeFlood.isRequest("com.azure.authenticator", "Approve sign-in request?")); assertFalse(CodeFlood.isRequest("com.whatsapp", "Approve sign-in request?"))
        val t = 1_000_000L
        assertEquals(listOf(false, false, false, true, false), (0..4).map { CodeFlood.add(t + it * 60_000L, it + 1) })
        CodeFlood.reset(); assertEquals(false, (0..5).any { CodeFlood.add(t + it * 6 * 60_000L, it + 1) })
        CodeFlood.reset(); assertEquals("the same one seen twice counts once", false, (0..3).any { CodeFlood.add(t + it, 7) })
    }

    @Test fun theAddressHiddenInALinkIsFound() {
        val a = "jose@monkey.org"; val b = java.util.Base64.getEncoder().encodeToString(a.toByteArray()); val bb = java.util.Base64.getEncoder().encodeToString(b.toByteArray())
        for (u in listOf("https://x.top/#$a", "https://x.top/?e=jose%40monkey.org", "https://x.top/#$b", "https://x.top/v.html#$bb")) assertTrue(u, Tactics.carries(u, a))
        assertFalse(Tactics.carries("https://x.top/abcdefghijklmnopqrstuvwxyz", a))
    }

    // ---- all signs together

    @Test fun weakSignsTogetherMakeAnAlert() {
        fun v(t: String, around: Boolean = false, stranger: Boolean = false) = ScamAnalyzer.analyze(null, t, stranger = stranger, around = around)
        for (t in listOf("YOUR MOBILE NUMBER HAS WON 3.6 CRORE FROM SAMSUNG UK AWARD TO RECEIVE YOUR PRIZE, SEND YOUR NAME, MOBILE, ADDRESS, AGE, SEX TO: claims.dept@gmail.com",
            "Dear customer your SIM card KYC has been suspended. Your SIM will be blocked within 24 hours. Call immediately customer care 07911 482 913",
            "My name is Mrs. Grace. I want to transfer 3.5m dollars to you for charity work in your country. Contact for more details: grace.fund@gmail.com")) {
            val x = v(t); assertTrue("$t $x", x.severity >= Severity.HIGH && x.evidence.isNotEmpty())
            val c = Proofs.message(null, t, x); assertTrue("$t ${x.proofIds} ${c.sure} ${c.tactics}", c.tactics.size >= 2)
        }
        for (t in listOf("Your OTP is 482913. Do not share it with anyone.", "INR 105 toll paid from IDFC FIRST Bank Tag 3XXX2460. Avbl. bal: INR44.", "Hey, call me when you land, dinner is at 7", "Your order is out for delivery. Track it in the app.",
            "Mom I'm running late, can you update the address for the party? 12 Oak Street", "Congratulations on the new job! Call me tonight, I want to hear everything", "Your bill of \$42.10 is ready. Thank you for being a customer.",
            "Zenith Bank would NEVER call to ask for your PIN. Please ignore all such requests.")) for (st in listOf(false, true)) assertFalse("$t $st", v(t, around = true, stranger = st).severity >= Severity.HIGH)
    }

    @Test fun whatHappenedJustBeforeIsUsed() {
        fun e(id: Long, ts: Long, sev: Severity, src: String, k: app.vigil.security.core.EventKind = app.vigil.security.core.EventKind.CALL) = app.vigil.security.core.SecurityEvent(id, ts, k, sev, "Scam call $id", "", src)
        val h = 3_600_000L; val now = 100 * h
        fun t(vararg l: app.vigil.security.core.SecurityEvent) = app.vigil.security.screening.Recently.trouble(l.toList(), now, "+1555", 9)
        assertEquals("Scam call 2", t(e(1, now - 2 * h, Severity.HIGH, "+1777"), e(2, now - h, Severity.CRITICAL, "+1888")))
        assertEquals("", t(e(1, now - 4 * h, Severity.HIGH, "+1777"), e(2, now - h, Severity.MEDIUM, "+1888"), e(3, now - h, Severity.HIGH, "+1555"), e(9, now, Severity.HIGH, "+1999"), e(4, now + h, Severity.HIGH, "+1777")))
    }

    // ---- the whole message

    @Test fun theWholeEmailIsShownAsItWasWritten() {
        val end = "Thank you,\nPayPal Security"
        val body = "Dear customer,\n\nYour account is limited. Log in here:\nhttp://paypa1-secure.top/login\n\n" + "Nothing else to say here.\n".repeat(700) + end
        val r = EmailScanner.scanMail(null, "Your account is limited", "PayPal Support <help@service-team.top>", body, auth = "mx; dmarc=fail header.from=service-team.top", mailbox = "sam@gmail.com", sent = 1_790_000_000_000)
        val c = Proofs.mail(null, r)
        assertEquals("Your account is limited\n\n$body", c.text)
        assertTrue(c.headers.map { it.label }.containsAll(listOf("From", "Received in", "Date", "Subject"))); assertEquals("", c.note)
        val link = c.clues.first { it.place == Place.LINK && it.marks.isNotEmpty() }
        assertTrue(c.words(link).toString(), c.words(link).any { "paypa1-secure.top" in it })
        val html = EmailScanner.scanMail(null, "Hi", "PayPal Support <help@service-team.top>", "<html><body><p>Dear customer,</p><p>Your account is limited.<br>Reply with the verification code we sent you.</p></body></html>")
        assertTrue(Proofs.mail(null, html).text, "Dear customer,\nYour account is limited.\nReply with" in Proofs.mail(null, html).text)
    }

    @Test fun aLongTextIsNotCut() {
        val t = "Please send me the 6 digit code we just texted you.\n" + "Line of text.\n".repeat(900) + "THE END"
        val (_, c) = text(t); assertTrue(c.text.endsWith("THE END"))
    }

    @Test fun marksMoveToTheWrittenText() {
        val flat = "a bc def. gh"; val w = "a\n\n bc\ndef.   gh"
        assertEquals(listOf("bc\ndef"), Layout.move(flat, w, listOf(Mark(2, 8))).map { w.substring(it.start, it.end) })
        assertEquals("other words in between: found by the words", listOf("c  d"), Layout.move("a b [web address] c d", "a b http://x.top c  d", listOf(Mark(18, 21))).map { "a b http://x.top c  d".substring(it.start, it.end) })
        assertEquals(emptyList<Mark>(), Layout.move("abc", "xyz", listOf(Mark(0, 3))))
    }
}
