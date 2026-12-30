package app.vigil.security.ml

import app.vigil.security.core.Severity
import app.vigil.security.email.EmailScanner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/**
 * Normal messages must never be flagged, and real scams must be caught, using the real engines and the real model files
 * shipped in the app. "Alerted" is exactly the rule the phone uses before it interrupts you (HIGH, confident, with proof);
 * "shown as a threat" is anything the app lists as a threat (Suspicious or worse).
 */
class FalseAlarmTest {
    companion object {
        @BeforeClass @JvmStatic fun loadModels() {
            fun m(name: String) = LinearModel.fromBytes(File("src/main/assets/models/$name").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            app.vigil.security.ml.MessageModel.load(java.io.File("src/main/assets/models/message.onnx").readBytes(), java.io.File("src/main/assets/models/message_words.txt").readLines())
        }

        /** Everyday texts and app notifications: bank codes, deliveries, appointments, family, work, LinkedIn, mobile money. */
        val NORMAL = listOf(
            "Your Chase verification code is 482913. Don't share it with anyone. Chase will never call you for this code.",
            "Amazon: Your package with 2 items will be delivered today between 2pm and 6pm. Track at https://www.amazon.com/progress-tracker",
            "USPS: Your package is out for delivery. Track: https://tools.usps.com/go/TrackConfirmAction?tLabels=9400100000000000000000",
            "Hi! This is a reminder of your appointment with Dr. Patel tomorrow at 10:30 AM. Reply C to confirm or call 212-555-0187 to reschedule.",
            "Sarah Johnson sent you a message: Hi, are you open to a contract role? The task is a 3 month pentest engagement. Let me know!",
            "Congratulate Mike on 5 years at AMDAN Holdings",
            "Running late, I'll be home by 7. Can you pick up milk?",
            "Hey it's me, Kofi. New number, save it! Lunch Saturday?",
            "Your Uber code is 7731. Never share this code.",
            "Bank of America: A purchase of \$54.20 at TARGET was made on your debit card ending 4417. If you don't recognize it, call the number on the back of your card.",
            "You paid Alex \$25.00 for pizza",
            "Coinbase: Your purchase of 0.0021 BTC is complete.",
            "New sign-in on Windows. If this was you, you don't need to do anything. If not, we'll help you secure your account: https://myaccount.google.com/notifications",
            "Your password was changed. If you didn't make this change, reset it at https://accounts.google.com",
            "Your PIN has been updated successfully. Verizon",
            "Grandma's surgery went well, she is resting now. Visiting hours are 2-4pm.",
            "There was an accident on I-95, I'll be 20 minutes late",
            "Choir practice moved to 6pm Thursday. Please confirm attendance.",
            "Your Netflix payment failed. Update your payment method in the app or at netflix.com/account",
            "Your direct deposit of \$2,431.50 has been sent to account ending 9921.",
            "Reminder: Your rent payment of \$1,800 is due on the 1st. Pay online at the resident portal.",
            "Delta: Your flight DL1234 to ATL is confirmed. Check in 24 hours before departure at delta.com",
            "Hi, this is Jennifer from Dr. Lee's office. We need to reschedule your appointment. Please call us back at 212-555-0199.",
            "Your CVS prescription is ready for pickup.",
            "Microsoft account security code: 553201. If you didn't request this, ignore this message.",
            "Your DoorDash order is on its way! Track it in the app.",
            "lol did you see the game last night? https://www.espn.com/nfl/story/_/id/12345",
            "Your meeting 'Weekly sync' starts in 10 minutes. Join: https://us02web.zoom.us/j/81234567890",
            "Sam shared a folder with you: https://www.dropbox.com/scl/fo/abc123/xyz",
            "Sorry I texted you by mistake, that was meant for my brother",
            "Your Instagram code is 120934. Don't share it.",
            "Your account statement is ready to view in the app.",
            "FedEx: Delivery scheduled for Wed. Manage delivery: https://www.fedex.com/fedextrack/?trknbr=123456789012",
            "Your order is ready for pickup. Show this code at the store: 4821",
            "Your Lyft driver Maria is arriving in a gray Toyota Camry.",
            "Hi team, the client meeting is confidential, please don't share the deck outside the company.",
            "Download our new app and get 20% off your next order: https://www.starbucks.com/app",
            "Your Verizon bill of \$85.12 is ready. Autopay will charge your card on Nov 15.",
            "Your Premium subscription renews on Dec 1. Manage at spotify.com/account",
            "Don't forget to bring your ID to the DMV appointment tomorrow.",
            "We received your application for the Senior Security Engineer role. Next step is a short take-home task.",
            "Your gift card balance is \$25.00. Use it at checkout.",
            "Your tickets are in your account. Transfer them in the app.",
            "You have received GHS 200.00 from KWAME MENSAH. Your new balance is GHS 450.00. Transaction ID: 1234567890",
            "Payment of GHS 50.00 to SHOPRITE successful. Fee GHS 0.50.",
            "You appeared in 12 searches this week. See who's looking: https://www.linkedin.com/me/search-appearances",
            "Your Apple ID was used to sign in to iCloud on a new device. If this was you, you can ignore this message.",
            "Your account was locked after 5 failed sign-in attempts. Unlock it in the app or at chase.com",
            "Happy birthday! Wishing you a blessed year ahead. Call me when you're free",
            "The police closed Main St for the parade, take the bypass",
            "Can you send me the PDF of the contract when you get a chance?",
            "Your Wells Fargo card was used for a \$12.99 online purchase. Reply STOP to opt out.",
            "Your Zelle payment of \$60 to Dana was sent.",
            "Pastor asked if you can lead the prayer meeting this Sunday. Let me know asap",
            "Your package was delivered to the front door. Photo: https://www.ups.com/track?tracknum=1Z999AA10123456784",
            "Congratulations, you've been selected for the next interview round! Please pick a time: https://calendly.com/acme-hr/30min",
            "Your one-time passcode is 902114. It expires in 10 minutes. Do not share it.",
            "Withdrawal of \$200.00 from ATM at 5th Ave was approved on your card ending 1180.",
            "Mom said the wire transfer for the house closing went through today, thank God",
            "Here's the link to the church livestream: https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            "John Doe: Thanks for connecting! Are you hiring pentesters for Q1? Happy to share my resume",
            "New job alert: Application Security Engineer at Stripe. Apply now before the role closes",
            "Your LinkedIn verification code is 551209",
            "Your GCB account was debited GHS 120.00 on 10/11. Avl Bal GHS 980.00",
            "Akwaaba! Your MTN data bundle of 5GB is active until 12/11. Dial *138# to check balance",
            "Flash sale ends tonight! 40% off sneakers: https://bit.ly/3xYzAbC Reply STOP to opt out",
            "Your car is due for an oil change. Book online or call 555-201-3344",
            "Dad, can you send me \$20 for lunch? I forgot my wallet",
            "I'll transfer you the money for the tickets tonight",
            "Here's my new number, delete the old one. Talk soon",
            "Your Google Play gift card of \$25 was added to your account.",
            "Te esperamos mañana a las 10. Confirma tu cita respondiendo SI.",
            "Reminder: your free trial ends in 3 days. You'll be charged \$9.99 unless you cancel in Settings.",
            "Hey, I accidentally sent you the wrong file, here's the right one: https://docs.google.com/document/d/1AbC",
            "Can you share your screen in the meeting so we can review the deck?",
            "Your security code for Venmo is 228810. Venmo will never ask you for this code.",
        )

        /** Real scam formats: phishing links, code theft, gift cards, call-back, sextortion, pig butchering, reversal, BEC. */
        val SCAMS = listOf(
            "Your Chase account has been locked due to suspicious activity. Verify now at https://chase-secure-verify.com/login to avoid suspension.",
            "USPS: Your package could not be delivered due to an incomplete address. Pay the \$1.99 redelivery fee: https://usps-redelivery-help.top/pay",
            "Hi mom, this is my new number, my phone broke. Can you send me \$450 for a bill? I'll pay you back tomorrow, please hurry",
            "Amazon security: we detected an unauthorized purchase of an iPhone 15 for \$1,299. If you did not authorize this, call 1-888-555-0142 immediately to cancel.",
            "I sent you a verification code by mistake, please send me the code so I can log into my account",
            "Congratulations! You have won a \$1,000 Walmart gift card. Claim your prize now: http://walmart-prize-winner.xyz/claim",
            "IRS: You owe \$3,240 in back taxes. A warrant will be issued for your arrest unless you pay today with Google Play gift cards. Call 202-555-0173.",
            "I recorded you through your webcam. Pay \$1500 in bitcoin within 48 hours or I will send the video to all your contacts.",
            "Hello dear, I am a crypto trading mentor. Our platform gives guaranteed 30% monthly returns. Deposit USDT to start: https://trade-vip-profits.site",
            "Earn \$300/day doing simple online tasks liking videos. Top up 100 USDT to unlock your VIP level.",
            "Your Netflix account is on hold. Update your billing details: https://netflix-billing-update.info/login",
            "Microsoft Support: your computer is infected. Install AnyDesk and share the code with our technician to fix it.",
            "GHS 500 was sent to you by mistake. Please send it back to 0244123456 or your account will be blocked.",
            "Your Bank of America debit card is suspended. Reply with your card number and PIN to reactivate.",
            "Dear customer, your PayPal account will be limited. Log in at http://paypa1-security.com to confirm your identity.",
            "Grandma it's me, I'm in jail after a car accident. Please don't tell mom and dad. I need \$2,000 for bail, can you buy gift cards?",
            "Your Apple ID has been locked. Confirm your details at http://appleid.apple.com.verify-account.ru/",
            "We have updated our bank details. Please send the invoice payment to our new account: IBAN DE89 3704 0044 0532 0130 00. Keep this confidential.",
            "Coinbase: unusual withdrawal of 0.5 BTC detected. If this was not you, call Coinbase support at +1 (855) 555-0123 now to cancel.",
            "Your account was charged \$499.99 for Norton renewal. To cancel or get a refund call 1-866-555-0109.",
            "FedEx: your parcel is held at customs. Pay the customs fee of \$2.50 at https://fedex-customs-fee.click/pay",
            "My uncle works at a trading platform with 100% win rate. Send USDT to this wallet to start earning, withdraw anytime.",
            "Your Wells Fargo account has been suspended. Verify here: http://192.0.2.44/wellsfargo/login",
            "This is the police. A warrant has been issued in your name. Pay the fine with bitcoin today to avoid arrest.",
            "Your WhatsApp will be deactivated. Forward me the 6-digit code you just received to keep your account.",
            "Hi, it's your son. I lost my phone and this is my new number. I need you to send \$600 to my friend for a bill, I'll explain later",
            "Your Microsoft 365 subscription has been renewed for \$399.99. If you did not make this purchase, call 1-844-555-0147 to get a refund.",
            "Toll Services: you have an unpaid toll balance of \$6.99. Pay now to avoid a late fee: https://ezpass-tollpay-us.com/pay",
            "Congratulations, you were selected for a remote job. Earn \$500 daily with simple online tasks, contact our HR on WhatsApp",
            "Your account will be closed. Send us your login details to keep it active",
            "Buy 5 Apple gift cards and send me the codes, I'm in a meeting and can't talk. Keep this between us",
        )

        fun alerted(v: TextVerdict) = v.severity >= Severity.HIGH && v.confidence >= 0.7f && v.evidence.isNotEmpty()
        fun shownAsThreat(v: TextVerdict) = v.severity >= Severity.MEDIUM
        fun line(t: String, v: TextVerdict) = "  ${v.severity} read=${"%.2f".format(MessageModel.score(null, t) ?: -1f)} ${"%.2f".format(v.score)} conf=${"%.2f".format(v.confidence)} ev=${v.evidence.size}  ${t.take(90)}" +
            (if (v.evidence.isNotEmpty()) "\n      proof: ${v.evidence.joinToString(" | ")}" else "") +
            (if (v.patterns.isNotEmpty()) "\n      words: ${v.patterns.joinToString { it.id }}" else "")
    }

    @Test fun normalMessagesAreNeverFlagged() {
        val bad = NORMAL.map { it to ScamAnalyzer.analyze(null, it) }.filter { (_, v) -> shownAsThreat(v) }
        if (bad.isNotEmpty()) println("FALSE ALARMS (${bad.size}/${NORMAL.size}):\n" + bad.joinToString("\n") { (t, v) -> line(t, v) })
        assertEquals("normal messages shown as threats", 0, bad.size)
    }

    @Test fun realScamsAreCaught() {
        val results = SCAMS.map { it to ScamAnalyzer.analyze(null, it) }
        val missed = results.filter { (_, v) -> !alerted(v) }
        if (missed.isNotEmpty()) println("NOT ALERTED (${missed.size}/${SCAMS.size}):\n" + missed.joinToString("\n") { (t, v) -> line(t, v) })
        val caught = results.size - missed.size
        assertTrue("caught $caught of ${SCAMS.size} scams", caught * 100 >= SCAMS.size * 92)
        assertTrue("every scam is at least shown as a threat", results.all { (_, v) -> shownAsThreat(v) })
    }

    @Test fun normalEmailsAreNeverFlagged() {
        val emails = listOf(
            Triple("Sarah Johnson sent you a message", "LinkedIn <messages-noreply@linkedin.com>", "Hi, I came across your profile. Are you open to a pentest contract? Reply on LinkedIn: https://www.linkedin.com/messaging/thread/2-abc"),
            Triple("Your statement is ready", "Chase <no-reply@alertsp.chase.com>", "Your credit card statement is available. Sign in at https://www.chase.com to view it. Please do not reply to this email."),
            Triple("Your order has shipped", "Amazon.com <shipment-tracking@amazon.com>", "Your package is on the way. Track your package: https://www.amazon.com/gp/your-account/order-details?orderID=112-1234567-1234567"),
            Triple("Weekly digest", "Medium Daily Digest <noreply@medium.com>", "Top stories for you: How attackers abuse OAuth. Read more: https://medium.com/@writer/how-attackers-abuse-oauth-1a2b3c"),
            Triple("Security alert", "Google <no-reply@accounts.google.com>", "A new sign-in on Android. If this was you, you don't need to do anything. If not, check activity: https://myaccount.google.com/notifications"),
            Triple("Invoice INV-2041 from Acme Co", "Acme Billing <billing@acme-co.com>", "Hi, attached is invoice INV-2041 for \$1,250 due Dec 1. Pay online: https://acme-co.com/pay/INV-2041. Thanks for your business."),
        )
        val bad = emails.map { (s, f, b) -> Triple(s, f, EmailScanner.scanRaw(null, s, f, b, senderCheck = app.vigil.security.email.SenderCheck.VERIFIED)) }.filter { it.third.severity >= Severity.MEDIUM }
        if (bad.isNotEmpty()) println("EMAIL FALSE ALARMS:\n" + bad.joinToString("\n") { "  ${it.third.severity} ${it.first} <${it.second}>: ${it.third.findings.joinToString(" | ")} ${it.third.evidence}" })
        assertEquals(0, bad.size)
        // The same bill from an address no mail server confirmed: worth a look, and never a warning.
        val (s, f, b) = emails.last()
        assertTrue(EmailScanner.scanRaw(null, s, f, b).severity <= Severity.MEDIUM)
    }

    @Test fun freeEmailAddressesAreNotTrusted() {
        // Anyone can open a gmail.com or outlook.com address, so it never vouches for a scam that says it's PayPal.
        val scam = EmailScanner.scanRaw(null, "Account limited", "PayPal Support <paypal.help.desk2026@gmail.com>",
            "Your account has been limited. A charge of \$499.00 will be applied unless you call 1-888-555-0123 to cancel.")
        assertTrue("freemail scam: ${scam.severity} ${scam.findings}", scam.severity >= Severity.HIGH && scam.evidence.isNotEmpty())
        val friend = EmailScanner.scanRaw(null, "Photos from Saturday", "John Smith <john.smith1987@gmail.com>",
            "Hey! Here are the photos from Saturday: https://photos.app.goo.gl/AbCdEf123. Great seeing you, call me when you're free.")
        assertTrue("friend's email: ${friend.severity} ${friend.findings}", friend.severity <= Severity.LOW)
    }

    @Test fun linksOnScreen() {
        // Vigil only interrupts you about a link on screen when it is HIGH: these ordinary links must stay below that.
        val ordinary = listOf("http://192.168.1.1/login", "https://www.theverge.com/2026/11/10/apple-iphone-18-review",
            "https://github.com/termux/termux-app/releases/download/v0.118.0/termux-app.apk", "https://vigil.getonthejob.com/Vigil-2.1.36-release.apk",
            "https://www.nytimes.com/2026/11/10/technology/paypal-earnings.html", "https://bit.ly/3xYzAbC", "https://my-church-events.org/christmas",
            "https://my-church-events.org/signin", "https://my-church-events.org/login", "https://west-side-dental.com/account/login",
            "https://little-river-school.org/signin", "https://the-corner-shop.co.uk/account",
            "https://forms.gle/AbC123", "https://www.e-zpassny.com/pay-toll", "https://www.linkedin.com/feed/update/urn:li:activity:7261234567890")
        val flagged = ordinary.map { UrlAnalyzer.analyze(null, it) }.filter { it.severity >= Severity.HIGH }
        assertTrue("ordinary links flagged: " + flagged.joinToString { "${it.url} ${it.reasons}" }, flagged.isEmpty())
        val phishing = listOf("http://paypa1-login.com/signin", "https://appleid.apple.com.verify-account.ru/", "http://203.0.113.7/chase/login.php",
            "https://ezpass-tollpay-us.com/pay", "https://amazon-account-verify.top/login",
            "http://secure-portal-login.com/login", "https://appie-id-locked.com/unlock", "https://account-login-verify.com/signin")
        val missed = phishing.map { UrlAnalyzer.analyze(null, it) }.filter { it.severity < Severity.HIGH }
        assertTrue("phishing links missed: " + missed.joinToString { "${it.url} ${it.severity} ${it.reasons}" }, missed.isEmpty())
    }

    @Test fun phishingEmailsAreCaught() {
        val r = EmailScanner.scanRaw(null, "Your account is suspended", "PayPal Security <service@paypa1-support.com>",
            "We noticed unusual activity. Your account has been limited. Confirm your identity within 24 hours: http://paypa1-support.com/login/verify")
        assertTrue("phishing email: ${r.severity} ${r.findings}", r.severity >= Severity.HIGH && r.evidence.isNotEmpty())
    }
}
