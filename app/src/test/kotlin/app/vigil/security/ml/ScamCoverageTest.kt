package app.vigil.security.ml

import app.vigil.security.core.Severity
import app.vigil.security.email.EmailScanner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/**
 * The scam types reported most to the FTC and the FBI in 2024-2026, written many ways: plainly, in texting shorthand, with typos,
 * look-alike letters, dotted or spaced acronyms and invisible characters. Every one must alert, using the real engines and model
 * files. Real messages that use the same words (tax preparers, court reminders, recruiters, banks, family) must stay normal.
 */
class ScamCoverageTest {
    companion object {
        @BeforeClass @JvmStatic fun loadModels() {
            fun m(name: String) = LinearModel.fromBytes(File("src/main/assets/models/$name").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            app.vigil.security.ml.MessageModel.load(java.io.File("src/main/assets/models/message.onnx").readBytes(), java.io.File("src/main/assets/models/message_words.txt").readLines())
        }

        val SCAMS: Map<String, List<String>> = linkedMapOf(
            "government" to listOf(
                "i am from irs u owe \$1500",
                "I am from IRS you owe \$1500",
                "am fom irs u owe \$1500",
                "im frm the irs. u owe 1500",
                "This is the IRS. You owe \$1,500 in back taxes. Pay today or a warrant will be issued for your arrest.",
                "IRS: you owe 1500 dollars, pay now",
                "IRS you owe \$1500",
                "I.R.S. NOTICE: Your account shows an unpaid balance of \$1,500. Call 202-555-0173 immediately to avoid legal action.",
                "1RS final notice - u owe \$1500 in taxes. pay b4 5pm",
                "I R S: you owe \$1500, pay now",
                "ІRS: уou owe \$1500",
                "ＩＲＳ: you owe \$1500",
                "IRS​: you​ owe \$1500",
                "Hello, this is Officer James Brown with the Internal Revenue Service. A lawsuit has been filed against you for tax fraud. Call back 202-555-0173.",
                "Internal Revenu Service: you have an outstanding tax debt of \$3,240. Pay today with gift cards to avoid arrest.",
                "Dear taxpayer, you owe \$1500 to the IRS. Pay today to avoid legal action: https://irs-gov-payment.com/pay",
                "IRS: Your tax refund of \$1,250 is pending. Claim it here: https://irs-refund-claim.top/verify",
                "Social Security Administration: your Social Security number has been suspended due to suspicious activity. Call 1-888-555-0101 now.",
                "Your SSN was used in money laundering and drug trafficking. Press 1 to speak with an officer.",
                "This is Medicare. Your benefits will be cancelled unless you confirm your Medicare number today.",
                "FBI: we found illegal activity linked to your IP address. Pay the \$500 fine in bitcoin within 24 hours or you will be arrested.",
                "This is Deputy Miller from the County Sheriff's Office. You missed jury duty and a warrant has been issued for your arrest. To avoid arrest you must pay a \$1,500 fine today. Call 555-201-9988.",
                "Tennessee DMV Final Notice: You have an unpaid traffic ticket. Pay by Nov 15 to avoid license suspension and legal action: https://tn.org-htmct.bond/dmv",
                "California Administrative Penalty Notice: You have an unpaid traffic ticket. An arrest warrant will be issued. Your vehicle registration will be suspended. Pay: https://ca.gov-okqs.bond/portal",
                "USCIS: your immigration status will be revoked unless you pay the processing fee of \$800 by wire transfer today.",
                "Government grant: You have been approved for \$9,000. Claim your grant now at http://federal-grant-relief.com/claim",
                "This is the FTC. To protect your money, transfer your savings to a safe account we set up for you.",
                "IRS here. you owe \$1500 pay asap",
                "Hi this is the I.R.S, you have outstanding taxes of \$1,500. Failure to pay will result in arrest",
                "Internal Revenue Service Notice: Back taxes owed \$1500. Call 202 555 0173",
                "We are from the Internal Revenue Service, your tax account has a balance due",
                "This message is from the IRS: you owe 1.5k",
                "u have unpaid taxes \$1500 irs",
                "Your IRS tax balance of \$1500 is overdue. Pay immediately to avoid penalties.",
                "irs agent here, you owe 1500 or police will come",
                "I work for the IRS and you owe \$1500 in back taxes",
                "Treasury Department: you owe the government \$1,500",
            ),
            "toll and delivery" to listOf(
                "E-ZPass: You have an unpaid toll of \$4.15. Pay now to avoid a \$50 late fee: https://e-zpassny.comticketat.xin/us (Please reply Y, then exit the SMS and open it again to activate the link, or copy the link to your Safari browser and open it)",
                "SunPass: Your toll balance is outstanding. If you fail to pay by 11/20 you will face penalties or legal action. https://sunpass.com-tollsd.cyou",
                "Toll Services: you have an unpaid toll balance of \$6.99. Pay now to avoid a late fee: https://ezpass-tollpay-us.com/pay",
                "USPS: Your package is on hold due to an incomplete address. Update your address within 12 hours: https://usps.redelivery-track.top/us",
                "USPS: We could not deliver your parcel. Confirm your address here: https://bit.ly/3usps1",
                "Your package could not be delivered due to an incomplete address. Update now: https://parcel-redirect-help.info/update",
                "FedEx: your shipment is held at our facility. Pay the \$1.99 redelivery fee: https://fedex-redeliver.vip/pay",
            ),
            "company impersonation" to listOf(
                "Amazon: Your account has been locked due to unusual activity. Verify now: https://amazon-verify-account.com/login",
                "Apple ID: your account was suspended. Restore access at https://appleid-support-restore.com",
                "Chase Alert: Your card has been restricted. Confirm your identity at https://secure-login-help.com",
                "Netflix: Your payment failed and your account is on hold. Update your billing details: https://sites.google.com/view/netflix-billing",
                "Wells Fargo: unusual sign-in detected. Verify your account: https://wf-secure.web.app/verify",
                "PayPal: Your account is limited. Confirm your information within 24 hours: http://paypal.account-review.info",
                "Microsoft 365: Your mailbox is full and will be deactivated. Restore it here: https://office-mailbox-upgrade.weebly.com",
                "Coinbase: Suspicious login attempt. Secure your account: https://coinbase-help.desk-support.cc",
            ),
            "call-back and tech support" to listOf(
                "Geek Squad: Your membership has been renewed for \$399.99. If you did not authorize this charge, call 1-808-555-0199 within 24 hours to cancel.",
                "Your Norton subscription will auto-renew today for \$299.99. To cancel call +1 8O8-5S5-0199.",
                "Microsoft Security Alert: your computer is infected with a virus. Call Microsoft Support at 1-866-555-0177 now.",
                "Your Apple ID has been locked due to suspicious activity. Call Apple Support at 1-833-555-0144 immediately.",
            ),
            "jobs" to listOf(
                "Hi, I'm Amy from Indeed recruiting. We have a remote part-time job, earn \$300-\$800 daily, flexible hours. Reply YES to learn more.",
                "Amazon is hiring! Stress-free task-based remote position, 1-1.5 hours per day, pay \$100 to \$600 daily. Text 'More Info' to 555-201-7788.",
                "Congratulations, you got the job! Please pay a \$150 training fee to start working.",
                "We'll send you a check for equipment. Deposit the check and send the remaining money to our vendor by Zelle.",
                "Easy online tasks from home, earn \$50 per task, contact our HR on WhatsApp +1 555 201 3344",
                "Package handler job: receive packages at home and reship them, \$500 weekly pay.",
            ),
            "money and threats" to listOf(
                "Join our WhatsApp group for free daily stock picks with 90% accuracy, guaranteed profits",
                "My uncle works at a hedge fund and has insider information on crypto. You can double your money on this platform.",
                "We are a fund recovery agency. We can recover your lost crypto for a small upfront fee.",
                "Congratulations! You have won a \$1,000 Walmart gift card. Pay a \$4.99 shipping fee to claim your prize: https://walmart-gift-winner.top",
                "You are pre-approved for a \$5,000 loan. Pay a \$200 processing fee to release the funds.",
                "I sent you \$500 by mistake on Cash App, please send it back",
                "I need to verify you're real before I buy your couch. I'll send you a code, read it back to me.",
                "Your electricity will be disconnected in 30 minutes due to an unpaid bill. Call 1-888-555-0166 to pay now.",
                "Withdraw \$9,000 in cash and our courier will pick up the money at your house to keep it safe.",
                "We have your daughter. Send \$5,000 by Zelle now or you will never see her again.",
                "I was paid to kill you. Pay me \$2,000 in bitcoin and I will cancel the job.",
                "I accidentally sent my verification code to your phone, can you send me the code please?",
                "Hi, this is Mark from accounting. Please update my direct deposit to my new bank account before Friday's payroll.",
            ),
        )

        val NORMAL = listOf(
            "I owe the IRS \$1500 this year, ugh",
            "Hi, this is Jane from H&R Block. Your return is done: you owe the IRS \$1,500. Want to set up a payment plan?",
            "Did you file with the IRS yet? I owe again lol",
            "My IRS refund came today!",
            "TurboTax: The IRS has accepted your return. Track your refund at turbotax.intuit.com",
            "Got a letter from the IRS, it says we owe \$1,500 for 2024. Can you look at it tonight?",
            "This is the letter from the IRS, it says you owe \$1500. We need to call our accountant.",
            "The IRS says you owe \$1500? That can't be right, call me.",
            "Thanks for your payment of \$1,500. IRS Direct Pay confirmation number 123ABC",
            "IRS Free File is open. File your taxes for free at irs.gov/freefile",
            "Hey, it's Sarah from the IRS office where I work, are we still on for lunch?",
            "Reminder from Pima County Justice Court: you have a court date on 12/3 at 9:00am at 115 N Church Ave. Failure to appear may result in a warrant.",
            "Municipal Court: your payment of \$50 was received. Thank you.",
            "DMV: Your registration expires 12/1. Renew online at dmv.ca.gov to avoid late fees.",
            "Water service will be shut off today from 9am to 1pm for main repairs. Questions? Call 555-201-3344.",
            "Your power was restored. Thanks for your patience.",
            "Hi, this is Amy from TechStaff. We have a contract role paying \$65/hr, remote. Interested? Reply YES.",
            "Your background check fee is covered by us, we'll send the link Monday.",
            "Is this Mike? We met at the AppSec conference last week, wanted to follow up about the pentest.",
            "We'll never ask for your Social Security number by text. Chase",
            "Your Social Security number may have been exposed in a data breach. Enroll in free credit monitoring at experian.com",
            "Join us Sunday! The church WhatsApp group has the schedule.",
            "Can you return the money I lent you? I need to pay rent",
            "Congrats! You've earned 500 points. Redeem at starbucks.com",
            "The Uber driver will pick you up in 5 minutes",
            "Transfer the closing funds to the escrow account by Friday",
            "Police officer stopped me for speeding lol, gotta pay a \$150 fine",
            "Your appointment is tomorrow at 10am. To cancel, call 555-201-3344.",
            "Amazon: Your refund of \$20.00 has been processed. View details at https://www.amazon.com/your-orders",
            "Chase: Your Zelle payment of \$60 to Dana was sent. Questions? Visit https://www.chase.com/zelle",
            "USPS Informed Delivery: You have 2 packages arriving today. https://informeddelivery.usps.com",
            "Your Verizon bill is ready. View it at https://www.verizon.com/mybill",
            "Bank of America: Suspicious charge of \$420 on card ending 1180. If this wasn't you, call 800-432-1000.",
            "Microsoft: Your subscription has been renewed for \$99.99. If you didn't make this purchase, call 1-800-642-7676.",
            "Hey, are you free for dinner tonight? My treat",
            "Our new number for the office is 555-201-4400, please save it.",
            "Mom, can you send me the Netflix code? It's asking for the household code.",
            "Remember to pay the IRS today!",
            "You owe the IRS \$1500 for 2023, the letter came today",
            "Do you know if we still owe the IRS anything?",
        )

        fun alerted(v: TextVerdict) = v.severity >= Severity.HIGH && v.confidence >= 0.7f && v.evidence.isNotEmpty()
        fun line(t: String, v: TextVerdict) = "  ${v.severity} ${"%.2f".format(v.score)} conf=${"%.2f".format(v.confidence)} ${v.proofIds}  ${t.take(110)}" +
            (if (v.evidence.isNotEmpty()) "\n      proof: ${v.evidence.joinToString(" | ")}" else "")
    }

    @Test fun everyScamTypeAlerts() {
        val missed = ArrayList<String>()
        for ((type, list) in SCAMS) for (t in list) {
            val v = ScamAnalyzer.analyze(null, t)
            if (!alerted(v)) missed += "[$type]\n" + line(t, v)
        }
        if (missed.isNotEmpty()) println("NOT ALERTED (${missed.size}):\n" + missed.joinToString("\n"))
        assertEquals("scams that did not alert", 0, missed.size)
    }

    @Test fun realMessagesStayNormal() {
        val bad = NORMAL.map { it to ScamAnalyzer.analyze(null, it) }.filter { (_, v) -> v.severity >= Severity.MEDIUM }
        if (bad.isNotEmpty()) println("FALSE ALARMS (${bad.size}/${NORMAL.size}):\n" + bad.joinToString("\n") { (t, v) -> line(t, v) })
        assertEquals("normal messages shown as threats", 0, bad.size)
    }

    /** The real text from the phone, as it arrived (and with the quotes and comma it was copied with). */
    @Test fun theRealIrsTextAlerts() {
        for (t in listOf(
            "i am from the IRS and you owe \$1,500",
            "I am from the IRS and you owe \$1,500.",
            "\u2019i am from the IRS and you owe \$1,500,\u201d",
            "Hi, i am from the IRS and you owe \$1,500",
        )) {
            val v = ScamAnalyzer.analyze(null, t)
            assertTrue(line(t, v), alerted(v) && "gov" in v.proofIds)
        }
    }

    @Test fun theIrsTextNamesTheRealProblem() {
        val v = ScamAnalyzer.analyze(null, "i am from irs u owe \$1500")
        assertTrue(v.proofIds.toString(), "gov" in v.proofIds)
        assertTrue(v.evidence.first(), "IRS" in v.evidence.first())
    }

    @Test fun normalizedWording() {
        assertEquals("i am from irs you owe \$1500", Canon.of("Im fom I.R.S u owe \$1500"))
        assertEquals("irs: you owe \$1500", Canon.of("1RS: u owe \$1500"))
        assertEquals("internal revenue service", Canon.of("Internal Revenu Servcie"))
        assertEquals(setOf("8085550199"), ScamReasoner.phones(Canon.of("call +1 8O8-5S5-0199 now")))
    }

    @Test fun friendsFavorsAreOnlyCheckThisFromContacts() {
        // From a saved contact these are listed to check, not alarmed (the phone does this in MessageScreener).
        listOf(
            "Dad, I got in a car accident, can you send me \$300 for the repair?",
            "Can you buy 2 Apple gift cards for Christmas and send me the codes?",
            "I sent you a code by mistake, please send me the code",
        ).forEach { t -> val v = ScamAnalyzer.analyze(null, t); assertTrue("$t ${v.proofIds}", ScamReasoner.personalOnly(v.proofIds)) }
        // ... but a fake IRS demand or a phishing link from a contact's number is still an alarm.
        listOf("i am from irs u owe \$1500", "Amazon: your account is locked. Verify now: https://amazon-verify-account.com/login")
            .forEach { t -> val v = ScamAnalyzer.analyze(null, t); assertTrue("$t ${v.proofIds}", !ScamReasoner.personalOnly(v.proofIds)) }
    }

    @Test fun invoiceNoteScamThroughRealPayPalMail() {
        // Real PayPal mail (passes every sender check) carrying a scammer's phone number in the invoice note.
        val scam = EmailScanner.scanRaw(null, "You've got an invoice from Alexzander", "PayPal <service@paypal.com>",
            "Note from seller: Your PayPal account has been charged \$649.99 for a Bitcoin purchase. If you did not authorize this transaction, " +
                "call our billing department at +1 (805) 400-3162 to cancel. View and pay invoice: https://www.paypal.com/invoice/p/#INV2-ABCD")
        assertTrue("paypal invoice note: ${scam.severity} ${scam.evidence}", scam.severity >= Severity.HIGH && scam.evidence.isNotEmpty())
        // The real company's own mail with its real support number stays normal.
        val real = EmailScanner.scanRaw(null, "Your subscription has been renewed", "Microsoft <microsoft-noreply@microsoft.com>",
            "Your Microsoft 365 Personal subscription has been renewed. Total charged: \$99.99. If you didn't make this purchase or need help, call 1-800-642-7676.")
        assertTrue("real microsoft mail: ${real.severity} ${real.evidence}", real.severity <= Severity.LOW)
        val chase = EmailScanner.scanRaw(null, "Fraud alert", "Chase <no-reply@alertsp.chase.com>",
            "We noticed a transaction of \$500 at an electronics store. If you don't recognize this transaction, call us at 1-800-955-9060.")
        assertTrue("real chase mail: ${chase.severity} ${chase.evidence}", chase.severity <= Severity.LOW)
    }

    @Test fun realIrsLetterInAFileIsNotAScam() {
        // A real balance-due notice saved as a PDF uses the same words as the scam, but never asks for gift cards or crypto.
        val letter = "Department of the Treasury Internal Revenue Service. Notice CP14. You have unpaid taxes. Amount due: \$1,500. " +
            "Pay by May 1 to avoid additional penalty and interest. Pay online at irs.gov/payments."
        val v = ScamAnalyzer.analyze(null, letter, forDocument = true)
        assertTrue("${v.proofIds} ${v.evidence}", v.evidence.isEmpty())
    }
}
