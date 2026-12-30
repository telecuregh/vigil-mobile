package app.vigil.security.payment

import app.vigil.security.payment.PayeeFixture.Companion.BOSS
import app.vigil.security.payment.PayeeFixture.Companion.HOUR
import app.vigil.security.payment.PayeeFixture.Companion.KOFI
import app.vigil.security.payment.PayeeFixture.Companion.LANDLORD
import app.vigil.security.payment.PayeeFixture.Companion.MOM
import app.vigil.security.payment.PayeeFixture.Companion.TYLER
import app.vigil.security.payment.PayeeRules.Type
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The decision rules on realistic messages, US and mobile money. Each case names the sender the way Android reports
 * it (a number for SMS, a display name for chat apps, a "From" line for email).
 */
class PayeeRulesTest {
    private val f = PayeeFixture()

    private class Case(val sender: String, val text: String, val saved: Boolean = false)

    private fun check(type: Type, alert: Boolean?, cases: List<Case>) {
        for (c in cases) {
            val d = f.decide(c.text, c.sender, c.saved)
            assertEquals("[${c.sender}] ${c.text}\n  reasons=${d.reasons}", type, d.type)
            if (alert != null) assertEquals("alert for: ${c.text}", alert, d.alert)
            if (type != Type.NONE) {
                assertTrue("needs a title: ${c.text}", d.title.isNotBlank())
                assertTrue("needs plain reasons: ${c.text}", d.reasons.isNotEmpty())
                assertTrue("needs the triggering words: ${c.text}", d.quotes.isNotEmpty())
                // Every quoted trigger is really in the message (after the same clean-up the rules apply). An account or
                // number to pay is shown as "…" and its last 4, so each piece around that mark must be in the message.
                val clean = PayeeRules.prepare(c.text)
                for (q in d.quotes) for (piece in q.split(Regex("…\\w{0,4}")))
                    assertTrue("quote \"$q\" is not in: ${c.text}", clean.contains(piece, ignoreCase = true))
                assertTrue("tells the person to call: ${c.text}", d.action.startsWith("Call "))
            }
        }
    }

    // ------------------------------------------------------------------------------------------------- impersonation

    private val strangerClaimingFamilyOrAPayeeIsImpersonationCases = listOf(
        Case("+16465550199", "Hi mom, I dropped my phone in the toilet. This is my new number. Can you send me \$300 on Zelle to 646-555-0199? I'll pay you back"),
        Case("+447700900123", "Hi mum, my phone broke so I'm texting from a friend's phone. Can you help me pay a bill today? I can't access my banking app"),
        Case("+16025550111", "Grandma it's me. I'm in trouble and need \$2,000 for bail. Please don't tell mom and dad"),
        Case("+12135550144", "Hello this is your grandson, I got into a car accident and I need you to wire \$1,500 to my lawyer right away. Account 4455667788 routing 026009593"),
        Case("0551234567", "Hey it's Kofi, my number changed. Please send the money to this MoMo number 0551234567"),
        Case("+233201112223", "Mummy please I lost my phone, this is my new number. Send me 500 cedis on MoMo for school fees, I will call you later"),
        Case("+13105550112", "this is your landlord. Our bank details have changed. Please send this month's rent to account 12345678 routing 021000021"),
        Case("+14155550999", "Hi, this is Priya Shah. I'm in a meeting and can't talk. I need you to buy 5 Apple gift cards for a client, \$100 each, and send me the codes. Keep it between us, it's a surprise"),
        Case("", "It's me, I have a new number. Can you Cash App me \$150 to \$quickcash88 asap"),
        Case("+17865550133", "My number changed. Send the rent money here from now on"),
        Case("Sarah J", "Hi mom it's me, my phone is broken so this is my new number. Can you send \$450 to \$sarahj22 for the repair? I can only text"),
        Case("Dave Miller <dmiller.rentals@gmail.com>", "Hi, this is David Miller. We have changed banks. Please make the next rent payment to account 99887766554, routing 121000358. Do not use the old account."),
        Case("Mom", "Hey sweetie I got a new phone number, can you Zelle me \$200 to 917-555-0100"),
        Case("+12025550170", "Dad, I'm stuck at the airport and my wallet got stolen. Can you Zelle \$600 to 202-555-0170 right now? Please don't call, my mic is broken"),
        Case("+254711222333", "Hi dad, new line. Please send KSh 5,000 to M-Pesa 0711222333, the name will show as Peter Otieno"),
        Case("+13235550101", "This is your landlord, please pay the rent by Friday"),
        Case("+15105550121", "Hi, it's David Miller your landlord. I'm out of the country, so please Zelle this month's rent to my assistant at 929-555-0144."),
        Case("Kofi Mensah", "Chale I changed my number, this is the new WhatsApp. Abeg send me 100 cedis on this number"),
        Case("+19175550121", "Hey grandma! It's your favorite grandson. I need \$900 for my car, can you send it today? Don't tell dad, I want to surprise him"),
        Case("+15105550102", "Hey! It's Ama. I'm using a friend's phone, mine fell in water. Can you momo me 300 cedis to this number? I can't take calls right now"),
        // The FTC's "authority figure" version: a stranger speaking for a relative in trouble.
        Case("+15105550100", "Hello ma'am this is officer Daniels, your grandson Tyler is in custody. Wire \$4,000 bail to account 6677889900 today. Do not tell anyone, there is a gag order."),
        Case("+15105550109", "This is attorney Mark Reed. Your son was in an accident and has been arrested. He needs bail of \$3,500 today. Send it by Zelle to 305-555-0142 and do not tell anyone, the judge ordered it."),
        Case("+15105550111", "Tyler has been arrested. Wire \$2,000 for bail to account 3344556677 immediately."),
    )

    @Test fun strangerClaimingFamilyOrAPayeeIsImpersonation() = check(Type.IMPERSONATION, true, strangerClaimingFamilyOrAPayeeIsImpersonationCases)

    /** What a real child with a new phone sends too: a check with the call button, but no buzz until money is asked for. */
    @Test fun newNumberClaimWithNoRequestIsListedWithoutABuzz() = check(Type.IMPERSONATION, false, listOf(
        Case("+16465550199", "Hi mom this is my new number, save it"),
        Case("+15105550101", "hey its tyler. got a new number, lost my phone at the game lol"),
        Case("+15105550123", "Hi mom, my phone broke. Text me on WhatsApp on this number."),
        Case("+15105550130", "Hey it's me, Kofi. New number, save it! Lunch Saturday?"),
        Case("Kofi Mensah", "Chale I changed my number, this is the new WhatsApp, save it"),
    ))

    @Test fun impersonationLinksTheClaimedPersonSoTheirSavedNumberCanBeCalled() {
        assertEquals(f.ama.id, f.decide("Hi mom this is my new number, save it", "+16465550199").payeeId)
        assertEquals(f.kofi.id, f.decide("Hey it's Kofi, my number changed. Please send the money to this MoMo number 0551234567", "0551234567").payeeId)
        assertEquals(f.landlord.id, f.decide("this is your landlord. Our bank details have changed. Please send rent to account 12345678", "+13105550112").payeeId)
        assertEquals(f.tyler.id, f.decide("Grandma it's me. I need \$2,000 for bail", "+16025550111").payeeId)
        val stranger = f.decide("My number changed. Send the rent money here from now on", "+17865550133")
        assertNull(stranger.payeeId)
        assertEquals("someone you know", stranger.who)
        assertEquals("payee:impersonation", stranger.tag)
    }

    @Test fun impersonationWorksWithNoPayeesSaved() {
        val empty = PayeeBook(ByteArray(32) { 9 })
        fun d(text: String, sender: String = "+16465550199") = PayeeRules.evaluate(text, sender, false, empty.payees(), f.now, emptyList(), empty.matcher)
        assertEquals(Type.IMPERSONATION, d("Hi mom, new number. Can you send \$200?").type)
        assertEquals(Type.IMPERSONATION, d("This is your boss. I need you to buy 4 Google Play gift cards right now and send me the codes").type)
        // A landlord nobody saved, asking for rent with no account and no change story: an unsaved number, not a scam sign.
        assertEquals(Type.NONE, d("This is your landlord, please pay the rent by Friday").type)
        assertEquals(Type.NONE, d("Hi, it's me! I got a new number, save this one").type)
    }

    // ------------------------------------------------------------------------------------------------ new destination

    private val payeeAskingToPaySomewhereNewIsListedWithoutABuzzCases = listOf(
        Case(MOM, "Can you Zelle me \$40 to 917-555-0100"),
        Case(KOFI, "Chale send the 200 cedis to this MoMo number 0209998887"),
        Case(TYLER, "Grandma can you venmo me \$60 @tylers-new-acct"),
        Case(LANDLORD, "Rent should now go to IBAN GB82 WEST 1234 5698 7654 32"),
        Case(KOFI, "Send the 500 cedis to MoMo 0209998887. Name: Kofi Mensah"),
        Case("Mom", "Can you Zelle me \$40 to 917-555-0100"),
        Case(LANDLORD, "Please send the rent to my PayPal, davidm.rentals@gmail.com"),
        Case(KOFI, "Please pay the 300 to till number 5123456"),
    )

    @Test fun payeeAskingToPaySomewhereNewIsListedWithoutABuzz() = check(Type.NEW_DESTINATION, false, payeeAskingToPaySomewhereNewIsListedWithoutABuzzCases)

    private val newDestinationWithPressureOrAChangeStoryAlertsCases = listOf(
        Case(MOM, "Can you Zelle me \$40 to 917-555-0100 instead, my account is frozen"),
        Case(LANDLORD, "Please pay rent to account 55500011122 this month. Urgent, I need it before 5pm"),
        Case(MOM, "Buy 2 Target gift cards and text me the numbers on the back, quickly"),
        Case(BOSS, "Please wire the vendor deposit of \$4,800 to account 7700112233 today, I'm in a meeting so just text"),
        Case(BOSS, "Please pay the Acme invoice today, \$4,200, their account is 5566778899 routing 121000248"),
        Case(KOFI, "My new MoMo number is 0209998887, the old one is blocked. Use it from now."),
        Case(MOM, "Send me \$100 in bitcoin to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"),
        Case(KOFI, "Send the 400 cedis to 0209998887 on MoMo and don't tell anyone"),
        Case(BOSS, "Are you at your desk? I need a favor, need you to get some gift cards for client gifts. Don't mention it to anyone yet"),
        Case(PayeeFixture.AMA, "Mummy my phone got stolen, I am using my roommate's phone. Send the fees to this number 0551112223 please"),
        Case("+16465550199", "URGENT need \$900 right now, send to \$helpme991 and don't tell Sarah. can't talk", saved = true),
        Case("+16465550199", "I need you to buy 3 Apple gift cards and send me pictures of the codes. Keep it between us", saved = true),
    )

    @Test fun newDestinationWithPressureOrAChangeStoryAlerts() = check(Type.NEW_DESTINATION, true, newDestinationWithPressureOrAChangeStoryAlertsCases)

    // -------------------------------------------------------------------------------------------------- name mismatch

    private val accountInSomeoneElsesNameAlertsCases = listOf(
        Case(MOM, "Zelle the \$300 to 718-555-0142, it's my friend's account"),
        Case(KOFI, "Send the 500 cedis to MoMo 0209998887. The name will show as Abena Darko"),
        Case(LANDLORD, "Starting next month please make the payment to my wife's Zelle, 718-555-0177. Thanks, David"),
        Case(KOFI, "Charley my MoMo account is blocked so send it to my wife's number 0558887776"),
    )

    @Test fun accountInSomeoneElsesNameAlerts() = check(Type.NAME_MISMATCH, true, accountInSomeoneElsesNameAlertsCases)

    @Test fun accountSavedForADifferentPayeeIsListed() {
        val d = f.decide("Please send \$900 to account 000123456789 for me", MOM)
        assertEquals(Type.NAME_MISMATCH, d.type)
        assertFalse(d.alert)
        assertEquals("That account is saved for David Miller, not Mom", d.title)
        assertEquals("payee:new_destination", d.tag)
    }

    // ------------------------------------------------------------------------------------------------ verify callback

    private val changedDetailsFromAKnownSenderAskForACallBackCases = listOf(
        Case(MOM, "Hi honey, I got a new number. It's 646-555-0155, save it"),
        Case(LANDLORD, "Our bank account has changed, please send the rent to the new one"),
        Case("+13105550111", "can you send me \$50 to my new cash app \$jakeb22, old account is closed", saved = true),
    )

    @Test fun changedDetailsFromAKnownSenderAskForACallBack() = check(Type.VERIFY_CALLBACK, false, changedDetailsFromAKnownSenderAskForACallBackCases)

    private val changedDetailsWithPressureAlertsCases = listOf(
        Case(MOM, "My Zelle changed, can you send me \$100 right now"),
        // "Our account changed, here is the new one" is the classic redirect, even without the word "pay".
        Case(LANDLORD, "Hi tenant, I switched banks. New account number 4455009911, routing 021000021. Please use it from January."),
        Case("+13105550111", "Hey my venmo got hacked so use my new one @jake-new-22. Can you send the \$80 for the tickets asap?", saved = true),
    )

    @Test fun changedDetailsWithPressureAlerts() = check(Type.VERIFY_CALLBACK, true, changedDetailsWithPressureAlertsCases)

    @Test fun verifyCallbackUsesTheNumberChangeTag() {
        assertEquals("payee:number_change", f.decide("Hi honey, I got a new number. It's 646-555-0155, save it", MOM).tag)
    }

    // ----------------------------------------------------------------------------------------------------- cooling off

    @Test fun payAskRightAfterAnEditIsCoolingOff() {
        val edited = f.book.updatePayee(f.mom.id, "Mom", Relationship.PARENT, f.mom.phones, f.mom.destinations.map { it.id }.toSet(),
            listOf(Destinations.parse(DestType.CASHTAG, "\$newmomtag")!! to ""), f.now - 3 * HOUR)!!
        assertTrue(edited.coolingOff(f.now))
        val d = f.decide("Can you send me \$500 today?", MOM)
        assertEquals(Type.COOLING_OFF, d.type)
        assertTrue(d.alert)
        assertEquals("payee:cooling_off", d.tag)
        assertTrue(d.reasons.first(), d.reasons.first().contains("3 hours ago"))
        // The account that was just added is exactly what a scammer would then ask to be paid on.
        assertEquals(Type.COOLING_OFF, f.decide("Cash app me \$500 at \$newmomtag", MOM).type)
        // An ask that names an account saved long before, from the number saved long before, relies on nothing new.
        assertEquals(Type.NONE, f.decide("Zelle me \$40 at 212-555-0147", MOM).type)
        // 24 hours after the edit the extra checks end.
        assertEquals(Type.NONE, f.decide("Can you send me \$500 today?", MOM, at = f.now + 21 * HOUR + 1).type)
    }

    @Test fun payAskFromANumberAddedTodayIsCoolingOff() {
        f.book.updatePayee(f.kofi.id, "Kofi Mensah", Relationship.FRIEND, f.kofi.phones + "0551234567", f.kofi.destinations.map { it.id }.toSet(), emptyList(), f.now - 2 * HOUR)
        val d = f.decide("Please send the 800 cedis to my MoMo 0244987654", "0551234567")
        assertEquals(Type.COOLING_OFF, d.type)
        assertTrue(d.alert)
    }

    // -------------------------------------------------------------------------------------------------------- velocity

    @Test fun secondDifferentNewAccountInADayIsVelocity() {
        val m = f.book.matcher
        val first = f.decide("Can you Zelle me \$40 to 917-555-0100", MOM, at = f.now)
        assertEquals(Type.NEW_DESTINATION, first.type)
        val history = listOf(PayAsk(f.now, first.senderKey, first.newDestinations.map { m.fingerprint(it) }, true, "a"))
        val second = f.decide("Sorry, send \$60 to \$othertag9 as well", MOM, at = f.now + HOUR, history = history)
        assertEquals(Type.VELOCITY, second.type)
        assertTrue(second.alert)
        assertEquals("payee:new_destination", second.tag)
        // The same ask a day and a half later stands alone again.
        assertEquals(Type.NEW_DESTINATION, f.decide("Sorry, send \$60 to \$othertag9 as well", MOM, at = f.now + 36 * HOUR, history = history).type)
    }

    @Test fun thirdAskForTheSameNewAccountInADayIsVelocity() {
        val m = f.book.matcher
        val text = "Chale send the 200 cedis to this MoMo number 0209998887"
        val one = f.decide(text, KOFI, at = f.now)
        val fps = one.newDestinations.map { m.fingerprint(it) }
        val twoAsks = listOf(PayAsk(f.now, one.senderKey, fps, true, "a"), PayAsk(f.now + 20 * 60_000L, one.senderKey, fps, true, "b"))
        assertEquals(Type.NEW_DESTINATION, f.decide(text, KOFI, at = f.now + 20 * 60_000L, history = twoAsks.take(1)).type)
        assertEquals(Type.VELOCITY, f.decide(text, KOFI, at = f.now + 45 * 60_000L, history = twoAsks).type)
        // The same text read twice within minutes (the SMS and its notification) is one ask, not three.
        val sameMoment = listOf(PayAsk(f.now, one.senderKey, fps, true, "a"), PayAsk(f.now + 4_000L, one.senderKey, fps, true, "a2"))
        assertEquals(Type.NEW_DESTINATION, f.decide(text, KOFI, at = f.now + 8_000L, history = sameMoment).type)
    }

    // ------------------------------------------------------------------------------------------------------------ none

    private val ordinaryMessagesNeedNothingCases = listOf(
        // The usual place, from the usual number.
        Case(MOM, "Can you Zelle me \$40 for gas? Same number 212-555-0147"),
        Case(MOM, "Cash app is fine too, \$MomSusan"),
        Case("Mom", "Can you Zelle me \$40 to 212-555-0147"),
        Case(LANDLORD, "Reminder: rent is due on the 1st. Venmo @david-miller-22 as usual."),
        Case(LANDLORD, "Please pay the rent to account 000123456789 like always"),
        Case(KOFI, "My MoMo number is still 0244987654, send it there"),
        Case(TYLER, "Thanks grandma! venmo.com/u/tyler-j-03 if you want to send the birthday money"),
        // Money talk with no place to pay and no changed details.
        Case(MOM, "Can you send me \$20?"),
        Case(MOM, "Did you get the money I sent?"),
        Case(MOM, "I'll send you \$50 tomorrow for the tickets"),
        Case(MOM, "Can you pay the electric bill for me? I'll pay you back"),
        Case(MOM, "Tell your brother I said hi, and tell dad I need the casserole dish back"),
        // Codes, receipts, bank and delivery notices.
        Case("24273", "Your Chase code is 123456. Do not share it."),
        Case("22000", "G-123456 is your Google verification code."),
        Case("MobileMoney", "You have received GHS 100.00 from KOFI MENSAH 0241234567. Current balance GHS 250.00. Transaction ID 123456789"),
        Case("MPESA", "QGH7K2L9XA Confirmed. Ksh1,500.00 sent to JOHN KAMAU 0712345678 on 5/12/26 at 3:15 PM. New M-PESA balance is Ksh2,340.00."),
        Case("MTN MoMo", "Payment made for GHS 50.00 to ECG PREPAID. Current Balance: GHS 120.00. Reference: 778899. Fee charged: GHS 0.50"),
        Case("CHASE", "Chase: A payment of \$1,200.00 to DAVID MILLER was scheduled. Not you? Call 800-935-9935"),
        Case("729", "Your bill of \$85.20 is due Dec 30. Pay at t-mobile.com/pay or dial *729. Reply STOP to opt out"),
        Case("+18005550100", "FedEx: your package is held. Pay the \$1.99 redelivery fee at http://fedx-track.example/pay"),
        Case("+18005550101", "URGENT: your account is locked. Verify at http://chase-secure.example"),
        Case("DoorDash", "Your DoorDash order is on the way. Track it in the app."),
        Case("Zelle", "Send money to friends and family with Zelle. Enroll today in your bank's app."),
        Case("Netflix <info@account.netflix.com>", "Update your payment details to keep watching. Your payment method was declined."),
        // Friends and family being friends and family.
        Case("+13105550111", "venmo me \$20 for pizza @jake-smith-4", saved = true),
        Case("+13105550111", "Can you pick up a \$25 Amazon gift card for mom's birthday?", saved = true),
        Case("+13105550111", "zelle me the \$45 for the concert, 310-555-0111", saved = true),
        Case("+13105550111", "hey can u send \$20 asap to @jakeb for the tickets on venmo", saved = true),
        Case("+13105550111", "Can you pick up a \$25 gift card asap for the party", saved = true),
        Case(BOSS, "Can you pick up lunch for the team? I'll Venmo you after"),
        Case(KOFI, "Bro abeg send me 50 cedis, I go pay you Friday"),
        Case(MOM, "Can you send me the code they texted you?"),
        Case(MOM, "Please send the pictures from the wedding to my new email susan.mom@gmail.com"),
        Case(MOM, "I need you to send the insurance forms to this number 212-555-0199 by fax"),
        Case(MOM, "Happy birthday sweetheart! I sent \$100 to your Zelle, buy yourself something nice"),
        Case(MOM, "What's your Venmo? I want to pay you back for dinner"),
        Case(MOM, "I got a new phone, can you send me the photos from Sunday?"),
        Case(LANDLORD, "Please stop paying by check. From now on, Zelle only: 718-555-0123"),
        Case(LANDLORD, "Tenant notice: wire transfer details for rent - Bank of America, account 000123456789, routing 026009593"),
        Case(BOSS, "Hey, can you send me the Q3 deck before 5pm? Urgent"),
        Case(KOFI, "I have sent you 100 cedis, check your MoMo"),
        Case(KOFI, "Send me your MoMo number so I can pay you"),
        Case("Tyler", "grandma venmo me \$40 @tyler-j-03 pls"),
        Case("+15105550120", "Hello, I'm texting from the IRS. You owe \$2,300. Pay with gift cards today or be arrested."),
        Case("+15105550126", "Dear customer, your son's school fees of \$450 are due. Pay at https://buy.stripe.com/test123"),
        Case("+13105550111", "yo my phone broke, this is my new number", saved = true),
        Case(LANDLORD, "Hi, rent for January is \$1,850. Please pay by the 5th. Thanks, David"),
        Case("+15105550110", "Hi, this is the school nurse. Your son is hurt, he fell at recess. Please come pick him up."),
        Case("+15105550103", "Hi it's Amanda from the PTA, can you Venmo \$15 for the class gift to @amanda-pta"),
        Case("+15105550104", "This is Mike from Mike's Plumbing. Your invoice of \$250 is ready: https://square.link/u/AbC123"),
        Case("+15105550106", "Hi Mom, it's Jake. Call me when you get this"),
        Case("72975", "Wells Fargo: Did you attempt a Zelle payment of \$950.00 to John Smith? Reply YES or NO"),
        Case("PayPal <service@paypal.com>", "You sent \$40.00 USD to David Miller. Transaction ID 4X12345678"),
        Case("Susan Carter <susan.carter@gmail.com>", "Hi! Our PayPal for the bake sale is bakesale2026@gmail.com. Please send your \$10 there. Thanks!"),
        Case("Mike", "Hi mom can you send me \$50 on Zelle"),
        Case("+13235550177", "Hi Mom!! Happy birthday, love you. Call me when you're up"),
        Case("+13235550178", "Hey it's me, I got a new number! Save this one"),
        Case("+13235550179", "Tell your mom I said hi! My number changed btw"),
        // Strangers who claim nothing about who they are: the message screener's job, not a trusted-payee matter.
        Case("+12125550190", "Hi, this is Dr. Patel's office. Call us at 212-555-0188 to confirm your appointment"),
        Case("+12125550191", "Is the couch still available? I can Zelle you \$200 now"),
        Case("+12125550192", "Congrats! You won \$1,000. Send \$50 processing fee to \$prizeclaims to receive it"),
        Case("+13235550102", "This is your landlord. The water will be off Tuesday from 9 to 11."),
    )

    @Test fun ordinaryMessagesNeedNothing() = check(Type.NONE, false, ordinaryMessagesNeedNothingCases)

    @Test fun atLeastSixtyRealisticMessagesAreChecked() {
        val lists = listOf(strangerClaimingFamilyOrAPayeeIsImpersonationCases, payeeAskingToPaySomewhereNewIsListedWithoutABuzzCases, newDestinationWithPressureOrAChangeStoryAlertsCases, accountInSomeoneElsesNameAlertsCases, changedDetailsFromAKnownSenderAskForACallBackCases, changedDetailsWithPressureAlertsCases, ordinaryMessagesNeedNothingCases)
        assertTrue("only ${lists.sumOf { it.size }} messages", lists.sumOf { it.size } >= 60)
    }

    // ------------------------------------------------------------------------------------------------------ extraction

    @Test fun extractionKeepsTheExactWords() {
        val x = PayeeRules.extract("Hi mom, I lost my phone. Please don't tell dad. Can you send me \$300 right now? I can't talk.", f.book.payees())
        assertEquals("Hi mom", x.identity?.words)
        assertEquals(PayeeRules.Role.CHILD, x.identity?.role)
        assertEquals("lost my phone", x.numberChange)
        assertEquals("Please don't tell dad", x.secrecy)
        assertEquals("right now", x.urgency)
        assertEquals("can't talk", x.callAvoidance)
        assertTrue(x.ask!!.startsWith("Can you send me \$300"))
    }

    @Test fun identityClaimsAreReadFromHowTheMessageAddressesTheReader() {
        fun role(text: String) = PayeeRules.extract(text, f.book.payees()).identity?.role
        assertEquals(PayeeRules.Role.CHILD, role("Mum, it's me"))
        assertEquals(PayeeRules.Role.CHILD, role("hey dad can you call me"))
        assertEquals(PayeeRules.Role.GRANDCHILD, role("Hi Grandpa!"))
        assertEquals(PayeeRules.Role.CHILD, role("This is your daughter"))
        assertEquals(PayeeRules.Role.PARENT, role("It's your mother"))
        assertEquals(PayeeRules.Role.BOSS, role("This is your manager"))
        assertEquals(PayeeRules.Role.LANDLORD, role("I'm your landlord"))
        assertEquals(PayeeRules.Role.NAMED, role("Hi, Priya Shah here"))
        assertEquals(PayeeRules.Role.NAMED, role("it's Kofi"))
        assertEquals(PayeeRules.Role.SOMEONE, role("guess who"))
        // Talking about a parent is not talking to one.
        assertNull(role("I saw your mom at the store"))
        assertNull(role("Lunch with my dad, I can't make it"))
        assertNull(role("The meeting moved to 3pm"))
    }

    @Test fun invisibleCharactersAndFancyQuotesDoNotHideTheWords() {
        val d = f.decide("Hi mo\u200Bm, this is my new num\u200Dber. Can you send me \$300? I can\u2019t talk", "+16465550199")
        assertEquals(Type.IMPERSONATION, d.type)
        assertTrue(d.quotes.any { it.equals("can't talk", true) })
    }

    @Test fun moneyWordsAloneNeverTrigger() {
        for (text in listOf("money", "payment", "send", "Zelle", "transfer \$500", "wire", "gift card", "urgent urgent urgent", "account 12345678"))
            for (sender in listOf(MOM, "+16465550199", "", "Mom"))
                assertEquals("\"$text\" from $sender", Type.NONE, f.decide(text, sender).type)
    }

    @Test fun veryLongAndEmptyInputIsSafe() {
        assertEquals(Type.NONE, f.decide("", MOM).type)
        assertEquals(Type.NONE, f.decide("   \n  ", "").type)
        val long = "Hi mom, new number. Can you send me \$300 to 646-555-0199 on Zelle? " + "blah ".repeat(20_000)
        assertEquals(Type.IMPERSONATION, f.decide(long, "+16465550199").type)
    }
}
