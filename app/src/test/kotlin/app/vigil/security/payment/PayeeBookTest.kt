package app.vigil.security.payment

import app.vigil.security.payment.PayeeFixture.Companion.DAY
import app.vigil.security.payment.PayeeFixture.Companion.HOUR
import app.vigil.security.payment.PayeeFixture.Companion.KOFI
import app.vigil.security.payment.PayeeFixture.Companion.LANDLORD
import app.vigil.security.payment.PayeeFixture.Companion.MOM
import app.vigil.security.payment.PayeeRules.Type
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The registry, verification cases, cooling-off, repeated asks, the safe word and the saved store. */
class PayeeBookTest {
    private val f = PayeeFixture()
    private val book get() = f.book

    private fun screen(text: String, sender: String, at: Long = f.now, saved: Boolean = false, channel: String = "SMS") =
        book.screen(text, sender, channel, saved, at)

    // ----------------------------------------------------------------------------------------------------- cooling-off

    @Test fun addingAPayeeDoesNotStartExtraChecks() {
        assertFalse(f.mom.coolingOff(f.t0))
        assertFalse(f.mom.coolingOff(f.t0 + HOUR))
        assertEquals(0L, f.mom.lastChangeAt)
        assertEquals(f.mom.phones, f.mom.callbackPhones(f.t0))
    }

    @Test fun editingNumbersOrAccountsStartsExactly24Hours() {
        val keep = f.mom.destinations.map { it.id }.toSet()
        val edited = book.updatePayee(f.mom.id, "Mom", Relationship.PARENT, f.mom.phones + "646-555-0155", keep, emptyList(), f.now)!!
        assertEquals(f.now, edited.lastChangeAt)
        assertTrue(edited.coolingOff(f.now))
        assertTrue(edited.coolingOff(f.now + COOLING_OFF_MS - 1))
        assertFalse(edited.coolingOff(f.now + COOLING_OFF_MS))
        assertEquals(COOLING_OFF_MS - HOUR, edited.coolingOffLeftMs(f.now + HOUR))
        assertEquals(0L, edited.coolingOffLeftMs(f.now + 2 * DAY))
        assertEquals(24 * 60 * 60 * 1000L, COOLING_OFF_MS)
    }

    @Test fun aNumberAddedTodayIsNotOfferedForTheCallBack() {
        val keep = f.mom.destinations.map { it.id }.toSet()
        val edited = book.updatePayee(f.mom.id, "Mom", Relationship.PARENT, f.mom.phones + "646-555-0155", keep, emptyList(), f.now)!!
        assertEquals(2, edited.phones.size)
        // Only the number the person already had may be used to verify.
        assertEquals(f.mom.phones, edited.callbackPhones(f.now + HOUR))
        assertEquals(edited.phones, edited.callbackPhones(f.now + COOLING_OFF_MS))
        // Replacing the only number leaves nothing safe to call for a day, and the screen says so.
        val replaced = book.updatePayee(f.kofi.id, "Kofi Mensah", Relationship.FRIEND, listOf("0551234567"), f.kofi.destinations.map { it.id }.toSet(), emptyList(), f.now)!!
        assertTrue(replaced.callbackPhones(f.now + HOUR).isEmpty())
        assertEquals(1, replaced.callbackPhones(f.now + DAY).size)
    }

    @Test fun renamingOrRewritingTheSameNumberDoesNotStartExtraChecks() {
        val keep = f.mom.destinations.map { it.id }.toSet()
        val renamed = book.updatePayee(f.mom.id, "Mom (Susan)", Relationship.PARENT, listOf("(212) 555-0147"), keep, emptyList(), f.now)!!
        assertEquals("Mom (Susan)", renamed.name)
        assertEquals(0L, renamed.lastChangeAt)
        assertEquals(f.mom.phones, renamed.phones)
        assertEquals(f.now, renamed.updatedAt)
    }

    @Test fun removingOrAddingAnAccountStartsExtraChecks() {
        val removed = book.updatePayee(f.mom.id, "Mom", Relationship.PARENT, f.mom.phones, setOf(f.mom.destinations.first().id), emptyList(), f.now)!!
        assertEquals(1, removed.destinations.size)
        assertEquals(f.now, removed.lastChangeAt)
        val added = book.updatePayee(f.boss.id, "Priya Shah", Relationship.BOSS, f.boss.phones, emptySet(),
            listOf(Destinations.parse(DestType.BANK_ACCOUNT, "7700112233")!! to "Chase"), f.now)!!
        assertEquals(f.now, added.lastChangeAt)
        assertEquals("Bank account ending 2233 (Chase)", added.destinations.single().describe())
        // Adding the same account twice keeps one copy.
        val again = book.updatePayee(f.boss.id, "Priya Shah", Relationship.BOSS, f.boss.phones, added.destinations.map { it.id }.toSet(),
            listOf(Destinations.parse(DestType.BANK_ACCOUNT, "7700-1122-33")!! to ""), f.now + HOUR)!!
        assertEquals(1, again.destinations.size)
        assertEquals(f.now, again.lastChangeAt)
    }

    // ----------------------------------------------------------------------------------------------------------- cases

    @Test fun aRiskyMessageOpensOneCaseWithWhatIsNeededToVerify() {
        val out = screen("Hi mom, this is my new number. Can you send me \$300 on Zelle to 646-555-0199? I can't talk right now", "+16465550199")!!
        assertTrue(out.created); assertTrue(out.log); assertTrue(out.notify)
        val c = out.case
        assertEquals(Type.IMPERSONATION.name, c.type)
        assertTrue(c.alert); assertTrue(c.open)
        assertEquals(f.ama.id, c.payeeId)
        assertEquals("your child", c.who)
        assertEquals("SMS", c.channel)
        assertTrue(c.numberChange); assertTrue(c.senderIsPhone); assertFalse(c.senderKnown)
        assertTrue(c.quotes.contains("Hi mom"))
        assertTrue(c.quotes.any { it.startsWith("can't talk") })
        assertEquals("a phone number for Zelle or mobile money ending 0199", c.destinations.single().describe())
        assertEquals(listOf(c.id), book.cases().filter { it.open }.map { it.id })
        // The case keeps the quoted words with the place to pay cut down to its last 4, never the full number.
        assertTrue(c.quotes.toString(), c.quotes.any { it.endsWith("on Zelle to …0199") })
        assertFalse(book.encode().contains("646-555-0199"))
    }

    @Test fun ordinaryMessagesOpenNothing() {
        assertNull(screen("Can you Zelle me \$40 for gas? Same number 212-555-0147", MOM))
        assertNull(screen("Your Chase code is 123456. Do not share it.", "24273"))
        assertNull(screen("venmo me \$20 for pizza @jake-smith-4", "+13105550111", saved = true))
        assertTrue(book.cases().isEmpty())
    }

    @Test fun theSameTextSeenTwiceIsOneCaseAndOneAsk() {
        val text = "Can you Zelle me \$40 to 917-555-0100"
        val first = screen(text, MOM)!!
        val second = screen(text, "+1 212-555-0147", at = f.now + 3_000L, channel = "Messages message")!!   // the SMS app's notification
        assertFalse(second.created); assertFalse(second.log); assertFalse(second.notify)
        assertEquals(first.case.id, second.case.id)
        assertEquals(1, book.case(first.case.id)!!.asks)
        assertEquals(1, book.cases().size)
    }

    @Test fun aFollowUpFromTheSameSenderGrowsTheCaseAndEscalatesOnce() {
        // The opener is only listed: a payee asking to be paid somewhere new.
        val first = screen("Can you Zelle me \$40 to 917-555-0100", MOM)!!
        assertFalse(first.case.alert); assertFalse(first.notify); assertTrue(first.log)
        // Then the pressure arrives: same case, now High risk, notify once.
        val second = screen("Please hurry, I need it right now and don't tell dad. Zelle it to 917-555-0100", MOM, at = f.now + 5 * 60_000L)!!
        assertEquals(first.case.id, second.case.id)
        assertTrue(second.case.alert); assertTrue(second.notify); assertTrue(second.log)
        assertEquals(2, second.case.asks)
        assertEquals(1, second.case.destinations.size)
        book.markNotified(second.case.id)
        val third = screen("Hello?? Zelle the \$40 to 917-555-0100 now please", MOM, at = f.now + 9 * 60_000L)!!
        assertFalse("one notification per case", third.notify)
        assertEquals(1, book.cases().count { it.open })
    }

    @Test fun aClaimInOneTextAndTheRequestInTheNextAreReadTogether() {
        // The boss gift-card scam opens with a name and a favor; the request comes in the next text.
        val boss = "+14155550999"
        assertNull(screen("Hey this is Priya, I'm stuck in a conference, can you do me a quick favor?", boss))
        val out = screen("I need you to get 5 Apple gift cards for a client. I can't talk, I'll reimburse you tonight", boss, at = f.now + 4 * 60_000L)!!
        assertEquals(Type.IMPERSONATION.name, out.case.type)
        assertTrue(out.case.alert); assertTrue(out.notify)
        assertEquals(f.boss.id, out.case.payeeId)
        assertEquals("Priya Shah", out.case.who)
        assertTrue(out.case.reasons.toString(), out.case.reasons.any { it.contains("earlier message") })

        // "Hi Mom, it's Jake" from a new number, then money two hours later.
        val kid = "+15105550106"
        assertNull(screen("Hi Mom, it's Jake. Call me when you get this", kid))
        val later = screen("Can you send me \$80 on Zelle to 510-555-0106?", kid, at = f.now + 2 * HOUR)!!
        assertEquals(Type.IMPERSONATION.name, later.case.type)
        assertEquals("your child", later.case.who)

        // A day later the earlier claim no longer carries over.
        val old = "+15105550107"
        assertNull(screen("Hi Mom, it's Sam. Call me when you get this", old))
        assertNull(screen("Can you send me \$80 on Zelle to 510-555-0107?", old, at = f.now + 25 * HOUR))
    }

    @Test fun theRequestAfterANewNumberTextJoinsTheSameCase() {
        // The opener is listed with the call button but does not buzz: a real child sends the same text.
        val first = screen("Hi mom this is my new number, save it", "+16465550199")!!
        assertFalse(first.case.alert); assertFalse(first.notify); assertTrue(first.log)
        // The request for money makes the same case High risk, with its one notification.
        val second = screen("ok can you zelle \$300 to 646-555-0199? I'll explain later", "+16465550199", at = f.now + 6 * 60_000L)!!
        assertEquals(first.case.id, second.case.id)
        assertTrue(second.case.alert); assertTrue(second.notify); assertTrue(second.log)
        assertEquals("Someone says they are your child with a new number and asks for money", second.case.title)
        book.markNotified(second.case.id)
        assertFalse(screen("please mom, zelle it to 646-555-0199", "+16465550199", at = f.now + 9 * 60_000L)!!.notify)
        assertEquals(2, second.case.asks)
        assertEquals("0199", second.case.destinations.single().last4)
        assertTrue(second.case.numberChange)
    }

    @Test fun repeatedAsksToNewPlacesBecomeVelocity() {
        assertEquals(Type.NEW_DESTINATION.name, screen("Can you Zelle me \$40 to 917-555-0100", MOM)!!.case.type)
        val second = screen("Actually send \$60 to \$othertag9 too", MOM, at = f.now + HOUR)!!
        assertEquals(Type.VELOCITY.name, second.case.type)
        assertTrue(second.case.alert); assertTrue(second.notify)
        assertEquals(2, second.case.destinations.size)
    }

    @Test fun theyConfirmedItClosesTheCaseAndCanRememberTheAccount() {
        val text = "Please pay rent to account 55500011122 from now on"
        val out = screen(text, LANDLORD)!!
        assertEquals(Type.NEW_DESTINATION.name, out.case.type)
        val closed = book.markVerified(out.case.id, remember = true, now = f.now + HOUR)!!
        assertEquals(CaseStatus.VERIFIED.name, closed.status)
        val landlord = book.payee(f.landlord.id)!!
        val added = landlord.destinations.last()
        assertEquals("1122", added.last4)
        assertEquals(f.now + HOUR, added.verifiedAt)
        // Confirmed by a call, so no 24 hours of extra checks, and the same request is now ordinary.
        assertFalse(landlord.coolingOff(f.now + HOUR))
        assertNull(screen("Reminder, please pay rent to account 55500011122", LANDLORD, at = f.now + 2 * HOUR))
        // A closed case cannot be closed again.
        assertNull(book.markVerified(out.case.id, remember = true, now = f.now + 3 * HOUR))
        assertNull(book.markScam(out.case.id, f.now + 3 * HOUR))
    }

    @Test fun confirmingWithoutRememberChangesNothingOnFile() {
        val out = screen("Can you Zelle me \$40 to 917-555-0100", MOM)!!
        book.markVerified(out.case.id, remember = false, now = f.now + HOUR)
        assertEquals(f.mom.destinations, book.payee(f.mom.id)!!.destinations)
        assertNotNull(screen("Can you Zelle me \$40 more to 917-555-0100", MOM, at = f.now + 2 * HOUR))
    }

    @Test fun aConfirmedNewNumberBecomesACallBackNumber() {
        val out = screen("Hey it's Kofi, my number changed. Please send the money to this MoMo number 0551234567", "0551234567")!!
        assertEquals(f.kofi.id, out.case.payeeId)
        book.markVerified(out.case.id, remember = true, now = f.now + HOUR)
        val kofi = book.payee(f.kofi.id)!!
        assertEquals(2, kofi.phones.size)
        // It was confirmed on the old number, so it may be called right away.
        assertEquals(2, kofi.callbackPhones(f.now + HOUR).size)
        assertNull(screen("Chale send the 200 cedis to this MoMo number 0551234567", "0551234567", at = f.now + 2 * HOUR))
    }

    @Test fun itWasAScamClosesTheCaseAndTheSenderStaysHighRisk() {
        val out = screen("Hi mom this is my new number, save it", "+16465550199")!!
        val closed = book.markScam(out.case.id, f.now + HOUR)!!
        assertEquals(CaseStatus.SCAM.name, closed.status)
        assertEquals(f.ama.phones, book.payee(f.ama.id)!!.phones)
        // A saved contact whose account then sends a listed-only request is treated as High risk after a scam mark.
        val jake = "+13105550111"
        val listed = screen("can you send me \$50 to my new cash app \$jakeb22, old account is closed", jake, saved = true)!!
        assertFalse(listed.case.alert)
        book.markScam(listed.case.id, f.now + HOUR)
        val later = screen("ok send it to \$jakeb23 instead, my account is closed", jake, at = f.now + 2 * HOUR, saved = true)!!
        assertTrue(later.case.alert)
        assertTrue(later.case.reasons.last().contains("marked an earlier message"))
    }

    @Test fun openCasesExpireAfterAWeekAndClosedOnesAreDroppedAfterThirtyDays() {
        val out = screen("Hi mom this is my new number, save it", "+16465550199")!!
        book.tidy(f.now + CASE_EXPIRES_MS)
        assertTrue(book.case(out.case.id)!!.open)
        book.tidy(f.now + CASE_EXPIRES_MS + 1)
        assertEquals(CaseStatus.EXPIRED.name, book.case(out.case.id)!!.status)
        book.tidy(f.now + CASE_EXPIRES_MS + CASE_KEEP_MS + 2)
        assertNull(book.case(out.case.id))
    }

    @Test fun openCasesSortBeforeClosedAndHighRiskFirst() {
        val listed = screen("Can you Zelle me \$40 to 917-555-0100", MOM)!!.case
        val high = screen("Hi mom this is my new number, can you send me \$300?", "+16465550199", at = f.now - HOUR)!!.case
        val done = screen("Chale send the 200 cedis to this MoMo number 0209998887", KOFI, at = f.now + HOUR)!!.case
        book.markScam(done.id, f.now + 2 * HOUR)
        assertEquals(listOf(high.id, listed.id, done.id), book.cases().map { it.id })
    }

    // ---------------------------------------------------------------------------------------------- call-back numbers

    @Test fun callBackNumbersAreRecognizedInAnyFormat() {
        assertEquals("Mom", book.trustedPhoneOwner("212-555-0147"))
        assertEquals("Mom", book.trustedPhoneOwner("+1 (212) 555-0147"))
        assertEquals("Kofi Mensah", book.trustedPhoneOwner("+233 24 498 7654"))
        assertEquals("Ama Owusu", book.trustedPhoneOwner("0244123456"))
        assertNull(book.trustedPhoneOwner("212-555-0148"))
        assertNull(book.trustedPhoneOwner("not a number"))
        book.addTrustedPhone("800-935-9935", "My bank", null, f.now)
        assertEquals("My bank", book.trustedPhoneOwner("+1 800 935 9935"))
        assertTrue(book.removePayee(f.mom.id))
        assertNull(book.trustedPhoneOwner("212-555-0147"))
        assertFalse(book.removePayee(f.mom.id))
    }

    @Test fun duplicateAndUnusableNumbersAreDropped() {
        val p = book.addPayee("Test Person", Relationship.FRIEND, listOf("555-123-4567", "+1 555 123 4567", "12", "abc", "(555) 123 4567"), emptyList(), f.now)
        assertEquals(listOf("5551234567"), p.phones)
    }

    // ------------------------------------------------------------------------------------------------------- the store

    @Test fun savedStoreRoundTripsAndKeepsMatching() {
        screen("Hi mom this is my new number, save it", "+16465550199")
        book.setSafeWord("pineapple pizza", rounds = 1_000)
        val text = book.encode()
        val loaded = PayeeBook.decode(text)
        assertFalse(loaded.migrated)
        val again = loaded.book
        assertEquals(book.payees(), again.payees())
        assertEquals(book.cases(), again.cases())
        assertTrue(again.checkSafeWord("Pineapple  Pizza"))
        // Same key after reload: the saved account still matches, and a new account still does not.
        fun d(t: String) = PayeeRules.evaluate(t, LANDLORD, false, again.payees(), f.now, emptyList(), again.matcher).type
        assertEquals(Type.NONE, d("Please pay the rent to account 000123456789"))
        assertEquals(Type.NEW_DESTINATION, d("Please pay the rent to account 000123456780"))
        assertEquals(text, again.encode())
    }

    @Test fun firstVersionStoreMigratesWithoutLosingAnyone() {
        // Exactly what version 1 wrote: payees with a last-4 hint and digit-only phones, plus the duplicate phone list.
        val v1 = """{"payees":[
            {"id":"payee-1a2b3c4d","name":"Alice","accountHint":"4567","bankLabel":"Chase","phones":["5551234567"],"createdAt":1700000000000,"notes":"rent"},
            {"id":"payee-5e6f7a8b","name":"Kwame","accountHint":"9911","bankLabel":"","phones":[],"createdAt":1700000001000,"notes":""}],
            "phones":[{"number":"5551234567","label":"Alice","payeeId":"payee-1a2b3c4d","createdAt":1700000000000},
                      {"number":"8009359935","label":"Bank fraud line","payeeId":null,"createdAt":1700000002000}]}"""
        val fixedKey = ByteArray(32) { 5 }
        val loaded = PayeeBook.decode(v1, makeKey = { fixedKey })
        assertTrue(loaded.migrated)
        val b = loaded.book
        assertEquals(listOf("Alice", "Kwame"), b.payees().map { it.name })
        val alice = b.payees().first()
        assertEquals("payee-1a2b3c4d", alice.id)
        assertEquals("4567", alice.accountHint)
        assertEquals("Chase", alice.bankLabel)
        assertEquals("rent", alice.notes)
        assertEquals(listOf("5551234567"), alice.phones)
        assertEquals(1700000000000L, alice.createdAt)
        assertEquals(1700000000000L, alice.updatedAt)
        assertFalse(alice.coolingOff(f.now))
        assertEquals(listOf("5551234567"), alice.callbackPhones(f.now))
        // The duplicate entry is folded into the payee; the number saved on its own is kept.
        assertEquals(listOf("Bank fraud line"), b.standalonePhones().map { it.label })
        assertEquals("Alice", b.trustedPhoneOwner("(555) 123-4567"))
        assertEquals("Bank fraud line", b.trustedPhoneOwner("800-935-9935"))
        // Alice still works as a payee: her saved number is recognized, and a new account is noticed.
        val d = PayeeRules.evaluate("Please send the \$200 to account 0000994567", "+1 555 123 4567", false, b.payees(), f.now, emptyList(), b.matcher)
        assertEquals(Type.NEW_DESTINATION, d.type)
        assertEquals(alice.id, d.payeeId)
        // Saved again it is a current store with the new key, and loads as-is next time.
        val saved = b.encode()
        assertTrue(saved.contains("\"version\":${PayeeBook.STORE_VERSION}"))
        assertTrue(saved.contains("\"hmacKey\":\"" + "05".repeat(32) + "\""))
        val second = PayeeBook.decode(saved, makeKey = { error("the key must be reused, not replaced") })
        assertFalse(second.migrated)
        assertEquals(b.payees(), second.book.payees())
    }

    @Test fun anEmptyOrDamagedStoreIsHandled() {
        val empty = PayeeBook.decode("{}", makeKey = { ByteArray(32) { 7 } })
        assertTrue(empty.migrated)
        assertTrue(empty.book.payees().isEmpty())
        var failed = false
        try { PayeeBook.decode("not json") } catch (e: Exception) { failed = true }
        assertTrue("a damaged store must fail loudly instead of looking empty", failed)
    }

    @Test fun eachInstallGetsItsOwnKey() {
        assertEquals(32, PayeeBook.newKey().size)
        assertFalse(PayeeBook.newKey().contentEquals(PayeeBook.newKey()))
        val d = Destinations.parse(DestType.BANK_ACCOUNT, "000123456789")!!
        assertNotEquals(PayeeBook().matcher.fingerprint(d), PayeeBook().matcher.fingerprint(d))
    }

    // ------------------------------------------------------------------------------------------------------- safe word

    @Test fun safeWordIsStoredOnlyAsASaltedHash() {
        assertFalse(book.hasSafeWord)
        assertFalse(book.checkSafeWord("anything"))
        assertFalse("too short to be useful", book.setSafeWord("ab", rounds = 1_000))
        assertTrue(book.setSafeWord("Blue Giraffe", rounds = 1_000))
        assertTrue(book.hasSafeWord)
        assertTrue(book.checkSafeWord("blue giraffe"))
        assertTrue(book.checkSafeWord("  BLUE   GIRAFFE "))
        assertFalse(book.checkSafeWord("blue girafe"))
        assertFalse(book.encode().contains("giraffe", ignoreCase = true))
        // The same word hashes differently every time it is set (fresh salt).
        val first = book.encode()
        book.setSafeWord("Blue Giraffe", rounds = 1_000)
        assertNotEquals(first, book.encode())
        book.clearSafeWord()
        assertFalse(book.hasSafeWord)
        assertFalse(book.checkSafeWord("blue giraffe"))
    }

    @Test fun safeWordUsesASlowHashByDefault() {
        assertTrue(PayeeBook.SAFE_WORD_ROUNDS >= 100_000)
        book.setSafeWord("Blue Giraffe")
        assertTrue(book.encode().contains("\"rounds\":${PayeeBook.SAFE_WORD_ROUNDS}"))
        assertTrue(book.checkSafeWord("blue giraffe"))
    }

    @Test fun theSafeWordCheckDoesNotHoldUpMessageScreening() {
        val b = PayeeBook(ByteArray(32))
        // Enough rounds that the check takes far longer than the read below.
        assertTrue(b.setSafeWord("purple elephant", rounds = 3_000_000))
        val started = java.util.concurrent.CountDownLatch(1)
        val done = java.util.concurrent.atomic.AtomicBoolean(false)
        val t = Thread { started.countDown(); b.checkSafeWord("purple elephant"); done.set(true) }
        t.start(); started.await(); Thread.sleep(50)
        assertTrue(b.hasSafeWord)
        b.screen("See you at noon", "+12125550147", "SMS", false, 1_800_000_000_000L)
        assertFalse("reads went through while the hash was still running", done.get())
        t.join()
    }

    @Test fun aCaseRemembersTheLogEntriesWrittenForIt() {
        val b = PayeeBook(ByteArray(32))
        val c = b.screen("Hi mom, this is my new number. Please send \$900 today by Zelle to 202-555-0188", "+12025550144", "SMS", false, 1_800_000_000_000L)!!.case
        b.noteEvent(c.id, 41L); b.noteEvent(c.id, 41L); b.noteEvent(c.id, 0L); b.noteEvent(c.id, 42L)
        assertEquals(listOf(41L, 42L), PayeeBook.decode(b.encode()).book.markVerified(c.id, false, 1_800_000_100_000L)!!.eventIds)
    }
}
