package app.vigil.security.payment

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

/** Reading destinations out of messages, normalizing them, and matching them by keyed fingerprint. */
class PayeeDestinationsTest {
    private val f = PayeeFixture()
    private val m = f.book.matcher

    private fun found(text: String, ask: Boolean = true) = Destinations.find(PayeeRules.prepare(text), PayeePhone.basic, ask).destinations
    private fun only(text: String): Destination = found(text).let { assertEquals("$text -> $it", 1, it.size); it.first() }

    // ------------------------------------------------------------------------------------------------ extraction by type

    @Test fun phoneWallets() {
        assertEquals("+16465550199", only("Zelle me at +1 (646) 555-0199").normalized)
        assertEquals("6465550199", only("Send it to my Zelle 646-555-0199, thanks").national)
        assertEquals("+233244123456", only("MoMo number: +233 24 412 3456").normalized)
        assertEquals("244123456", only("send to MoMo 0244123456").national)
        assertEquals("712345678", only("M-Pesa 0712 345 678").national)
        assertEquals("6465550199", only("zelle 646.555.0199").national)
        assertEquals(DestType.PHONE_WALLET, only("Venmo me using my number 3105550111").type)
        // A number to call is not a place to pay.
        assertTrue(found("Zelle me the 40 dollars. Any problem call me at 646-555-0199").isEmpty())
        assertEquals(listOf("646-555-0199"), Destinations.find("My new number is 646-555-0199", PayeePhone.basic).contactNumbers)
        // Amounts, dates, times and codes are not phone numbers.
        assertTrue(found("Zelle limit is 2,500.00 per day, sent 2026-12-30 14:30, ref 4471").isEmpty())
        assertTrue(found("Your MoMo code is 482913").isEmpty())
    }

    @Test fun cashtags() {
        assertEquals("\$momsusan", only("cash app me at \$MomSusan").normalized)
        assertEquals("\$momsusan", only("https://cash.app/\$MomSusan").normalized)
        assertEquals(DestType.CASHTAG, only("My cashapp is @momsusan").type)
        assertTrue(found("it costs \$50 or \$USD 60").isEmpty())
    }

    @Test fun venmoAndPayPalNames() {
        assertEquals("venmo:david-miller-22", only("Venmo @David-Miller-22").normalized)
        assertEquals("venmo:david-miller-22", only("venmo.com/u/david-miller-22").normalized)
        assertEquals("venmo:david-miller-22", only("my venmo is david-miller-22").normalized)
        assertEquals("paypal:davidm", only("paypal.me/DavidM").normalized)
        assertEquals("paypal:davidm", only("https://www.paypal.com/paypalme/DavidM?locale=en_US").normalized)
        assertEquals("paypal:davidm", only("PayPal me @DavidM").normalized)
        // A username with no payment app around it is just a mention.
        assertTrue(found("follow @davidm on instagram").isEmpty())
        assertTrue(found("venmo me").isEmpty())
    }

    @Test fun paymentEmails() {
        assertEquals("d.miller@example.com", only("My PayPal is D.Miller@Example.com").normalized)
        assertEquals("rent@example.org", only("Zelle the rent to rent@example.org").normalized)
        assertEquals(DestType.PAY_EMAIL, only("send it to pay.me@example.com").type)
        assertTrue(found("email me the lease at d.miller@example.com").isEmpty())
    }

    @Test fun bankAccountsRoutingAndSortCodes() {
        assertEquals("000123456789", only("Account number 000123456789, routing 021000021").normalized)
        assertEquals("000123456789", only("Acct: 0001-2345-6789").normalized)
        assertEquals("12345678", only("sort code 12-34-56 account 12345678").normalized)
        assertEquals("4455667788", only("a/c no. 4455667788 at First National").normalized)
        assertEquals(DestType.BANK_ACCOUNT, only("pay into account 889900").type)
        // A bank's own notice shows only the last digits, which is not an account to pay.
        assertTrue(found("Your account ending in 4321 was charged").isEmpty())
        assertTrue(found("on account of the delay").isEmpty())
    }

    @Test fun ibans() {
        assertEquals("GB82WEST12345698765432", only("IBAN GB82 WEST 1234 5698 7654 32").normalized)
        assertEquals("DE89370400440532013000", only("pay to de89 3704 0044 0532 0130 00").normalized)
        // A wrong check digit is not an IBAN.
        assertTrue(found("IBAN GB83 WEST 1234 5698 7654 32").none { it.type == DestType.IBAN })
    }

    @Test fun tillAndPaybillNumbers() {
        assertEquals("5123456", only("Lipa na M-Pesa till number 5123456").normalized)
        val both = found("Paybill 400200 account 889900")
        assertEquals(setOf(DestType.MERCHANT_CODE, DestType.BANK_ACCOUNT), both.map { it.type }.toSet())
        assertEquals("12345", only("MoMoPay merchant ID 12345").normalized)
    }

    @Test fun cryptoWallets() {
        assertEquals("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh", only("send BTC to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh").normalized)
        assertEquals("0x52908400098527886e0f7030069857d2e4169ee7", only("USDT to 0x52908400098527886E0F7030069857D2E4169EE7").normalized)
        assertEquals(DestType.CRYPTO, only("TRC20: TJRabPrwbZy45sbavfcjinPJC18kjpRTv8").type)
        assertEquals(DestType.CRYPTO, only("1BoatSLRHtKNngkdXEeobR76b53LETtpyT is my wallet").type)
    }

    @Test fun paymentLinks() {
        assertEquals("https://buy.stripe.com/abc123", only("Pay here: https://buy.stripe.com/abc123?prefilled_email=x#top").normalized)
        assertEquals("https://example.test", only("Pay now https://example.test").normalized)
        assertEquals("https://square.link/u/abc123", only("invoice: square.link/u/abc123").normalized.lowercase())
        assertTrue(found("Look at this https://news.example.com/story").isEmpty())
    }

    @Test fun giftCards() {
        val x = PayeeRules.extract("Please buy 3 Apple gift cards and send me pictures of the codes")
        assertNotNull(x.ask)
        assertTrue(x.giftCodes)
        assertEquals(DestType.GIFT_CARD, x.destinations.single().type)
        assertEquals("gift cards", x.destinations.single().describe())
        assertFalse(PayeeRules.extract("Can you grab a gift card for the party").giftCodes)
        // Mentioning a gift card without asking for anything is not a destination.
        assertTrue(PayeeRules.extract("Thanks for the gift card!").destinations.isEmpty())
    }

    @Test fun severalDestinationsInOneMessage() {
        val all = found("Send half to my Zelle 646-555-0199 and half to \$sarahj22, or venmo @sarah-j-22. Account 4455667788 works too.")
        assertEquals(setOf(DestType.PHONE_WALLET, DestType.CASHTAG, DestType.HANDLE, DestType.BANK_ACCOUNT), all.map { it.type }.toSet())
    }

    // ------------------------------------------------------------------------------------------------ what the person types

    @Test fun typedDestinationsAreCheckedBeforeSaving() {
        assertNotNull(Destinations.parse(DestType.PHONE_WALLET, "(646) 555-0199"))
        assertNull(Destinations.parse(DestType.PHONE_WALLET, "12345"))
        assertEquals("\$sarahj22", Destinations.parse(DestType.CASHTAG, "sarahj22")!!.normalized)
        assertNull(Destinations.parse(DestType.CASHTAG, "\$9lives"))
        assertEquals("paypal:davidm", Destinations.parse(DestType.HANDLE, "paypal.me/DavidM", service = "paypal")!!.normalized)
        assertEquals("venmo:tyler-j-03", Destinations.parse(DestType.HANDLE, "@Tyler-J-03")!!.normalized)
        assertNull(Destinations.parse(DestType.PAY_EMAIL, "not an email"))
        assertEquals("000123456789", Destinations.parse(DestType.BANK_ACCOUNT, "0001 2345 6789")!!.normalized)
        assertNull(Destinations.parse(DestType.BANK_ACCOUNT, "4567"))            // four digits are a hint, not an account
        assertNull(Destinations.parse(DestType.BANK_ACCOUNT, "acct 12345678x"))
        assertNotNull(Destinations.parse(DestType.IBAN, "gb82 west 1234 5698 7654 32"))
        assertNull(Destinations.parse(DestType.IBAN, "GB00WEST12345698765432"))
        assertNotNull(Destinations.parse(DestType.MERCHANT_CODE, "400200"))
        assertNull(Destinations.parse(DestType.CRYPTO, "hello"))
        assertEquals("https://buy.stripe.com/abc", Destinations.parse(DestType.PAYMENT_LINK, "buy.stripe.com/abc?x=1")!!.normalized)
        assertNull(Destinations.parse(DestType.GIFT_CARD, "anything"))
    }

    @Test fun onlyTheLastFourCharactersAreReadable() {
        assertEquals("6789", Destinations.parse(DestType.BANK_ACCOUNT, "000123456789")!!.last4)
        assertEquals("0199", Destinations.parse(DestType.PHONE_WALLET, "+1 646 555 0199")!!.last4)
        assertEquals("hj22", Destinations.parse(DestType.CASHTAG, "\$sarahj22")!!.last4)
        assertEquals("a bank account ending 6789", Destinations.parse(DestType.BANK_ACCOUNT, "000123456789")!!.describe())
        assertEquals("an IBAN ending 5432", Destinations.parse(DestType.IBAN, "GB82WEST12345698765432")!!.describe())
    }

    // --------------------------------------------------------------------------------------------------- HMAC matching

    @Test fun fingerprintsAreKeyedAndStable() {
        val d = Destinations.parse(DestType.BANK_ACCOUNT, "000123456789")!!
        assertEquals(m.fingerprint(d), PayeeMatcher(f.key).fingerprint(d))
        assertEquals(64, m.fingerprint(d).length)
        assertNotEquals(m.fingerprint(d), PayeeMatcher(ByteArray(32) { 1 }).fingerprint(d))
        // The same digits as a different kind of destination are a different fingerprint.
        assertNotEquals(m.fingerprint(d), m.fingerprint(Destinations.parse(DestType.MERCHANT_CODE, "0001234567")!!))
        // RFC 4231 test case 2 pins the primitive itself.
        assertEquals("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            PayeeMatcher("Jefe".toByteArray()).hmac("what do ya want for nothing?"))
    }

    @Test fun fullAccountNumbersMatchTheSavedPayee() {
        // The case that could never match before: a 12-digit account in a message against the payee's saved account.
        val account = only("Please pay the rent to account 000123456789")
        assertEquals(f.landlord.id, m.owner(account, f.book.payees())?.id)
        assertEquals(Type.NONE, f.decide("Please pay the rent to account 000123456789", LANDLORD).type)
        assertEquals(Type.NONE, f.decide("Rent goes to acct 0001-2345-6789 as usual, thanks", LANDLORD).type)
        // One digit off is a different account.
        assertEquals(Type.NEW_DESTINATION, f.decide("Please pay the rent to account 000123456780", LANDLORD).type)
        // Same last four, different account: never trusted.
        assertEquals(Type.NEW_DESTINATION, f.decide("Please pay the rent to account 999999996789", LANDLORD).type)
    }

    @Test fun nothingReadableIsStored() {
        val saved = f.book.encode()
        for (secret in listOf("000123456789", "momsusan", "david-miller-22", "tyler-j-03"))
            assertFalse("the store must not contain $secret", saved.contains(secret, ignoreCase = true))
        val known = f.landlord.destinations.first { it.type == DestType.BANK_ACCOUNT.name }
        assertEquals("6789", known.last4)
        assertEquals(64, known.fp.length)
    }

    @Test fun phoneWalletsMatchAcrossFormats() {
        fun on(text: String, sender: String = MOM) = f.decide(text, sender).type
        // Saved as 212-555-0147 (no country code): every way of writing the same US number is on file.
        for (n in listOf("212-555-0147", "(212) 555-0147", "+1 212 555 0147", "1 212 555 0147", "2125550147", "212.555.0147"))
            assertEquals(n, Type.NONE, on("Zelle me \$40 at $n"))
        // A different area code or one changed digit is a different wallet.
        for (n in listOf("312-555-0147", "212-555-0148"))
            assertEquals(n, Type.NEW_DESTINATION, on("Zelle me \$40 at $n"))
        // Saved in full international form (+233 24 412 3456): the local form matches, another country's number does not.
        assertEquals(Type.NONE, on("Mum send 300 cedis to my MoMo 024 412 3456", PayeeFixture.AMA))
        assertEquals(Type.NONE, on("Mum send 300 cedis to my MoMo +233244123456", PayeeFixture.AMA))
        assertEquals(Type.NONE, on("Mum send 300 cedis to my MoMo 00233 24 412 3456", PayeeFixture.AMA))
        assertEquals(Type.NEW_DESTINATION, on("Mum send 300 cedis to my MoMo +234 24 412 3456", PayeeFixture.AMA))
        assertEquals(Type.NEW_DESTINATION, on("Mum send 300 cedis to my MoMo +44 7244 123456", PayeeFixture.AMA))
    }

    @Test fun handlesDoNotMatchAcrossServices() {
        // On file: Venmo @david-miller-22. The same name on PayPal can be registered by anyone.
        assertEquals(Type.NONE, f.decide("Please venmo the rent to @david-miller-22", LANDLORD).type)
        assertEquals(Type.NEW_DESTINATION, f.decide("Please send the rent to paypal.me/david-miller-22", LANDLORD).type)
    }

    @Test fun oldLastFourHintNeverCountsAsAMatch() {
        val book = PayeeBook(f.key)
        val alice = book.addPayee("Alice", null, listOf("5551234567"), emptyList(), f.t0, accountHint = "4567")
        val d = PayeeRules.evaluate("Please send the \$200 to account 0000994567", "5551234567", false, book.payees(), f.now, emptyList(), book.matcher)
        assertEquals(Type.NEW_DESTINATION, d.type)
        assertTrue(d.reasons.joinToString(" "), d.reasons.any { "4 digits can't prove" in it })
        assertEquals(alice.id, d.payeeId)
    }

    // ---------------------------------------------------------------------------------------------------- phone numbers

    @Test fun phoneNumbersNormalizeWithoutALibrary() {
        fun k(s: String) = PayeePhone.basicKey(s)
        assertEquals(PhoneKey("+15551234567", "5551234567"), k("+1 (555) 123-4567"))
        assertEquals(PhoneKey("+15551234567", "5551234567"), k("1-555-123-4567"))
        assertEquals(PhoneKey("", "5551234567"), k("555-123-4567"))
        assertEquals(PhoneKey("+233244123456", "244123456"), k("+233 24 412 3456"))
        assertEquals(PhoneKey("+233244123456", "244123456"), k("00233244123456"))
        assertEquals(PhoneKey("", "244123456"), k("0244123456"))
        assertEquals(PhoneKey("+447700900123", "7700900123"), k("+44 (0) 7700 900123"))
        assertEquals(PhoneKey("+2348031234567", "8031234567"), k("+234 803 123 4567"))
        assertEquals(PhoneKey("+254712345678", "712345678"), k("+254 712 345 678"))
        assertEquals(PhoneKey("+390612345678", "0612345678"), k("+39 06 1234 5678"))   // Italy keeps its zero
        assertNull(k("12345"))
        assertNull(k("not a number"))
        assertNull(k("Mom"))
    }

    @Test fun samePhoneComparesInternationalFormsExactlyAndLocalFormsByNationalNumber() {
        fun same(a: String, b: String) = PayeePhone.same(PayeePhone.basicKey(a), PayeePhone.basicKey(b))
        assertTrue(same("+1 555 123 4567", "(555) 123-4567"))
        assertTrue(same("5551234567", "555-123-4567"))
        assertTrue(same("+233 24 412 3456", "0244123456"))
        assertTrue(same("+44 7700 900123", "07700 900123"))
        assertFalse(same("+1 555 123 4567", "+1 655 123 4567"))
        // The last 10 digits are equal here; a "last 10 digits" comparison would wrongly call these the same number.
        assertFalse(same("+233 24 412 3456", "+1 324 412 3456"))
        assertFalse(same("+1 555 123 4567", "+44 555 123 4567"))
        assertFalse(same("12345", "12345"))
    }

    @Test fun senderKeysAreStableAcrossFormats() {
        assertEquals(PayeeRules.senderKey("+1 (212) 555-0147"), PayeeRules.senderKey("2125550147"))
        assertEquals("mail:d.miller@example.com", PayeeRules.senderKey("David Miller <D.Miller@example.com>"))
        assertEquals("name:ama owusu", PayeeRules.senderKey("  Ama   Owusu "))
        assertEquals("", PayeeRules.senderKey(""))
    }
}
