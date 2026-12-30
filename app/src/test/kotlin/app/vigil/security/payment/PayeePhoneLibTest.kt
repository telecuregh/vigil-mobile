package app.vigil.security.payment

import app.vigil.security.payment.PayeeRules.Type
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Phone matching with the libphonenumber library the app ships, as it runs on a phone. */
class PayeePhoneLibTest {
    private val us = LibPhoneNormalizer("US")
    private val gh = LibPhoneNormalizer("GH")

    private fun same(n: PhoneNormalizer, a: String, b: String) = PayeePhone.same(n.key(a), n.key(b))

    @Test fun localAndInternationalFormsOfOneNumberAreTheSame() {
        assertEquals(PhoneKey("+12125550147", "2125550147"), us.key("(212) 555-0147"))
        assertEquals(us.key("+1 212 555 0147"), us.key("212-555-0147"))
        assertEquals(us.key("+1 212 555 0147"), us.key("1 (212) 555.0147"))
        assertTrue(same(us, "+1 212 555 0147", "2125550147"))
        assertEquals(PhoneKey("+233244123456", "244123456"), gh.key("024 412 3456"))
        assertTrue(same(gh, "+233 24 412 3456", "0244123456"))
        assertTrue(same(gh, "00233244123456", "024-412-3456"))
        assertEquals(PhoneKey("+447700900123", "7700900123"), us.key("+44 (0) 7700 900123"))
    }

    @Test fun aNumberFromAnotherCountryIsNeverTheSame() {
        assertFalse(same(us, "+1 212 555 0147", "+44 212 555 0147"))
        assertFalse(same(us, "212-555-0147", "+44 212 555 0147"))
        // Equal last 10 digits, different numbers.
        assertFalse(same(us, "+233 24 412 3456", "+1 324 412 3456"))
        assertFalse(same(us, "212-555-0147", "312-555-0147"))
    }

    @Test fun aRelativesLocalNumberMatchesOnAPhoneSetToAnotherCountry() {
        // A US phone with family in Ghana: the saved number is international, the message uses the local form.
        // The local form is not a valid US number, so its national digits are compared.
        assertEquals(PhoneKey("", "244123456"), us.key("0244123456"))
        assertTrue(same(us, "+233 24 412 3456", "0244123456"))
        assertFalse(same(us, "+233 24 412 3456", "0244123457"))
    }

    @Test fun numbersTheLibraryRejectsFallBackToPlainDigits() {
        // 555-123-4567 is not an assigned US number; it still has to match itself in every format.
        assertTrue(same(us, "555-123-4567", "+1 (555) 123-4567"))
        assertTrue(same(us, "5551234567", "555.123.4567"))
        assertNull(us.key("12345"))
        assertNull(us.key("Mom"))
        assertNull(LibPhoneNormalizer("").key("hello"))
        assertTrue(same(LibPhoneNormalizer(""), "+1 212 555 0147", "+12125550147"))
    }

    @Test fun rulesUseTheLibraryNormalizerEndToEnd() {
        val f = PayeeFixture(us)
        fun type(text: String, sender: String) = f.decide(text, sender).type
        assertEquals("+12125550147", f.mom.phones.single())
        assertEquals("+233244123456", f.ama.phones.single())
        assertEquals(Type.NONE, type("Zelle me \$40 at (212) 555-0147", "2125550147"))
        assertEquals(Type.NONE, type("Zelle me \$40 at +1 212-555-0147", "+12125550147"))
        // Saved with its country now, so the same digits behind another country code are a different wallet.
        assertEquals(Type.NEW_DESTINATION, type("Zelle me \$40 at +44 212 555 0147", "+12125550147"))
        assertEquals(Type.NONE, type("Mum send 300 cedis to my MoMo 024 412 3456", "+233244123456"))
        assertEquals(Type.NONE, type("Mum send 300 cedis to my MoMo 024 412 3456", "0244123456"))
        assertEquals(Type.IMPERSONATION, type("Hi mom, new number. Send 300 cedis to MoMo 0551234567", "0551234567"))
    }

    // ---- R2 M4: numbers 2.1.84 saved as digits only -----------------------------------------------------------------
    private val oldStore = """{"payees":[{"id":"payee-1","name":"Kofi","accountHint":"1234","bankLabel":"","phones":["233241234567","2125550147"],"createdAt":1700000000000,"notes":""}],
        "phones":[{"number":"233241234567","label":"Kofi","payeeId":"payee-1","createdAt":1700000000000},{"number":"447911123456","label":"Aunt Jo","createdAt":1700000000000}]}"""

    @Test fun aPayeeAbroadFromTheOldStoreIsRecognizedAgain() {
        val loaded = PayeeBook.decode(oldStore, us)
        assertTrue(loaded.migrated)
        val b = loaded.book
        assertEquals(listOf("+233241234567", "2125550147"), b.payees().single().phones)   // the call button dials this
        assertEquals("Kofi", b.trustedPhoneOwner("+233241234567"))
        assertEquals("Kofi", b.trustedPhoneOwner("+233 24 123 4567"))
        assertEquals("Kofi", b.trustedPhoneOwner("(212) 555-0147"))
        // A number saved without a payee gets the same treatment, and the duplicate copy of Kofi's is still dropped.
        assertEquals(listOf("+447911123456"), b.standalonePhones().map { it.number })
        assertFalse(PayeeBook.decode(b.encode(), us).migrated)
    }

    @Test fun onlyNumbersThatNeedItAndCheckOutAreChanged() {
        assertEquals("2125550147", PayeeBook.fullNumber("2125550147", us))      // valid here already
        assertEquals("12125550147", PayeeBook.fullNumber("12125550147", us))
        assertEquals("0241234567", PayeeBook.fullNumber("0241234567", us))      // local form: its country is not known
        assertEquals("5551234567", PayeeBook.fullNumber("5551234567", us))      // no real number either way
        assertEquals("233241234567", PayeeBook.fullNumber("233241234567", PayeePhone.basic))   // nothing to check it with
        assertEquals("+233241234567", PayeeBook.fullNumber("+233241234567", us))
    }
}
