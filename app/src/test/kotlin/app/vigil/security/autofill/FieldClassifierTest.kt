package app.vigil.security.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FieldClassifierTest {
    private fun native(type: Int, id: String = "", vararg hints: String) = FieldClassifier.classify(FieldSignals(hints = hints.toList(), idEntry = id, inputType = type))
    private fun web(type: String, name: String = "", vararg hints: String) = FieldClassifier.classify(FieldSignals(hints = hints.toList(), htmlType = type, htmlName = name))

    @Test fun ordinaryTextBoxesAreNotPasswords() {
        for (v in listOf(0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x90, 0xa0, 0xb0, 0xc0, 0xd0)) assertFalse("variation 0x%x".format(v), FieldClassifier.isPasswordInput(1 or v))
        assertEquals(FieldType.TEXT, native(0xa1))
        assertEquals("a visible web box named like a password hint", FieldType.TEXT, native(0xa1, "password_hint"))
        assertEquals(FieldType.TEXT, web("text", "password_question"))
    }

    @Test fun realPasswordBoxesAre() {
        for (t in listOf(0x81, 0xe1, 0x81 or 0x80000, 0x12)) assertTrue(FieldClassifier.isPasswordInput(t))
        assertFalse("a date box with the same bits", FieldClassifier.isPasswordInput(0x14))
        assertEquals(FieldType.PASSWORD, web("password"))
        assertEquals(FieldType.PASSWORD, native(0x91, "login_password"))
        assertEquals(FieldType.TEXT, native(0x91, "city"))
        assertEquals(FieldType.NEW_PASSWORD, web("password", "confirm_password"))
    }

    @Test fun bothHintVocabulariesAreUnderstood() {
        assertEquals(FieldType.EMAIL, native(1, "", "emailAddress"))
        assertEquals(FieldType.PASSWORD, web("password", "x", "section-a", "current-password", "webauthn"))
        assertEquals(FieldType.NEW_PASSWORD, web("password", "", "new-password"))
        assertEquals(FieldType.CARD_NUMBER, web("tel", "", "cc-number"))
        assertEquals(FieldType.CARD_CVV, native(2, "", "creditCardSecurityCode"))
        assertEquals(FieldType.OTP, web("text", "", "one-time-code"))
    }

    @Test fun codesAndCardSecretsAreNotPasswords() {
        assertEquals(FieldType.CARD_CVV, web("password", "cvv"))
        assertEquals(FieldType.OTP, native(0x12, "otp_code"))
    }

    @Test fun buttonsSearchBoxesAndLabelsAreIgnored() {
        assertEquals(FieldType.UNKNOWN, native(0, "forgot_password"))
        for (t in listOf("submit", "hidden", "search", "checkbox")) assertEquals(FieldType.UNKNOWN, web(t, "password"))
    }

    @Test fun usernameBoxIsFound() {
        assertEquals(1, FieldClassifier.usernameIndex(listOf(FieldType.EMAIL, FieldType.USERNAME, FieldType.PASSWORD)))
        assertEquals(1, FieldClassifier.usernameIndex(listOf(FieldType.TEXT, FieldType.TEXT, FieldType.PASSWORD, FieldType.TEXT)))
        assertNull(FieldClassifier.usernameIndex(listOf(FieldType.PASSWORD, FieldType.TEXT)))
        assertNull(FieldClassifier.usernameIndex(listOf(FieldType.TEXT)))
    }

    @Test fun theNewPasswordIsTheOneSaved() {
        val p = FieldType.PASSWORD; val n = FieldType.NEW_PASSWORD
        assertEquals("new", FieldClassifier.passwordToSave(listOf(p to "old", n to "new", n to "new")))
        assertEquals("new", FieldClassifier.passwordToSave(listOf(p to "old", p to "new", p to "new")))
        assertEquals("only", FieldClassifier.passwordToSave(listOf(FieldType.USERNAME to "u", p to "only")))
        assertNull(FieldClassifier.passwordToSave(listOf(p to "••••••", p to "")))
    }

    @Test fun expiryFitsTheForm() {
        assertEquals(4 to 2029, CardExpiry.parse("4/29")); assertEquals(4 to 2029, CardExpiry.parse("2029-04")); assertEquals(4 to 2029, CardExpiry.parse("0429"))
        assertNull(CardExpiry.parse("13/29"))
        assertEquals("04/29", CardExpiry.forField(FieldType.CARD_EXPIRY, "04/2029"))
        assertEquals("2029", CardExpiry.forField(FieldType.CARD_EXP_YEAR, "04/29"))
        assertEquals(1, CardExpiry.optionIndex(FieldType.CARD_EXP_MONTH, "04", listOf("Month", "04 - April", "05")))
        assertEquals(2, CardExpiry.optionIndex(FieldType.CARD_EXP_YEAR, "2029", listOf("Year", "28", "29")))
    }
}
