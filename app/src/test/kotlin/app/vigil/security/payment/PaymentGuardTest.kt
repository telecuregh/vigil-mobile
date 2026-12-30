package app.vigil.security.payment

import app.vigil.security.payment.PaymentGuard.AlertType
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [PaymentGuard] itself on a plain JVM, without `init` (so nothing is written to disk): the payee functions the
 * screen calls, the published lists, and the on-demand checks the assistant uses.
 */
class PaymentGuardTest {
    private val made = ArrayList<String>()

    private fun payee(name: String, relationship: Relationship?, phone: String, vararg dests: Pair<DestType, String>): TrustedPayee {
        val list = dests.map { (type, raw) -> requireNotNull(PaymentGuard.parseDestination(type, raw)) { raw } to "" }
        return PaymentGuard.addTrustedPayee(name, relationship, listOf(phone), list).also { made += it.id }
    }

    @After fun cleanUp() { made.forEach { PaymentGuard.removePayee(it) } }

    @Test fun payeesArePublishedAsTheyChange() {
        val p = payee("Guard Test Landlord", Relationship.LANDLORD, "(718) 555-0123", DestType.BANK_ACCOUNT to "000123456789")
        assertTrue(PaymentGuard.payees.value.any { it.id == p.id })
        assertEquals(p.id, PaymentGuard.payee(p.id)?.id)
        assertTrue(PaymentGuard.allPayees().any { it.name == "Guard Test Landlord" })
        assertTrue(PaymentGuard.allPhones().any { it.payeeId == p.id && it.label == "Guard Test Landlord" })
        assertFalse(p.coolingOff(System.currentTimeMillis()))

        val edited = PaymentGuard.editPayee(p.id, "Guard Test Landlord", Relationship.LANDLORD, p.phones + "718-555-0188", p.destinations.map { it.id }.toSet(), emptyList())!!
        assertTrue(edited.coolingOff(System.currentTimeMillis()))
        assertEquals(1, edited.callbackPhones(System.currentTimeMillis()).size)
        assertEquals(2, PaymentGuard.payees.value.first { it.id == p.id }.phones.size)

        PaymentGuard.removePayee(p.id)
        assertNull(PaymentGuard.payee(p.id))
        assertFalse(PaymentGuard.payees.value.any { it.id == p.id })
    }

    @Test fun savedAccountsAreRecognizedByTheirFullNumber() {
        payee("Guard Test Landlord", Relationship.LANDLORD, "(718) 555-0123", DestType.BANK_ACCOUNT to "000123456789", DestType.CASHTAG to "\$guardtestrent")
        // On file: no warning, in any spelling.
        assertNull(PaymentGuard.checkDestination("000123456789"))
        assertNull(PaymentGuard.checkDestination("0001-2345-6789", "guard test landlord"))
        assertNull(PaymentGuard.checkDestination("\$GuardTestRent"))
        // Saved for someone else than the message claims.
        assertEquals(AlertType.DESTINATION_CHANGE, PaymentGuard.checkDestination("000123456789", "Bob")?.type)
        // One digit off, or only the same last four: not on file. The full number is never echoed back.
        val unknown = PaymentGuard.checkDestination("999999996789")
        assertEquals(AlertType.UNKNOWN_PAYEE, unknown?.type)
        assertEquals("…6789", unknown?.suspiciousValue)
        assertNotNull(PaymentGuard.checkDestination("000123456780"))
        // A pasted message naming the saved account raises no "new account" warning; a different account does.
        assertTrue(PaymentGuard.analyzeMessage("Please transfer the rent to account number 000123456789").none { it.type == AlertType.NEW_ACCOUNT_NUMBER })
        val other = PaymentGuard.analyzeMessage("Please transfer the rent to account number 000123456780")
        assertEquals(1, other.count { it.type == AlertType.NEW_ACCOUNT_NUMBER })
        assertTrue(other.none { "000123456780" in it.detail || "000123456780" in it.suspiciousValue })
    }

    @Test fun callBackNumbersMatchInAnyFormat() {
        payee("Guard Test Mom", Relationship.PARENT, "+1 212 555 0147")
        assertNull(PaymentGuard.verifyCallback("(212) 555-0147"))
        assertNull(PaymentGuard.verifyCallback("2125550147"))
        assertNull(PaymentGuard.verifyCallback("+12125550147"))
        assertEquals(AlertType.CALLBACK_MISMATCH, PaymentGuard.verifyCallback("212-555-0148")?.type)
        assertNull(PaymentGuard.checkDestination("212.555.0147", "Guard Test Mom"))
        assertTrue(PaymentGuard.validPhone("(212) 555-0147"))
        assertFalse(PaymentGuard.validPhone("12"))
    }

    @Test fun pastedMessagesGetTheTrustedPayeeVerdictFirst() {
        val child = payee("Guard Test Kid", Relationship.CHILD, "+1 602 555 0188")
        val alerts = PaymentGuard.analyzeMessage("Hi mom, I lost my phone, this is my new number. Can you Cash App me \$300 to \$quickcash88 right now?")
        assertEquals(AlertType.PAYMENT_INSTRUCTION, alerts.first().type)
        assertEquals("Someone says they are your child with a new number and asks for money", alerts.first().summary)
        assertTrue(alerts.first().recommendedAction.startsWith("Call ${child.name} on the number you already have"))
        assertTrue(alerts.any { it.type == AlertType.UNKNOWN_PAYEE })
        assertEquals(alerts.first(), PaymentGuard.lastAlert.value)
        // Ordinary text raises nothing, and a manual check never opens a case.
        assertTrue(PaymentGuard.analyzeMessage("See you at 6, I'll bring the salad").isEmpty())
        assertTrue(PaymentGuard.cases.value.isEmpty())
    }

    @Test fun firstVersionEntryPointStillWorks() {
        val hint = PaymentGuard.addPayee("Guard Test Old", "4567", phones = listOf("5551230000")).also { made += it.id }
        assertEquals("4567", hint.accountHint)
        assertTrue("four digits are only a hint", hint.destinations.isEmpty())
        val full = PaymentGuard.addPayee("Guard Test Full", "0009876543", bankLabel = "Chase").also { made += it.id }
        assertEquals("6543", full.accountHint)
        assertEquals("Bank account ending 6543 (Chase)", full.destinations.single().describe())
        assertNull(PaymentGuard.checkDestination("0009876543"))
        assertNotNull(PaymentGuard.checkDestination("1119994567"))
    }

    @Test fun safeWordAndSwitchWorkWithoutAStore() {
        assertTrue(PaymentGuard.enabled)
        PaymentGuard.enabled = false
        assertFalse(PaymentGuard.enabled)
        PaymentGuard.enabled = true
        assertTrue(PaymentGuard.allowed())
        assertFalse(PaymentGuard.storageError)
        assertTrue(PaymentGuard.setSafeWord("guard test word"))
        try {
            assertTrue(PaymentGuard.hasSafeWord)
            assertTrue(PaymentGuard.checkSafeWord("Guard Test Word"))
            assertFalse(PaymentGuard.checkSafeWord("guard test"))
        } finally { PaymentGuard.clearSafeWord() }
        assertFalse(PaymentGuard.hasSafeWord)
    }
}
