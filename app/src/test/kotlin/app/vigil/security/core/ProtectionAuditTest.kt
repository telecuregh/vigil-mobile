package app.vigil.security.core

import app.vigil.security.core.FeatureHealth.State
import app.vigil.security.payment.PaymentGuard
import app.vigil.security.payment.PaymentGuard.AlertType
import app.vigil.security.screening.MessageScreener
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class ProtectionAuditTest {
    @Test fun sameWordsFromDifferentPeopleAndThreadsStayIndependent() {
        val body = "An identical message sent to two conversations"
        ScreenDedup.screenedSms("+1 202-555-0101", body)
        assertFalse(ScreenDedup.claimSms("+12025550102", body, emptyList(), false))
        assertFalse(ScreenDedup.claimSms("+12025550101", body, emptyList(), true))
        assertTrue(ScreenDedup.claimSms("Friend", body, listOf("tel:+12025550101"), false))
        assertFalse(ScreenDedup.claimSms("+12025550101", body, emptyList(), false))
        assertTrue(AlertDedup.firstMessage("chat","Sam",body,"first"))
        assertFalse(AlertDedup.firstMessage("chat","Sam",body,"first"))
        assertTrue(AlertDedup.firstMessage("chat","Sam",body,"second"))
        assertTrue(AlertDedup.firstMessage("chat","Lee",body,"first"))
    }

    @Test fun explicitBlocksSurviveLowConfidence() {
        for (forced in listOf(true, false)) {
            val level = MessageScreener.senderAdjustedSeverity(Severity.HIGH, Severity.LOW, false, 0.1f, forced)
            assertEquals(if (forced) Severity.HIGH else Severity.LOW, level)
        }
    }

    @Test fun differentDestinationsAreScreenedIndependently() {
        val prefix = "A shared transaction template ".repeat(20)
        val original = prefix + "https://example.test/pay"
        val other = prefix + "https://example.test/Pay"
        ScreenDedup.mark(original)
        assertTrue(ScreenDedup.seenRecently(original))
        assertFalse(ScreenDedup.seenRecently(other))
        assertTrue(AlertDedup.first(original))
        assertFalse(AlertDedup.first(original))
        assertTrue(AlertDedup.first(other))
    }

    @Test fun screeningStatusIncludesEveryChannel() {
        fun row(name: String, state: State) = FeatureHealth.Item(name, "", name, state, "detail", "screening")
        val call = row("Call", State.ACTIVE)
        val sms = row("SMS", State.REQUIRES_PERMISSION)
        for (items in listOf(listOf(call, sms), listOf(sms, call))) {
            val status = FeatureHealth.routeStatus(items)!!
            assertEquals(State.REQUIRES_PERMISSION, status.state)
            assertTrue(status.detail.contains("SMS"))
        }
    }

    @Test fun ordinaryMessagesDoNotTriggerPaymentIncidents() {
        assertTrue(PaymentGuard.analyzeMessage("Call us at 5551234567 for your appointment").isEmpty())
        assertTrue(PaymentGuard.analyzeMessage("Wireless headphones https://example.test").isEmpty())
        assertTrue(PaymentGuard.analyzeMessage("Unrecognized charge? Call us at 5551234567")
            .any { it.type == AlertType.CALLBACK_MISMATCH })
        assertTrue(PaymentGuard.analyzeMessage("Pay now https://example.test")
            .any { it.type == AlertType.SUSPICIOUS_LINK })
    }

    @Test fun partialMatchesAndWrongOwnersAreNotTrusted() = runBlocking {
        val phone = "5551234567"
        val p = PaymentGuard.addPayee("Alice", "4567", phones = listOf(phone))
        try {
            assertNull(PaymentGuard.verifyCallback("555-123-4567"))
            assertNull(PaymentGuard.checkDestination(phone, "Alice"))
            assertEquals(AlertType.DESTINATION_CHANGE, PaymentGuard.checkDestination(phone, "Bob")?.type)
            assertNotNull(PaymentGuard.checkDestination("12345674567"))
            assertEquals(1, PaymentGuard.analyzeMessage("Transfer to account number $phone")
                .count { it.type == AlertType.NEW_ACCOUNT_NUMBER })
        } finally {
            PaymentGuard.removePayee(p.id)
        }
        assertNotNull(PaymentGuard.verifyCallback(phone))
    }
}
