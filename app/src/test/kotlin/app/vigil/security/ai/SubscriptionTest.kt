package app.vigil.security.ai

import org.junit.Assert.*
import org.junit.Test
import java.time.LocalDate

class SubscriptionTest {
    private val today = LocalDate.of(2028, 2, 27)
    private fun parse(text: String) = SubscriptionDetector.detect(text, "Test")
    private fun single(text: String) = parse(text).single()

    @Test fun distinguishesEndFromRenewal() {
        val end = single("Your Netflix subscription expires on February 29, 2028")
        assertEquals("Netflix", end.service)
        assertEquals(Milestone.END, end.kind)
        assertEquals("2028-02-29", end.date)
        val renewal = single("Your subscription to Spotify Premium renews on 3rd March 2028.")
        assertEquals("Spotify Premium", renewal.service)
        assertEquals("2028-03-03", renewal.date)
        assertEquals(Milestone.RENEW, renewal.kind)
    }
    @Test fun trialAndBillAreDifferent() {
        val dates = parse("Your Stream Plus free trial ends on 2028-02-29. You will be charged on March 1, 2028.")
        assertEquals(listOf(Milestone.TRIAL, Milestone.BILL), dates.map { it.kind })
        assertEquals("Stream Plus", dates.first().service)
    }
    @Test fun cancellationIsNotAnEndDate() {
        assertTrue(parse("Your monthly subscription was canceled on 2028-03-10.").isEmpty())
        val row = single("Your Acme membership was canceled. Access until 2028-04-01. Next payment: 2028-04-02")
        assertEquals(Milestone.END, row.kind)
        assertEquals("2028-04-01", row.date)
        assertTrue(parse("Your Acme subscription will not renew on 2028-06-01").isEmpty())
    }
    @Test fun ignoreUnrelatedPromotionsAndDates() {
        listOf("Invoice date 2028-03-01. Your subscription is active.",
            "Start your free trial today! Offer expires on March 5, 2028",
            "Your payment card expires on 2028-09-30. Update your subscription.",
            "Subscription renewal reminder. The link expires on 2028-02-28.",
            "Your dentist appointment ends on 2028-02-28",
            "Your membership does not expire on 2028-02-28",
            "Your subscription will renew automatically.").forEach { assertTrue(it, parse(it).isEmpty()) }
    }
    @Test fun rejectAmbiguousAndInvalid() {
        listOf("02/03/2028","2027-02-29","31 April 2028","February 30, 2028","April 2","13/13/2028").forEach {
            assertTrue(it, parse("Your subscription ends on $it").isEmpty())
        }
    }
    @Test fun safeNumericDates() {
        for (date in listOf("28/02/2028", "02/28/2028", "2028-02-28", "28-Feb-2028", "Feb 28th, 2028"))
            assertEquals("2028-02-28",single("Your Cinema subscription ends on $date.").date)
    }
    @Test fun onlyInterpretRelativeDatesWithAnAnchor() {
        val text = "Your Cinema subscription expires in 2 days"
        assertTrue(parse(text).isEmpty())
        assertEquals("2028-02-29",SubscriptionDetector.detect(text,"SMS",today).single().date)
    }
    @Test fun renewalDoesNotReplaceUserConfirmedDate() {
        val row = single("Your Cinema subscription renews on 2028-03-01").copy(confirmed = true)
        val later = row.copy(date = "2028-05-01", confirmed = false, id = "second")
        val combined = Subscriptions.merge(listOf(row),listOf(row.copy(confirmed = false),later,later))
        assertEquals(listOf(row,later), combined)
    }
    @Test fun remindersOnlyForConfirmedUpcomingDates() {
        val rows = (-1L..8L).map { Subscription("Test", today.plusDays(it).toString(), Milestone.END, "Manual", true) }
        assertEquals(8, Subscriptions.due(rows + rows[1].copy(confirmed = false),today).size)
        assertTrue(rows[0].description(today).contains("date passed"))
        assertTrue(rows[1].description(today).contains("today"))
        assertTrue(rows[2].description(today).contains("tomorrow"))
    }
    @Test fun htmlAndPlainTextProduceSameDate() {
        val html = "<b>Your Acme subscription</b> ends on <span>2028-03-01</span>"
        assertEquals("2028-03-01", single(html).date)
        assertEquals("Acme",single(html).service)
    }

    @Test fun labelledServiceAndHeadline() {
        assertEquals("YouTube Premium", single("Subscription: YouTube Premium. Expires on May 12, 2027").service)
        assertEquals("Netflix", single("Netflix: Your subscription ends on 3 Aug 2027").service)
    }

    @Test fun undatedNoticesShowTheirEvidenceWithoutSchedulingReminders() {
        val item = Subscription("Service", "", Milestone.BILL, "Manual", confirmed = true)
        assertTrue(item.copy(charged = true).description(today).endsWith("Payment reported"))
        assertTrue(item.copy(cancelNotice = true).description(today).endsWith("Cancellation notice"))
        assertTrue(Subscriptions.due(listOf(item), today).isEmpty())
    }

    @Test fun neverInferTermFromPurchaseOrInvitation() {
        val row = single("Your Acme subscription is now active. Purchased on 2028-02-27.")
        assertEquals("", row.date)
        assertTrue(row.description(today).contains("Add a date for reminders"))
        assertTrue(Subscriptions.due(listOf(row.copy(confirmed = true)), today).isEmpty())
        assertTrue(parse("Your Spotify subscription has expired. Renew on May 3, 2027").isEmpty())
        assertEquals(Milestone.RENEW, single("Your Acme subscription will renew on 2028-03-01").kind)
    }

    @Test fun reminderQueriesStaySeparateFromScamQuestions() {
        assertTrue(Subscriptions.query("when does netflix end"))
        assertTrue(Subscriptions.query("which subscriptions renew soon"))
        assertFalse(Subscriptions.query("how do i spot a subscription scam"))
    }
}
