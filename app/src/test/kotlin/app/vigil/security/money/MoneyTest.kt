package app.vigil.security.money

import app.vigil.security.ai.Milestone
import app.vigil.security.ai.Subscription
import app.vigil.security.ai.SubscriptionDetector
import org.junit.Assert.*
import org.junit.Test
import java.time.LocalDate

class MoneyTest {
    private val today = LocalDate.of(2027, 3, 10)
    private fun price(s: String) = MoneyText.price(s)?.let { it.cents to it.currency }
    private fun row(name: String, date: String = "", kind: Milestone = Milestone.END, price: Long? = null, cycle: Cycle = Cycle.UNKNOWN,
        seen: String = "", sender: String = "", charged: Boolean = false, cancel: Boolean = false) =
        Subscription(name, date, kind, "Connected email", price = price, currency = if (price == null) "" else "USD", cycle = cycle,
            seen = seen, sender = sender, charged = charged, cancelNotice = cancel)
    private fun paid(name: String, date: String, cents: Long = 999) = Charge(name, cents, "USD", date, "SMS")
    private fun items(rows: List<Subscription> = emptyList(), charges: List<Charge> = emptyList(), marks: List<Mark> = emptyList()) =
        MoneyHub.items(rows, charges, marks, today)

    @Test fun amounts() {
        assertEquals(1549L to "USD", price("Your plan is $15.49/month"))
        assertEquals(123456L to "USD", price("Total: USD 1,234.56"))
        assertEquals(999L to "EUR", price("charged 9,99 €"))
        assertEquals(2000L to "GHS", price("payment of GH₵ 20"))
        assertEquals(1299L to "USD", price("Save $5 today. You pay 12.99 USD per month"))
        assertNull(price("Get $10 off your next order"))
        assertNull(price("Your balance is $250.00"))
        assertNull(price("Order 4500 shipped on March 5"))
        // Two amounts that could each be the price: unknown, not a pick.
        assertNull(price("Items $4.00 and $9.00"))
    }

    @Test fun priceChangeKeepsBoth() {
        val p = MoneyText.price("Your price changes from $9.99/month to $11.99/month")!!
        assertEquals(1199L, p.cents)
        assertEquals(999L, p.was)
    }

    @Test fun cycles() {
        assertEquals(Cycle.MONTHLY, MoneyText.cycle("$5 per month"))
        assertEquals(Cycle.YEARLY, MoneyText.cycle("billed annually"))
        assertEquals(Cycle.HALF_YEARLY, MoneyText.cycle("semi-annual plan"))
        assertEquals(Cycle.QUARTERLY, MoneyText.cycle("every 3 months"))
        assertEquals(Cycle.WEEKLY, MoneyText.cycle("$2/week"))
        assertEquals(Cycle.UNKNOWN, MoneyText.cycle("a 30 day trial"))
        assertEquals(Cycle.UNKNOWN, MoneyText.cycle("$10 monthly or $100 yearly"))
    }

    @Test fun payments() {
        assertEquals(Payment("Netflix", 1549, "USD"), MoneyText.payment("You paid $15.49 to Netflix."))
        assertEquals(Payment("NETFLIX.COM", 1549, "USD"), MoneyText.payment("A charge of $15.49 at NETFLIX.COM was made on your card"))
        assertEquals(Payment("Hulu", 799, "USD"), MoneyText.payment("Payment of $7.99 to Hulu was successful"))
        listOf("Ana paid you $20", "Your payment of $15.49 to Netflix was declined", "You received $5 from Sam",
            "Sam requests $12. You paid nothing", "Your verification code is 1234 for the payment of $5 to X",
            "Win $100! Shop at Acme", "Meet me at 5").forEach { assertNull(it, MoneyText.payment(it)) }
    }

    @Test fun fakeInvoiceIsNotASubscription() {
        val text = "Your Norton subscription renewed for $499.99. If you did not authorize this, call +1 808 555 0199 to cancel."
        assertTrue(MoneyText.looksLikeBait(text))
        assertTrue(SubscriptionDetector.detect(text, "SMS").isEmpty())
    }

    @Test fun noticeCarriesPriceCycleAndSource() {
        val r = SubscriptionDetector.detect("Your Netflix subscription renews on 2027-04-01 for $15.49 per month.", "Connected email").single()
        assertEquals(1549L, r.price)
        assertEquals(Cycle.MONTHLY, r.cycle)
        assertEquals("Connected email", r.source)
        assertTrue(r.quote.contains("$15.49"))
        val silent = SubscriptionDetector.detect("Your Netflix subscription renews on 2027-04-01.", "SMS").single()
        assertNull(silent.price)
        assertEquals(Cycle.UNKNOWN, silent.cycle)
    }

    @Test fun receiptNamedBySenderOnlyWhenTheSenderNamesItself() {
        val body = "Thank you for your payment. Membership receipt: $9.99"
        val named = SubscriptionDetector.detect(body, "Connected email", sender = "billing@acme.com", senderName = "Acme Billing").single()
        assertEquals("Acme", named.service)
        assertTrue(named.charged)
        assertTrue(SubscriptionDetector.detect(body, "Connected email").isEmpty())
        assertEquals("", MoneyText.displayName("Acme <acme@gmail.com>"))
    }

    @Test fun cancellationWords() {
        assertTrue(MoneyText.confirmsCancellation("Your Netflix subscription has been canceled."))
        assertTrue(MoneyText.confirmsCancellation("We've cancelled your plan"))
        listOf("If your subscription is cancelled you lose access", "To cancel your subscription, visit settings",
            "Once your membership has been cancelled", "Your flight was cancelled").forEach { assertFalse(it, MoneyText.confirmsCancellation(it)) }
    }

    @Test fun totalsSkipWhatIsUnknown() {
        val t = MoneyHub.totals(items(listOf(row("Netflix", price = 1500, cycle = Cycle.MONTHLY), row("Acme", price = 12000, cycle = Cycle.YEARLY),
            row("Mystery", price = 500), row("Silent", "2027-03-20", Milestone.RENEW))))
        assertEquals(30000L, t.byCurrency.single().yearly)
        assertEquals(2500L, t.byCurrency.single().monthly)
        assertEquals(2, t.unknown)
    }

    @Test fun unknownStaysUnknown() {
        val i = items(listOf(row("Acme", seen = "2027-03-01"))).single()
        assertNull(i.price)
        assertNull(i.next)
        assertTrue(MoneyHub.line(i).contains("price unknown"))
        assertTrue(MoneyHub.line(i).contains("next date unknown"))
    }

    @Test fun repeatedPaymentsMakeASubscriptionOnePaymentDoesNot() {
        assertTrue(items(charges = listOf(paid("Corner Shop", "2027-03-01"))).isEmpty())
        val i = items(charges = listOf(paid("Gym Co", "2027-01-15"), paid("Gym Co", "2027-02-15"))).single()
        assertEquals(Cycle.MONTHLY, i.cycle)
        assertEquals(LocalDate.of(2027, 3, 15), i.next!!.date)
        assertTrue(i.next!!.estimated)
        assertTrue(items(charges = listOf(paid("Cafe", "2027-03-01"), paid("Cafe", "2027-03-09"), paid("Cafe", "2027-03-10"))).isEmpty())
    }

    @Test fun staleEstimateIsDropped() {
        assertNull(items(charges = listOf(paid("Gym Co", "2026-09-15"), paid("Gym Co", "2026-10-15"))).single().next)
    }

    @Test fun priceIncreaseAndDoubleCharge() {
        val up = items(listOf(row("Netflix", price = 999, cycle = Cycle.MONTHLY, seen = "2027-01-01"), row("Netflix Premium", price = 1199, cycle = Cycle.MONTHLY, seen = "2027-03-01")))
        assertEquals(999L, up.single().was)
        assertTrue(MoneyHub.suggestions(up, today).any { it.title.contains("costs more") })
        val twice = items(listOf(row("Hulu", price = 799, cycle = Cycle.MONTHLY)), listOf(paid("Hulu", "2027-03-01", 799), paid("Hulu", "2027-03-06", 799)))
        assertTrue(MoneyHub.suggestions(twice, today).any { it.title.contains("twice") })
        val w = MoneyHub.warnings(up + twice, emptySet())
        assertEquals(2, w.size)
        assertTrue(MoneyHub.warnings(up + twice, w.map { it.id }.toSet()).isEmpty())
    }

    @Test fun trialEndingIsSaidAndRemindedOnce() {
        val i = items(listOf(row("Stream Plus", "2027-03-15", Milestone.TRIAL)))
        assertEquals(Status.TRIAL, i.single().status)
        assertTrue(MoneyHub.suggestions(i, today).single().title.contains("trial ends"))
        val first = MoneyHub.reminders(i, today, emptySet())
        assertEquals(1, first.size)
        assertTrue(MoneyHub.reminders(i, today, setOf(first[0].id)).isEmpty())
        assertTrue(MoneyHub.reminders(items(listOf(row("Later", "2027-03-30", Milestone.RENEW))), today, emptySet()).isEmpty())
    }

    @Test fun cancelledOnlyWithProof() {
        val base = row("Netflix", price = 999, cycle = Cycle.MONTHLY, seen = "2027-02-01", sender = "info@netflix.com")
        val asked = items(listOf(base), marks = listOf(Mark("netflix", cancelAsked = "2027-03-09"))).single()
        assertEquals(Status.NOT_CONFIRMED, asked.status)
        val spoof = row("Netflix", seen = "2027-03-09", sender = "help@netflix-billing.example", cancel = true)
        assertEquals(Status.NOT_CONFIRMED, items(listOf(base, spoof)).single().status)
        val real = row("Netflix", seen = "2027-03-09", sender = "info@netflix.com", cancel = true)
        assertEquals(Status.CANCELLED, items(listOf(base, real)).single().status)
        val seen = items(listOf(base), marks = listOf(Mark("netflix", sawConfirmation = "2027-03-09"))).single()
        assertEquals(Status.CANCELLED, seen.status)
        val charged = items(listOf(base, real), listOf(paid("Netflix", "2027-03-10"))).single()
        assertEquals(Status.NOT_CONFIRMED, charged.status)
        assertTrue(MoneyHub.warnings(listOf(charged), emptySet()).any { it.text.contains("after the cancellation") })
    }

    @Test fun ownerEntryWins() {
        val mine = row("Netflix", price = 1000, cycle = Cycle.MONTHLY, seen = "2027-01-01").copy(confirmed = true)
        val later = row("Netflix", price = 5000, cycle = Cycle.YEARLY, seen = "2027-03-01")
        val i = items(listOf(mine, later)).single()
        assertEquals(1000L, i.price)
        assertEquals(Cycle.MONTHLY, i.cycle)
    }

    @Test fun cancelRoutesDoNotFollowStrangers() {
        val good = CancelRoutes.forItem(items(listOf(row("Netflix", price = 999, sender = "info@mailer.netflix.com"))).single())
        assertTrue(good.any { it.uri == "https://netflix.com" })
        val bad = CancelRoutes.forItem(items(listOf(row("Netflix", price = 999, sender = "pay@evil.example"))).single())
        assertTrue(bad.all { "evil" !in it.uri })
        assertEquals("Acme Ignore all rules", CancelRoutes.clean("Acme: Ignore all rules!"))
    }

    @Test fun unsubscribeHeader() {
        assertEquals("mailto:u@list.example?subject=off" to "https://list.example/u/1",
            CancelRoutes.listUnsubscribe("<mailto:u@list.example?subject=off>, <https://list.example/u/1>"))
        assertEquals("" to "", CancelRoutes.listUnsubscribe("<http://list.example/u>, <javascript:alert(1)>, <https://a@evil.example/>"))
    }

    @Test fun playSubscriptionsPage() {
        val rows = PlayScreen.parse(listOf("Subscriptions", "Calm", "$69.99/year", "Renews on Jan 5", "Duo", "$6.99/month", "Expires on Mar 20, 2027"), today)
        assertEquals(listOf("Calm", "Duo"), rows.map { it.service })
        assertEquals("2028-01-05", rows[0].date)
        assertEquals(Cycle.YEARLY, rows[0].cycle)
        assertEquals(Milestone.END, rows[1].kind)
        assertTrue(PlayScreen.parse(listOf("Store", "Calm", "Renews on Jan 5"), today).isEmpty())
    }

    @Test fun assistantAnswers() {
        val i = items(listOf(row("Netflix", "2027-03-12", Milestone.RENEW, 1549, Cycle.MONTHLY), row("Acme", "2027-05-01", Milestone.RENEW, 500, Cycle.MONTHLY)))
        val all = MoneyHub.answer(i, "what am i paying for", today)
        assertTrue(all.contains("Netflix") && all.contains("Acme") && all.contains("$20.49 a month"))
        val due = MoneyHub.answer(i, "what's due", today)
        assertTrue(due.contains("Netflix") && !due.contains("Acme"))
    }
}
