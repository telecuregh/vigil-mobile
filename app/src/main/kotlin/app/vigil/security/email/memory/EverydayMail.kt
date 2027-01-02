package app.vigil.security.email.memory

import android.content.Context
import app.vigil.security.ml.CampaignFormat
import java.util.Locale

/** Derived only for the open local mail screen. No writes, training, cloud prompts or trust decisions. */
internal object EverydayMail {
    const val DAY = 86_400_000L
    private val address = Regex("""[^@\s<>,;\p{C}]+@[^@\s<>,;\p{C}]+\.[^@\s<>,;\p{C}]+""")
    private val renewal = Regex("""(?i)\b(?:auto[- ]?renew(?:al|s)?|renews? on|will renew|next billing date|trial ends|subscription (?:renewal|expires|ends|payment)|renewal (?:notice|reminder|date)|recurring (?:charge|payment))\b""")
    private val delivery = Regex("""(?i)\b(?:out for delivery|delivery (?:update|confirmation)|shipping confirmation|tracking number|has (?:been shipped|shipped|been delivered)|order (?:shipped|dispatched)|parcel delivered)\b""")
    private val receipt = Regex("""(?i)\b(?:receipt|order (?:confirmation|number|confirmed)|payment (?:received|confirmation|receipt)|thanks? (?:you )?for your (?:order|purchase)|purchase confirmation|amount paid|tax invoice)\b""")
    private val offer = Regex("""(?i)(?:\b\d{1,2}\s*%\s*off\b|\b(?:promo code|special offer|discount code|flash sale|clearance sale|shop now|coupon code|free shipping)\b)""")
    private val newsletter = Regex("""(?i)\b(?:newsletter|weekly digest|monthly digest|daily digest|weekly roundup|this week in)\b""")

    private fun specific(text: String): String? = when {
        renewal.containsMatchIn(text) -> "Renewals"
        delivery.containsMatchIn(text) -> "Deliveries"
        receipt.containsMatchIn(text) -> "Receipts"
        offer.containsMatchIn(text) -> "Retail offers"
        newsletter.containsMatchIn(text) -> "Newsletters"
        else -> null
    }

    /** Describes the wording, never confirms a purchase, delivery or renewal. */
    fun format(subject: String, body: String, learned: String): String {
        val title = specific(subject.take(220))
        if (title != null) return title
        // Keep an ad footer below the main message from changing an order into an offer.
        val lead = specific(body.take(500))
        if (lead != null && lead != "Retail offers" && lead != "Newsletters") return lead
        return learned.ifBlank { lead.orEmpty() }
    }

    private fun kind(ctx: Context?, m: MailItem): String {
        val learned = CampaignFormat.describe(ctx, m.subject, m.body)
        return when (val label = format(m.subject, m.body, learned)) {
            "Retail offer" -> "Retail offers"
            "Mailing list or newsletter" -> "Newsletters"
            "Recurring payment wording" -> "Recurring payments"
            "Campaign appeal" -> "Campaigns"
            "" -> if (m.bulk) "Mailing list" else ""
            else -> label
        }
    }

    internal class Pattern(val sender: String, val kind: String, val days: Int, val changedTo: String) {
        override fun toString() = "Local mail pattern"
    }

    /** One vote per day. Replays, same-day bursts and an address on another mailbox cannot create a habit. */
    fun summarize(ctx: Context?, account: String, messages: List<MailItem>, now: Long): List<Pattern> {
        if (account.isBlank() || now <= 0L) return emptyList()
        val rows = messages.asSequence().filter {
            !it.sent && !it.providerSent && it.risk == 0 && it.id.isNotBlank() && it.at > 0 &&
                it.at in (now - 90 * DAY)..now && it.account.equals(account, true) &&
                it.address.length <= 254 && address.matches(it.address)
        }.sortedByDescending { it.at }.distinctBy { it.id }.take(250)
            .groupBy { it.address.lowercase(Locale.ROOT) }
        return rows.mapNotNull { (sender, items) ->
            val dates = items.distinctBy { it.at / DAY }
            if (dates.size < 3 || dates.first().at - dates.last().at < 7 * DAY) return@mapNotNull null
            val byKind = dates.groupBy { kind(ctx, it) }
            val typical = byKind.filterKeys { it.isNotBlank() }.maxByOrNull { it.value.size }
            val established = typical?.takeIf {
                it.value.size >= 3 && it.value.size * 2 > dates.size &&
                    it.value.first().at - it.value.last().at >= 7 * DAY
            }
            val current = kind(ctx, dates.first())
            val change = if (established != null && established.key != current &&
                current in setOf("Renewals", "Recurring payments", "Receipts") && byKind[current]?.size == 1)
                current else ""
            Pattern(sender, established?.key ?: "Frequent sender", dates.size, change)
        }.sortedWith(compareByDescending<Pattern> { it.changedTo.isNotEmpty() }
            .thenByDescending { it.days }.thenBy { it.sender }).take(5)
    }
}
