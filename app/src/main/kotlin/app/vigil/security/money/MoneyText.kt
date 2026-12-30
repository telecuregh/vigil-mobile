package app.vigil.security.money

import java.time.LocalDate
import java.util.Locale
import kotlinx.serialization.Serializable

/** How often something is charged. [perYear] is 0 when not known. */
@Serializable
enum class Cycle(val label: String, val perYear: Int, val days: Int) {
    UNKNOWN("cycle unknown", 0, 0), WEEKLY("weekly", 52, 7), MONTHLY("monthly", 12, 30), QUARTERLY("every 3 months", 4, 91),
    HALF_YEARLY("every 6 months", 2, 182), YEARLY("yearly", 1, 365);

    fun after(d: LocalDate, times: Long = 1): LocalDate = when (this) {
        WEEKLY -> d.plusWeeks(times)
        MONTHLY -> d.plusMonths(times)
        QUARTERLY -> d.plusMonths(3 * times)
        HALF_YEARLY -> d.plusMonths(6 * times)
        YEARLY -> d.plusYears(times)
        UNKNOWN -> d
    }
}

/** [at] is where the amount was found, for the quote. */
data class Price(val cents: Long, val currency: String, val was: Long? = null, val at: Int = 0)

/** A payment reported by a text or a payment app. */
data class Payment(val merchant: String, val cents: Long, val currency: String)

/** Reads amounts, cycles and the few other things Vigil takes from a message. Unsure means null or unknown. */
object MoneyText {
    private const val SYM = """(?:US\$|CA\$|C\$|A\$|GH₵|GHS|GH¢|USD|EUR|GBP|CAD|AUD|NGN|INR|\$|€|£|₵|₦|₹)"""
    private const val NUM = """(\d{1,3}(?:[,.]\d{3})+(?:[.,]\d{2})?|\d{1,7}(?:[.,]\d{2})?)"""
    private val AMOUNT = Regex("""(?<![\w$])(?:($SYM)\s?$NUM|$NUM\s?($SYM))(?![\d%])(?![.,]\d)""", RegexOption.IGNORE_CASE)
    private val NOT_PRICE_BEFORE = Regex("""(?i)(?:\b(?:save|saving|get|earn|win|up to|balance|limit|credit of|reward|bonus|refund(?:ed)?(?: of)?|cash ?back|worth|value|tax|fee of)\b(?:\s+(?:is|of|was))?[\s:]*)$""")
    private val NOT_PRICE_AFTER = Regex("""(?i)^\s*(?:off\b|cash ?back|credit\b|gift|reward|in savings|discount|bonus|refund)""")
    private val PER = Regex("""(?i)^\s*(?:/|per |a |an |every |each )\s*(?:week|wk|month|mo|quarter|year|yr|annum)\b|^\s*(?:weekly|monthly|quarterly|yearly|annually)\b""")
    private val CHARGE_BEFORE = Regex("""(?i)(?:\b(?:charged?|billed|debited|paid|payment of|price(?: is| will be)?|cost(?:s)?|amount|total|for|at|renews? at|only|now|to)\b[\s:]*)$""")

    private fun currencyOf(symbol: String) = when (symbol.uppercase(Locale.ROOT)) {
        "$", "US$", "USD" -> "USD"
        "C$", "CA$", "CAD" -> "CAD"
        "A$", "AUD" -> "AUD"
        "€", "EUR" -> "EUR"
        "£", "GBP" -> "GBP"
        "GH₵", "GHS", "GH¢", "₵" -> "GHS"
        "₦", "NGN" -> "NGN"
        else -> "INR"
    }

    fun cents(number: String): Long? {
        val last = number.indexOfLast { it == '.' || it == ',' }
        val decimals = last >= 0 && number.length - last - 1 == 2
        val whole = (if (decimals) number.substring(0, last) else number).filter(Char::isDigit)
        val value = whole.toLongOrNull() ?: return null
        return value * 100 + if (decimals) number.substring(last + 1).toLong() else 0L
    }

    private data class Seen(val cents: Long, val currency: String, val at: Int, val end: Int)

    private fun amounts(text: String): List<Seen> = AMOUNT.findAll(text).take(20).mapNotNull { m ->
        val g = m.groupValues
        val number = g[2].ifEmpty { g[3] }
        val symbol = g[1].ifEmpty { g[4] }
        val c = cents(number) ?: return@mapNotNull null
        if (c <= 0 || c > 10_000_000) return@mapNotNull null
        val before = text.substring(maxOf(0, m.range.first - 30), m.range.first)
        val after = text.substring(m.range.last + 1, minOf(text.length, m.range.last + 30))
        if (NOT_PRICE_BEFORE.containsMatchIn(before) || NOT_PRICE_AFTER.containsMatchIn(after)) return@mapNotNull null
        Seen(c, currencyOf(symbol), m.range.first, m.range.last + 1)
    }.toList()

    private val CHANGE = Regex("""(?i)\bfrom\s+($SYM)\s?$NUM(?:\s?(?:/|per |a )\s?\w+)?\s+to\s+($SYM)\s?$NUM""")

    /** The recurring price the text states. Two different candidates that rank the same give null. */
    fun price(text: String): Price? {
        CHANGE.find(text)?.let { m ->
            val old = cents(m.groupValues[2]); val new = cents(m.groupValues[4])
            if (old != null && new != null && new > 0) return Price(new, currencyOf(m.groupValues[3]), old, m.range.first)
        }
        val all = amounts(text)
        if (all.isEmpty()) return null
        fun rank(s: Seen) = when {
            PER.containsMatchIn(text.substring(s.end, minOf(text.length, s.end + 20))) -> 2
            CHARGE_BEFORE.containsMatchIn(text.substring(maxOf(0, s.at - 30), s.at)) -> 1
            else -> 0
        }
        val best = all.maxOf(::rank)
        val top = all.filter { rank(it) == best }
        if (top.distinctBy { it.cents to it.currency }.size != 1) return null
        return Price(top[0].cents, top[0].currency, at = top[0].at)
    }

    private val CYCLES = listOf(
        Cycle.HALF_YEARLY to Regex("""(?i)\bsemi-?annual(?:ly)?\b|\bevery (?:6|six) months\b"""),
        Cycle.QUARTERLY to Regex("""(?i)\bquarterly\b|\bevery (?:3|three) months\b|(?:/|\bper )quarter\b"""),
        Cycle.WEEKLY to Regex("""(?i)\bweekly\b|(?:/|\bper |\bevery |\beach )\s?(?:week|wk)\b|\d\s?a week\b"""),
        Cycle.MONTHLY to Regex("""(?i)\bmonthly\b|(?:/|\bper |\bevery |\beach )\s?(?:month|mo)\b|\d\s?a month\b"""),
        Cycle.YEARLY to Regex("""(?i)\b(?:yearly|annual|annually)\b|(?:/|\bper |\bevery |\beach )\s?(?:year|yr|annum)\b|\d\s?a year\b"""),
    )

    fun cycle(text: String): Cycle {
        // In this order, so "semi-annual" does not also count as yearly, nor "every 3 months" as monthly.
        var rest = text
        val found = ArrayList<Cycle>()
        for ((c, r) in CYCLES) if (r.containsMatchIn(rest)) { found += c; rest = r.replace(rest, " ") }
        return found.singleOrNull() ?: Cycle.UNKNOWN
    }

    private val BAIT = Regex("""(?i)\bif you (?:did not|didn['’]t) (?:authori[sz]e|make|request|place)\b.{0,160}\b(?:call|phone|dial|contact)\b|\b(?:call|dial)\b[^.]{0,60}?\+?\d[\d ()-]{8,}\d[^.]{0,60}\b(?:cancel|refund|dispute)|\b(?:to (?:cancel|get a refund|dispute))\b[^.]{0,60}\b(?:call|dial)\b[^.]{0,30}?\d[\d ()-]{8,}\d""")

    /** The shape of the fake renewal invoice: "you were charged, call this number to cancel". Nothing is taken from it. */
    fun looksLikeBait(text: String) = BAIT.containsMatchIn(text)

    private val CANCELLED = Regex("""(?i)\b(?:(?:subscription|membership|plan|trial)(?: (?:to|for|of) [\w+&' -]{1,40}?)? (?:has been |was |is now |is )cancell?ed|cancellation (?:is )?confirmed|confirm(?:s|ing)? (?:your|the) cancellation|we(?:['’]ve| have) cancell?ed your|you(?:['’]ve| have) (?:successfully )?cancell?ed your)\b""")
    private val NOT_YET = Regex("""(?i)\b(?:if|once|until|unless|before|when|after|how to|to have)\b[^.!?]{0,40}$""")

    fun confirmsCancellation(text: String): Boolean = CANCELLED.findAll(text).any { m ->
        !NOT_YET.containsMatchIn(text.substring(maxOf(0, m.range.first - 50), m.range.first))
    }

    private val CHARGED = Regex("""(?i)\b(?:(?:was|been|have been|we) (?:successfully )?(?:charged|billed|debited)|we charged|you paid|payment (?:was )?(?:received|successful|processed)|thanks? (?:you )?for your payment|your receipt|receipt for your|renewed)\b""")
    fun reportsCharge(text: String) = CHARGED.containsMatchIn(text)

    fun quote(text: String, at: Int?): String {
        val from = maxOf(0, (at ?: 0) - 70)
        return text.substring(from, minOf(text.length, from + 160)).replace(Regex("""(?<!\d)(?:\d[ -]?){8,}\d"""), "••••").trim()
    }

    private val FREE_MAIL = setOf("gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", "aol.com", "live.com", "proton.me", "protonmail.com")

    fun address(sender: String): String = (Regex("""<([^>]+)>""").find(sender)?.groupValues?.get(1) ?: sender).trim().take(120)

    /** "Netflix <info@netflix.com>" gives "Netflix". A free mailbox or a bare address names nobody. */
    fun displayName(sender: String): String {
        if ('<' !in sender) return ""
        val domain = address(sender).substringAfter('@', "").lowercase(Locale.ROOT)
        if (domain in FREE_MAIL) return ""
        return sender.substringBefore('<').trim().trim('"')
    }

    fun senderService(name: String): String? {
        val clean = name.replace(Regex("""(?i)\s*\b(?:billing|payments?|receipts?|team|support|notifications?|no[- ]?reply|accounts?|info|inc\.?|llc|via .*)\b.*$"""), "").trim().trim(',', '-', '|')
        return clean.takeIf { it.length in 2..40 && it.any(Char::isLetter) && '@' !in it && it.split(' ').size <= 4 }
    }

    private val PAID = listOf(
        // "You paid $12.99 to Netflix", "You sent a payment of $5.00 USD to Spotify"
        Regex("""(?i)\byou(?:['’]ve)? (?:paid|sent(?: a payment of)?|made a payment of)\s+($SYM)\s?$NUM(?:\s?USD)?\s+to\s+(.{2,40}?)(?=[.!,;](?:\s|$)| (?:on|with|from|using|for|via|was)\b|$)"""),
        // "Payment of $9.99 to Hulu was successful"
        Regex("""(?i)\bpayment of\s+($SYM)\s?$NUM\s+to\s+(.{2,40}?)(?=[.!,;](?:\s|$)| (?:on|with|from|using|was|is|has)\b|$)"""),
        // "A charge of $15.49 at NETFLIX.COM", "You spent $4 at Starbucks"
        Regex("""(?i)(?:\b(?:charge|purchase|transaction) of\s+|\byou spent\s+|\bcharged\s+)($SYM)\s?$NUM\s+(?:at|by|from)\s+(.{2,40}?)(?=[.!,;](?:\s|$)| (?:on|with|from|using|was|has|is)\b|$)"""),
        // "$7.99 purchase at Hulu"
        Regex("""(?i)($SYM)\s?$NUM\s+(?:purchase|charge|transaction)\s+(?:at|from)\s+(.{2,40}?)(?=[.!,;](?:\s|$)| (?:on|with|using|was|has|is)\b|$)"""),
    )
    private val NOT_PAID = Regex("""(?i)\b(?:declined|failed|unsuccessful|refund(?:ed)?|reversed|requests?|requested|paid you|sent you|you received|verification code|one[- ]time|otp|pending approval|was not)\b""")

    /** A completed payment going out, or null. */
    fun payment(text: String): Payment? {
        if (text.length > 600 || NOT_PAID.containsMatchIn(text) || looksLikeBait(text)) return null
        for (r in PAID) {
            val m = r.find(text) ?: continue
            val c = cents(m.groupValues[2]) ?: continue
            val merchant = m.groupValues[3].trim().trim('*', '-', '"', '.')
            if (c <= 0 || merchant.length < 2 || !merchant.any(Char::isLetter)) continue
            return Payment(merchant, c, currencyOf(m.groupValues[1]))
        }
        return null
    }

    fun format(cents: Long, currency: String): String {
        val n = String.format(Locale.US, "%,d.%02d", cents / 100, cents % 100)
        return when (currency) { "USD", "" -> "$$n"; "EUR" -> "€$n"; "GBP" -> "£$n"; "GHS" -> "GH₵$n"; else -> "$currency $n" }
    }
}
