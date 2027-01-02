package app.vigil.security.ai

import app.vigil.security.money.Cycle
import app.vigil.security.money.MoneyText
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeFormatterBuilder
import java.time.format.ResolverStyle
import java.util.Locale
import java.util.UUID
import kotlinx.serialization.Serializable

/** The plain data and the reading of notices. No Android here, so it is unit-tested. */

@Serializable
enum class Milestone(val label: String) {
    END("Access ends"), TRIAL("Trial ends"), RENEW("Renews"), BILL("Next payment")
}

@Serializable
data class Subscription(
    val service: String, val date: String, val kind: Milestone, val source: String,
    val confirmed: Boolean = false, val id: String = UUID.randomUUID().toString(),
    /** Minor units (cents). Null = the notice did not say, or said two things. Never guessed. */
    val price: Long? = null, val currency: String = "", val cycle: Cycle = Cycle.UNKNOWN,
    /** The price the same notice says it replaces. */
    val wasPrice: Long? = null,
    /** The day the message was sent or seen (ISO), "" when not known. */
    val seen: String = "",
    /** Email address or number it came from, "" for manual and pasted entries. */
    val sender: String = "",
    /** The notice reports money already taken. */
    val charged: Boolean = false,
    /** The notice says the subscription has been cancelled. */
    val cancelNotice: Boolean = false,
    /** A short piece of the notice that carries these facts, card numbers blanked. */
    val quote: String = "",
    val mailbox: String = ""
) {
    fun days(today: LocalDate): Long = if (date.isEmpty()) Long.MAX_VALUE else LocalDate.parse(date).toEpochDay() - today.toEpochDay()
    fun description(today: LocalDate): String {
        if (date.isEmpty()) return when {
            cancelNotice -> "$service · Cancellation notice"
            charged -> "$service · Payment reported"
            else -> "$service · Add a date for reminders"
        }
        val remaining = days(today)
        val whenDue = when {
            remaining < 0 -> "date passed"
            remaining == 0L -> "today"
            remaining == 1L -> "tomorrow"
            else -> "in $remaining days"
        }
        return "$service · ${kind.label} · $date ($whenDue)"
    }
}

/** Extract only dates tied directly to a subscription event. Never infer a term from an amount or invoice date. */
internal object SubscriptionDetector {
    const val UNKNOWN = "Unknown service"
    private val context = Regex("""(?i)\b(subscriptions?|memberships?|(?:free |paid )?trial|auto[- ]?renew(?:al|s)?|recurring (?:payment|billing)|(?:monthly|annual|yearly|premium|paid|data) plan|next billing date)\b""")
    private val promo = Regex("""(?i)\b(?:offer expires|sign up (?:now|today)|start your free trial|subscribe now|discount ends|deal expires|to claim|unsubscribe from|promo code)\b""")
    private val activeNotice = Regex("""(?i)\b(?:subscription|membership|trial) (?:is (?:now )?|has (?:been )?)?(?:active|confirmed|activated|started|renewed|cancelled|canceled)\b|\b(?:welcome to|thanks for subscribing to|you(?: have|['’]ve) subscribed to)\b""")
    private val cancellation = Regex("""(?i)\b(?:will not renew|won['’]t renew|does not renew|auto[- ]?renew(?:al)? (?:is )?(?:off|disabled)|cancelled|canceled|cancellation confirmed|will not be charged|won['’]t be charged)\b""")
    private val serviceBefore = Regex("""(?i)\b(?:your|my|the)\s+([\p{L}\d][\p{L}\d+&.'-]*(?: [\p{L}\d+&.'-]+){0,3}?)\s+(?:(?:monthly|annual|yearly|free|paid) )?(?:subscription|membership|trial|plan)\b""")
    private val serviceAfter = Regex("""(?i)\b(?:membership|subscription|trial) (?:to|for|of) ([\p{L}\d][\p{L}\d+&.'-]*(?: [\p{L}\d+&.'-]+){0,3}?) (?=will |is |has |ends?\b|expir|renew|valid |auto)""")
    private val leading = Regex("""(?i)^([\p{L}\d][\p{L}\d+&.'-]*(?: [\p{L}\d+&.'-]+){0,2}?)\s+(?:(?:free|monthly|annual|paid) )?(?:subscription|membership|trial|plan)\b""")
    private val header = Regex("""(?i)^([\p{L}\d][\p{L}\d+&'-]*(?: [\p{L}\d+&'-]+){0,3})\s*[:|–—-]\s*(?:your |my )?(?:subscription|membership|trial)\b""")
    private val labelled = Regex("""(?i)\b(?:subscription|membership|service)\s*:\s*([\p{L}\d][\p{L}\d+&'-]*(?: [\p{L}\d+&'-]+){0,3}?)(?=[.,|;]| (?:ends?|expir|renew|will |next )|$)""")
    private val generic = setOf("alert","notice","reminder","important","subscription","your subscription","free","annual","paid","monthly","yearly","your","my","the","a","this","premium","current","new","your free")
    private val markers = listOf(
        Milestone.END to """(?:access (?:will )?(?:ends?|expires?)|(?:access|active|valid|available|continue using it) (?:through|until|till)|(?:end|expiration|expiry) date|expires?|expired|expiring|ends?|ending|ended|terminates?|cancel(?:led|ed) effective)""",
        Milestone.RENEW to """(?:next renewal(?: date)?|renewal date|renewal scheduled|(?:auto[- ]?)?renews?|renewing)""",
        Milestone.BILL to """(?:next (?:billing|payment|charge|bill)(?: date)?|will be (?:charged|billed|debited)|payment due(?: date)?|billing date|next payment scheduled)"""
    ).map { (kind, marker) ->
        kind to Regex("""(?i)\b($marker)\b(?:\s+automatically)?\s*(?:(?:on|is|at|due|for|scheduled)\b\s*){0,2}[:\-]?\s*(?:on\s+)?(?:[a-z]{3,9},\s*)?(\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{4}|\d{1,2}(?:st|nd|rd|th)?[ -][a-z]{3,9},?[ -]\d{4}|[a-z]{3,9} \d{1,2}(?:st|nd|rd|th)?,? \d{4}|today|tomorrow|in \d{1,3} days?)\b""")
    }
    private val formats = listOf("d MMM uuuu","d MMMM uuuu","MMM d uuuu","MMMM d uuuu").map {
        DateTimeFormatterBuilder().parseCaseInsensitive().appendPattern(it).toFormatter(Locale.ENGLISH).withResolverStyle(ResolverStyle.STRICT)
    }
    private fun parse(value: String, observed: LocalDate?): LocalDate? {
        val raw = value.lowercase(Locale.ENGLISH)
        if (raw == "today") return observed
        if (raw == "tomorrow") return observed?.plusDays(1)
        if (raw.startsWith("in ")) return observed?.plusDays(raw.split(" ")[1].toLong())
        if ('/' in raw) {
            val (a,b,y) = raw.split('/').map { it.toInt() }
            if (a != b && a <= 12 && b <= 12) return null
            return runCatching { if (a > 12) LocalDate.of(y,b,a) else LocalDate.of(y,a,b) }.getOrNull()
        }
        val clean = raw.replace(",", "").replace("-", " ").replace(Regex("""(?<=\d)(st|nd|rd|th)\b"""), "")
            .replace(Regex("""\bsept\b"""), "sep")
        return runCatching { LocalDate.parse(raw) }.getOrNull()
            ?: formats.firstNotNullOfOrNull { runCatching { LocalDate.parse(clean, it) }.getOrNull() }
    }

    /**
     * [sender] is the address or number, [senderName] the display name of a mail sender that is not a free mailbox:
     * it names the service when the words of a receipt do not.
     */
    fun detect(raw: String, source: String, observed: LocalDate? = null, sender: String = "", senderName: String = ""): List<Subscription> {
        val text = raw.take(20000).replace(Regex("<[^>]{1,300}>"), " ").replace("&nbsp;", " ")
            .replace(Regex("""\s+"""), " ").trim()
        if (!context.containsMatchIn(text) || promo.containsMatchIn(text.take(300)) || MoneyText.looksLikeBait(text)) return emptyList()
        var service = listOf(labelled, serviceAfter, serviceBefore, header, leading).firstNotNullOfOrNull { regex ->
            regex.find(text)?.groupValues?.get(1)?.trim()?.takeIf {
                it.lowercase() !in generic && !it.endsWith(".") && it.length <= 55 && it.any(Char::isLetter) && !Regex("""\d{6}""").containsMatchIn(it)
            }
        } ?: UNKNOWN
        if (service == UNKNOWN) service = MoneyText.senderService(senderName) ?: UNKNOWN
        val cancelled = cancellation.containsMatchIn(text)
        val matches = mutableListOf<Subscription>()
        for ((kind, pattern) in markers) {
            if (cancelled && kind in setOf(Milestone.RENEW, Milestone.BILL)) continue
            for (m in pattern.findAll(text).take(6)) {
                val date = parse(m.groupValues[2], observed) ?: continue
                if (date.year !in 2000..2199) continue
                val before = text.substring(maxOf(0, m.range.first - 70), m.range.first).lowercase()
                if (Regex("""(?:do not|does not|won't|not|never|offer|discount|coupon|card|link|code|warranty|password|license|invitation|sale|promotion|deal|certificate)\s+$""").containsMatchIn(before)) continue
                if (kind == Milestone.RENEW && m.groupValues[1].equals("renew", true) &&
                    !Regex("""\b(?:will|scheduled to|set to|due to|going to)(?: automatically)?\s+$""").containsMatchIn(before)) continue
                val trial = kind == Milestone.END && !m.value.startsWith("access",true) &&
                    Regex("""\btrial (?:will |is |period |has )*$""").containsMatchIn(before)
                matches += Subscription(service, date.toString(), if (trial) Milestone.TRIAL else kind, source)
            }
        }
        val price = MoneyText.price(text)
        val cancelledNow = MoneyText.confirmsCancellation(text)
        val charged = MoneyText.reportsCharge(text)
        if (matches.isEmpty() && service != UNKNOWN && (activeNotice.containsMatchIn(text) || cancelledNow || (charged && price != null)))
            matches += Subscription(service, "", Milestone.END, source)
        val cycle = MoneyText.cycle(text)
        return matches.distinctBy { it.date to it.kind }.take(5).map {
            it.copy(price = price?.cents, currency = price?.currency.orEmpty(), cycle = cycle, wasPrice = price?.was,
                seen = observed?.toString().orEmpty(), sender = sender, charged = charged, cancelNotice = cancelledNow,
                quote = MoneyText.quote(text, price?.at))
        }
    }
}

