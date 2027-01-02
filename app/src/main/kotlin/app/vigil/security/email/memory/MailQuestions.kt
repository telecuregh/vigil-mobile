package app.vigil.security.email.memory

import java.time.DayOfWeek
import java.time.LocalDate
import java.time.ZoneId
import java.time.temporal.TemporalAdjusters
import java.util.Locale

/**
 * What the person wants to know from their mail, read from their own words. [sure]: they named their mail. Otherwise the
 * words only sound like something mail would know ("when is my flight"), and it is answered from mail only when something fits.
 */
data class MailQuestion(val words: String, val kind: Kind, val since: Long = 0, val until: Long = Long.MAX_VALUE, val unread: Boolean = false, val account: String = "", val sure: Boolean = true) {
    enum class Kind { ASK, SUMMARY, REPLIES, COUNT, COMPARE, REQUESTS }
}

/** Pure Kotlin, English and Spanish, unit-tested. */
object MailQuestions {
    private const val MAIL = "(?:e-?mails?|mails?|inbox(?:es)?|mailbox(?:es)?|correos?|bandejas? de entrada)"
    private val HAS_MAIL = Regex("(?i)\\b$MAIL\\b|\\be-?mailed\\b")
    private val MINE = Regex("(?i)\\b(?:my|i|i've|me|we|our|mi|mis|me|tengo|inbox(?:es)?|mailbox(?:es)?|all|any|unread|latest|new|last|today|yesterday|from)\\b")
    private val ASKING = Regex("(?i)^(?:what|when|where|who|whose|which|how (?:much|many|long|did)|did|do|does|has|have|had|is|are|was|were|any|find|search|look|tell|show|give|get|check|go|read|list|summari[sz]e|sum|catch me up|brief|qu[eé]|cu[aá]ndo|d[oó]nde|qui[eé]n|cu[aá]l|cu[aá]nt[oa]s?|busca|encuentra|resume|res[uú]meme|dime|hay|tengo)\\b")
    /** About mail in general or the one on the screen, or something to do to mail: others answer those. */
    private val OTHER = Regex("(?i)\\b(?:this|that|este|ese) $MAIL\\b|\\b(?:how (?:do|does|can|to|should)|what is (?:an? )?(?:e-?mail|phishing|spoof)|is it safe|scanner|protection|connect|disconnect|app password|sign ?in|log ?in|conecta)\\b")
    private val DO = Regex("(?i)\\b(?:delete|trash|archive|unsubscribe|forward|reply to|respond to|send|draft|compose|write|move|mark|label|clean|empty|open|borra|elimina|archiva|reenv[ií]a|env[ií]a|escribe|abre)\\b")
    private val PERSONAL = Regex("(?i)\\b(?:my|mi|mis|our|the)\\b.*\\b(?:flights?|boarding|itinerary|reservations?|bookings?|hotel|check-?in|orders?|packages?|parcel|deliver(?:y|ies)|shipment|tracking number|receipts?|invoices?|bills?|statements?|appointments?|interviews?|tickets?|refunds?|renewals?|confirmation (?:number|code)|applications?|job offer|vuelo|reserva|pedido|paquete|entrega|factura|recibo|cita|entrevista|reembolso)\\b")
    private val PERSONAL_ASK = Regex("(?i)^(?:when|where|what(?:'s| is| was| time| are)?|which|how much|did|has|have|is|are|find|show|cu[aá]ndo|d[oó]nde|cu[aá]nto|busca)\\b")
    private val SUMMARY = Regex("(?i)\\b(?:summari[sz]e|summary|sum up|catch me up|brief me|overview|digest|what(?:'s| is) (?:new|important|in)|anything (?:new|important|urgent)|go (?:through|thru|tru|over)|resume|res[uú]meme|resumen|qu[eé] hay de nuevo)\\b")
    private val REPLIES = Regex("(?i)\\b(?:need(?:s|ing)?|waiting (?:for|on)|require[sd]?|want(?:s)?|necesitan?|esperan?)\\b.*\\b(?:repl(?:y|ies)|respon[sd]\\w*|answers?|me|attention|respuesta|responder)\\b|\\b(?:should|do|must) i (?:need to )?(?:reply|respond|answer)\\b|\\bunanswered\\b|\\bhaven'?t (?:replied|answered|responded)\\b")
    private val COUNT = Regex("(?i)^(?:how many|cu[aá]nt[oa]s)\\b")
    private val UNREAD = Regex("(?i)\\bunread\\b|\\bnew $MAIL\\b|\\bsin leer\\b")
    private val LEAD = Regex("(?i)^(?:(?:hey|hi|ok|okay)[, ]+)?(?:(?:shield ?lark|vigil)[, ]+)?(?:please[, ]+)?(?:(?:can|could|will|would) you (?:please )?|i (?:want|need) you to |por favor[, ]+)?")

    fun parse(said: String, accounts: List<String>, today: LocalDate = LocalDate.now(), zone: ZoneId = ZoneId.systemDefault()): MailQuestion? {
        if (said.length > 400 || '\n' in said.trim()) return null
        val t = LEAD.replace(said.trim().replace('’', '\'').replace(Regex("\\s+"), " "), "").trimEnd('?', '.', '!', ' ')
        if (t.lowercase() in setOf("what are my emails asking me to do", "what are my new emails asking me to do",
                "explain my email requests", "which emails need action", "what do my emails want me to do",
                "do my email requests match my history", "how do i verify my email requests"))
            return MailQuestion("", MailQuestion.Kind.REQUESTS)
        val comparison = Regex("""(?i)^(?:compare|what changed (?:in|with)|show (?:me )?(?:the )?changes (?:in|from)|compara)\s+(?:my |the |mis )?(?:$MAIL)(?: from| de)?(?:\s+(.+))?$""").matchEntire(t)
        if (comparison != null && !DO.containsMatchIn(t)) {
            val text = comparison.groupValues[1].replace(Regex("""(?i)^(?:the )?same sender$"""),"")
            val box = accounts.firstOrNull { text.endsWith(" in $it",true) }.orEmpty()
            return MailQuestion(if (box.isEmpty()) text else text.dropLast(box.length+4),MailQuestion.Kind.COMPARE,account=box)
        }
        val bills = Regex("""(?i)^compare (?:my |the )?([\p{L} ]{0,50}?(?:bills?|invoices?|quotes?|payments?|appointments?|statements?))$""").matchEntire(t)
        if (bills != null) return MailQuestion(bills.groupValues[1].removeSuffix("s"),MailQuestion.Kind.COMPARE)
        if (t.length < 4 || OTHER.containsMatchIn(t) || !ASKING.containsMatchIn(t)) return null
        val account = account(t, accounts)
        val sure = (HAS_MAIL.containsMatchIn(t) && MINE.containsMatchIn(t)) || (account.isNotEmpty() && HAS_MAIL.containsMatchIn(t))
        // "find the email about X and delete it" is a task, not a question.
        if (DO.containsMatchIn(t) && !Regex("(?i)^(?:did|have|has|which|who|what)\\b").containsMatchIn(t)) return null
        if (!sure && !(PERSONAL.containsMatchIn(t) && PERSONAL_ASK.containsMatchIn(t))) return null
        val (since, until) = window(t, today, zone)
        val kind = when {
            !sure -> MailQuestion.Kind.ASK
            COUNT.containsMatchIn(t) -> MailQuestion.Kind.COUNT
            REPLIES.containsMatchIn(t) -> MailQuestion.Kind.REPLIES
            SUMMARY.containsMatchIn(t) && !Regex("(?i)\\b(?:about|regarding|sobre) (?!today|this)").containsMatchIn(t) -> MailQuestion.Kind.SUMMARY
            else -> MailQuestion.Kind.ASK
        }
        // "Check my email" names nothing to look for: the newest are listed instead.
        if (kind == MailQuestion.Kind.ASK && MailSearch(t).empty) return null
        return MailQuestion(t, kind, since, until, UNREAD.containsMatchIn(t), account, sure)
    }

    /** "in my yahoo", "on work@acme.com", "acme inbox": the one mailbox the words name. */
    private fun account(t: String, accounts: List<String>): String {
        val low = t.lowercase(Locale.ROOT)
        accounts.firstOrNull { it.lowercase() in low }?.let { return it }
        val place = Regex("\\b(?:in|on|to|from|at|en|de)? ?(?:my |the |mi )?([\\p{L}\\p{N}.-]{2,30}) (?:$MAIL|account|cuenta)\\b").findAll(low).map { it.groupValues[1] }.toSet() +
            Regex("\\b(?:in|on|en) (?:my |the |mi )?(gmail|yahoo|outlook|hotmail|icloud|aol)\\b").findAll(low).map { it.groupValues[1] }
        return accounts.filter { a -> val d = a.substringAfter('@').lowercase(); place.any { p -> d.startsWith("$p.") || a.substringBefore('@').equals(p, true) } }.singleOrNull().orEmpty()
    }

    private val MONTHS = listOf("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
    private val MONTH = Regex("(?i)\\b(?:in|during|from|since|last) (jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)(?: (20\\d\\d))?\\b")

    /** The time the words name, by when the email came in. "when is my flight next week" names no such time. */
    fun window(t: String, today: LocalDate, zone: ZoneId): Pair<Long, Long> {
        fun ms(d: LocalDate) = d.atStartOfDay(zone).toInstant().toEpochMilli()
        fun has(p: String) = Regex("(?i)\\b(?:$p)\\b").containsMatchIn(t)
        val monday = today.with(TemporalAdjusters.previousOrSame(DayOfWeek.MONDAY))
        MONTH.find(t)?.let { m ->
            val month = MONTHS.indexOf(m.groupValues[1].lowercase().take(3)) + 1
            val year = m.groupValues[2].toIntOrNull() ?: if (month > today.monthValue) today.year - 1 else today.year
            val first = LocalDate.of(year, month, 1)
            return ms(first) to if (Regex("(?i)\\bsince\\b").containsMatchIn(m.value)) Long.MAX_VALUE else ms(first.plusMonths(1))
        }
        return when {
            has("today|this morning|hoy") && !has("(?:arriv\\w+|due|deliver\\w*|leav\\w+) today") -> ms(today) to Long.MAX_VALUE
            has("yesterday|ayer") -> ms(today.minusDays(1)) to ms(today)
            has("this week|esta semana") -> ms(monday) to Long.MAX_VALUE
            has("last week|semana pasada") -> ms(monday.minusWeeks(1)) to ms(monday)
            has("this month|este mes") -> ms(today.withDayOfMonth(1)) to Long.MAX_VALUE
            has("last month|mes pasado") -> ms(today.withDayOfMonth(1).minusMonths(1)) to ms(today.withDayOfMonth(1))
            has("last few days|recent(?:ly)?|lately") -> ms(today.minusDays(7)) to Long.MAX_VALUE
            else -> 0L to Long.MAX_VALUE
        }
    }
}
