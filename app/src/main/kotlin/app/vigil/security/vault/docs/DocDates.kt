package app.vigil.security.vault.docs

import java.time.DateTimeException
import java.time.LocalDate
import java.time.YearMonth
import java.time.format.DateTimeFormatter
import java.util.Locale

/**
 * Reads the date a person typed, or one printed on a document. The month comes first, as in the United States, but a date that
 * could also be read the other way round (03/04/2027) is [Read.Unclear]: the person is asked, it is never picked for them.
 */
object DocDates {
    sealed interface Read {
        /** [wholeMonth]: only a month was given, as on a payment card. It counts until the last day of that month. */
        data class On(val date: LocalDate, val wholeMonth: Boolean = false) : Read
        /** Every way to read it, the US one first. */
        data class Unclear(val options: List<LocalDate>) : Read
        data object None : Read
    }
    class Found(val range: IntRange, val read: Read)

    private val MONTHS = listOf("jan|ene", "feb", "mar", "apr|abr", "may", "jun", "jul", "aug|ago", "sep|set", "oct", "nov", "dec|dic").withIndex()
        .flatMap { (i, names) -> names.split('|').map { it to i + 1 } }.toMap()
    private const val M = "(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?" +
        "|ene(?:ro)?|febrero|marzo|abr(?:il)?|mayo|junio|julio|ago(?:sto)?|sep(?:t)?iembre|set(?:iembre)?|octubre|noviembre|dic(?:iembre)?)"
    private const val FROM = "(?<![0-9])(?<![0-9][/.\\-])"
    private const val TO = "(?![0-9])(?![/.\\-][0-9])"
    private val YMD = Regex("$FROM((?:19|20|21)\\d\\d) ?([/.\\-]) ?(\\d{1,2}) ?\\2 ?(\\d{1,2})$TO")
    private val YM = Regex("$FROM((?:19|20|21)\\d\\d) ?[/\\-] ?(\\d{1,2})$TO")
    private val NUMBERS = Regex("$FROM(\\d{1,2}) ?([/.\\-]) ?(\\d{1,2}) ?\\2 ?((?:19|20|21)\\d\\d|\\d\\d)$TO")
    private val SPACED = Regex("$FROM(\\d{2}) (\\d{2}) ((?:19|20|21)\\d\\d)$TO")
    private val NAMED_US = Regex("(?i)(?<![a-z])$M\\.? ?(\\d{1,2})(?:st|nd|rd|th)?,? ?((?:19|20|21)\\d\\d)(?![0-9])")
    // "15 MAR 2031", "15 MAR/MARS 31" (two languages on one passport), "15 de marzo de 2031".
    private val NAMED_DAY = Regex("(?i)(?<![0-9])(\\d{1,2})(?:st|nd|rd|th|\\.)?[ \\-]?(?:de |of )?$M\\.?(?: ?/ ?[\\p{L}.]{3,10})?,?[ \\-]?(?:de )?((?:19|20|21)\\d\\d|\\d\\d)(?![0-9])")
    private val NAMED_MONTH = Regex("(?i)(?<![a-z0-9])$M\\.?,?[ \\-/]?(?:de )?((?:19|20|21)\\d\\d)(?![0-9])")
    private val MONTH_YEAR = Regex("$FROM(\\d{1,2}) ?[/\\-] ?((?:20|21)\\d\\d|\\d\\d)$TO")
    private val PACKED = Regex("$FROM(\\d{8})$TO")

    private val SHOWN = DateTimeFormatter.ofPattern("MMMM d, yyyy", Locale.US)
    private val SHOWN_MONTH = DateTimeFormatter.ofPattern("MMMM yyyy", Locale.US)
    fun show(date: LocalDate): String = date.format(SHOWN)
    fun show(on: Read.On): String = if (on.wholeMonth) YearMonth.from(on.date).format(SHOWN_MONTH) else show(on.date)
    /** The one form Vigil saves. Older versions show it as it is, and nobody can read it two ways. */
    fun store(date: LocalDate): String = date.toString()

    private fun day(y: Int, m: Int, d: Int): LocalDate? = try { LocalDate.of(y, m, d) } catch (_: DateTimeException) { null }
    private fun monthEnd(y: Int, m: Int): Read = if (m in 1..12) Read.On(YearMonth.of(y, m).atEndOfMonth(), wholeMonth = true) else Read.None
    private fun year(s: String) = s.toInt().let { if (s.length == 2) 2000 + it else it }
    private fun month(s: String) = MONTHS[s.lowercase().take(3)] ?: 0

    private fun numbers(a: Int, b: Int, y: Int, dayFirst: Boolean?): Read {
        val us = day(y, a, b); val other = day(y, b, a)
        return when {
            us == null && other == null -> Read.None
            us == null -> Read.On(other!!)
            other == null || us == other -> Read.On(us)
            dayFirst == null -> Read.Unclear(listOf(us, other))
            else -> Read.On(if (dayFirst) other else us)
        }
    }

    /**
     * All dates in [text], in order. [dayFirst] is set only when something else on the same document shows how it writes dates.
     * [months]: whether "03/27" may be a month and a year; in running text it is more often something else.
     */
    fun find(text: String, dayFirst: Boolean? = null, months: Boolean = false): List<Found> {
        val out = ArrayList<Found>()
        fun take(rx: Regex, read: (MatchResult) -> Read) {
            for (m in rx.findAll(text)) {
                if (out.any { it.range.first <= m.range.last && m.range.first <= it.range.last }) continue
                val r = read(m); if (r != Read.None) out += Found(m.range, r)
            }
        }
        fun on(d: LocalDate?): Read = d?.let { Read.On(it) } ?: Read.None
        take(YMD) { val (y, _, m, d) = it.destructured; on(day(y.toInt(), m.toInt(), d.toInt())) }
        take(NUMBERS) { val (a, _, b, y) = it.destructured; numbers(a.toInt(), b.toInt(), year(y), dayFirst) }
        take(NAMED_US) { val (m, d, y) = it.destructured; on(day(y.toInt(), month(m), d.toInt())) }
        take(NAMED_DAY) { val (d, m, y) = it.destructured; on(day(year(y), month(m), d.toInt())) }
        take(NAMED_MONTH) { val (m, y) = it.destructured; monthEnd(y.toInt(), month(m)) }
        take(SPACED) { val (a, b, y) = it.destructured; numbers(a.toInt(), b.toInt(), y.toInt(), dayFirst) }
        if (months) {
            take(YM) { val (y, m) = it.destructured; monthEnd(y.toInt(), m.toInt()) }
            take(MONTH_YEAR) { val (m, y) = it.destructured; monthEnd(year(y), m.toInt()) }
        }
        return out.sortedBy { it.range.first }
    }

    /** What a person typed into a date field. Two different dates in one field are as unclear as one that reads two ways. */
    fun read(text: String): Read {
        val t = text.trim()
        if (t.isEmpty() || t.length > 200) return Read.None
        PACKED.matchEntire(t)?.let { return packed(t) }
        val found = find(t, months = true).map { it.read }.distinct()
        return when {
            found.isEmpty() -> Read.None
            found.size == 1 -> found[0]
            else -> Read.Unclear(found.flatMap { if (it is Read.On) listOf(it.date) else (it as Read.Unclear).options }.distinct().take(4))
        }
    }

    /** Eight digits without anything between them: 20310315 or 03152031. */
    private fun packed(t: String): Read {
        val iso = if (t.startsWith("19") || t.startsWith("20")) day(t.take(4).toInt(), t.substring(4, 6).toInt(), t.substring(6).toInt()) else null
        val y = t.substring(4).toInt()
        val typed = if (y in 1900..2199) numbers(t.take(2).toInt(), t.substring(2, 4).toInt(), y, null) else Read.None
        return when {
            iso == null -> typed
            typed == Read.None -> Read.On(iso)
            else -> Read.Unclear((listOf(iso) + if (typed is Read.On) listOf(typed.date) else (typed as Read.Unclear).options).distinct())
        }
    }

    /** The expiry of a payment card: a month and a year, also when typed as 0327. */
    fun readCard(text: String): Read {
        val p = app.vigil.security.autofill.CardExpiry.parse(text)
        return if (p != null) monthEnd(p.second, p.first) else read(text)
    }

    /**
     * What a form saves: a date the person changed and that can be read only one way gets the one clear form. Anything else, and
     * whatever they did not touch, stays exactly as it was.
     */
    fun saved(typed: String, before: String?): String {
        if (typed == before) return typed
        val r = read(typed)
        return if (r is Read.On) store(r.date) else typed.trim()
    }
}
