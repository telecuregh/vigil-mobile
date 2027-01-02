package app.vigil.security.screening

import android.content.Context
import app.vigil.security.core.Severity
import java.time.LocalDate
import java.time.ZoneOffset

/** The reported alias is evidence, never a caller's name or a verified business listing. */
data class CallerWarning(val issued: LocalDate, val alias: String, val slug: String) {
    val source get() = "https://www.fca.org.uk/news/warnings/$slug"
    val reason get() = "FCA impersonation warning · $alias · $issued"
    fun active(day: LocalDate) = !day.isBefore(issued) && day.isBefore(issued.plusDays(180))
}

internal object CallerWarnings {
    @Volatile private var index: Map<String, CallerWarning>? = null
    private val number = Regex("""\+[1-9]\d{7,14}""")
    private val slug = Regex("[a-z0-9-]{1,180}")

    fun parse(rows: Sequence<String>): Map<String, CallerWarning> = rows.filterNot { it.isBlank() || it.startsWith("#") }
        .associate { line ->
            val (n, date, alias, path) = line.split('\t')
            require(number.matches(n) && slug.matches(path) && alias.isNotBlank())
            n to CallerWarning(LocalDate.parse(date), alias, path)
        }

    fun match(ctx: Context, normalized: String): CallerWarning? {
        if (!number.matches(normalized)) return null
        val records = index ?: synchronized(this) {
            index ?: runCatching {
                ctx.assets.open("fca_clone_warnings.tsv").bufferedReader().useLines { parse(it) }
            }.getOrDefault(emptyMap()).also { index = it }
        }
        return records[normalized]?.takeIf { it.active(LocalDate.now(ZoneOffset.UTC)) }
    }

    fun apply(v: NumberVerdict, alert: CallerWarning): NumberVerdict = v.copy(
        severity = maxOf(v.severity, Severity.HIGH), score = maxOf(v.score, 0.60f), warning = alert,
        reasons = listOf(alert.reason) + v.reasons.filterNot { it == "Unknown number, no local red flags" }
    )
}
