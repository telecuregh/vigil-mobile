package app.vigil.security.i18n

import java.time.LocalDate
import java.time.LocalTime
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.time.format.TextStyle
import java.util.Locale

/**
 * Some of Vigil's text is written with English dates ("Dec 23, 3:05 PM", "December 22, 2026", "3:05 PM"). This writes
 * the same moment the way the chosen language does. Anything that is not exactly such a date is left alone.
 */
internal object EnglishDates {
    private val MONTHS = listOf("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
    private val FULL = listOf("january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december")
    private val DAYS = listOf("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
    private const val M = "(January|February|March|April|May|June|July|August|September|October|November|December|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    private const val T = "(\\d{1,2}):(\\d{2})[ \u202F]([AP]M)"
    private val DATE = Regex("(?:(Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), )?$M (\\d{1,2})(?:, (\\d{4}))?(?:(?:,| at) $T)?")
    private val TIME = Regex("$T(?:, $M (\\d{1,2}))?")

    fun localize(s: String, locale: Locale): String? {
        if (s.length > 42 || s.none { it.isDigit() }) return null
        DATE.matchEntire(s)?.let { m ->
            val g = m.groupValues
            val month = month(g[2]) ?: return null
            val day = g[3].toInt()
            val long = g[2].length > 3 && g[2] != "May"
            val date = day(month, day, g[4].toIntOrNull(), long, g[1], locale) ?: return null
            return if (g[5].isEmpty()) date else date + ", " + time(g[5], g[6], g[7], locale)
        }
        TIME.matchEntire(s)?.let { m ->
            val g = m.groupValues
            val time = time(g[1], g[2], g[3], locale)
            if (g[4].isEmpty()) return time
            return time + ", " + (day(month(g[4]) ?: return null, g[5].toInt(), null, false, "", locale) ?: return null)
        }
        return null
    }

    private fun month(name: String): Int? = name.lowercase(Locale.ROOT).let { n -> (MONTHS.indexOf(n).takeIf { it >= 0 } ?: FULL.indexOf(n)).takeIf { it >= 0 }?.plus(1) }

    private fun day(month: Int, day: Int, year: Int?, long: Boolean, weekday: String, locale: Locale): String? {
        val date = runCatching { LocalDate.of(year ?: 2024, month, day) }.getOrNull() ?: return null
        val body = if (year != null) DateTimeFormatter.ofLocalizedDate(if (long) FormatStyle.LONG else FormatStyle.MEDIUM).withLocale(locale).format(date) else {
            val name = date.month.getDisplayName(if (long || weekday.isNotEmpty()) TextStyle.FULL else TextStyle.SHORT, locale)
            if (locale.language == "en") "$name $day" else if (locale.language == "es" && (long || weekday.isNotEmpty())) "$day de $name" else "$day $name"
        }
        if (weekday.isEmpty()) return body
        val d = java.time.DayOfWeek.of(DAYS.indexOf(weekday.lowercase(Locale.ROOT)) + 1).getDisplayName(TextStyle.FULL, locale)
        return "$d, $body"
    }

    private fun time(h: String, m: String, half: String, locale: Locale): String {
        val hour = h.toInt() % 12 + if (half == "PM") 12 else 0
        return DateTimeFormatter.ofLocalizedTime(FormatStyle.SHORT).withLocale(locale).format(LocalTime.of(hour.coerceIn(0, 23), m.toInt().coerceIn(0, 59)))
    }
}
