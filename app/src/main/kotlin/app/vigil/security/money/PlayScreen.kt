package app.vigil.security.money

import app.vigil.security.ai.Milestone
import app.vigil.security.ai.Subscription
import java.time.LocalDate
import java.util.Locale

/** Reads the words of Google Play's own subscriptions page, which the owner opened. English only. */
object PlayScreen {
    private val DATE_LINE = Regex("""(?i)\b(renews|expires|ends|trial ends|next payment)(?: on)?:? ([A-Z][a-z]{2,8}) (\d{1,2})(?:, (\d{4}))?""")
    private val MONTHS = listOf("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")

    fun parse(lines: List<String>, today: LocalDate): List<Subscription> {
        if (lines.none { it.trim().equals("Subscriptions", true) }) return emptyList()
        val all = lines.map { it.trim() }.filter { it.isNotEmpty() }
        val out = ArrayList<Subscription>()
        for (i in all.indices) {
            val m = DATE_LINE.find(all[i]) ?: continue
            // A row is the name, then price and date. Look back a few lines for both.
            var name = ""; var price: Price? = MoneyText.price(all[i]); var cycle = MoneyText.cycle(all[i])
            for (j in i - 1 downTo maxOf(0, i - 3)) {
                val l = all[j]
                if (DATE_LINE.containsMatchIn(l)) break
                val p = MoneyText.price(l)
                if (p != null) { price = price ?: p; if (cycle == Cycle.UNKNOWN) cycle = MoneyText.cycle(l) }
                else { name = l; break }
            }
            if (name.length !in 2..60 || name.equals("Subscriptions", true) || name.equals("Active", true)) continue
            val month = MONTHS.indexOf(m.groupValues[2].take(3).lowercase(Locale.ROOT)) + 1
            if (month == 0) continue
            val year = m.groupValues[4].toIntOrNull()
            var date = runCatching { LocalDate.of(year ?: today.year, month, m.groupValues[3].toInt()) }.getOrNull() ?: continue
            if (year == null && date < today) date = date.plusYears(1)
            val kind = when (m.groupValues[1].lowercase(Locale.ROOT)) { "renews" -> Milestone.RENEW; "next payment" -> Milestone.BILL; "trial ends" -> Milestone.TRIAL; else -> Milestone.END }
            out += Subscription(name, date.toString(), kind, "Google Play screen", price = price?.cents, currency = price?.currency.orEmpty(),
                cycle = cycle, seen = today.toString(), quote = "Google Play: $name, ${all[i]}".take(160))
        }
        return out.distinctBy { it.service to it.date }
    }
}
