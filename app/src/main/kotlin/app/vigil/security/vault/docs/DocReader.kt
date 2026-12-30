package app.vigil.security.vault.docs

import java.time.LocalDate

/** One line of print and where it stands on the page, from 0 to 1. */
data class PrintLine(val text: String, val left: Float, val top: Float, val right: Float, val bottom: Float)

/**
 * Finds the fields of a document in what the phone's text reader saw. These are suggestions: each is shown with where it came
 * from, and goes into the form only when the person taps it.
 */
object DocReader {
    enum class Source { /** A machine-readable line or barcode, and its check agrees. */ CHECKED, CODE, PRINT }
    /** [value] goes into the form, [shown] is what the person sees. [asks]: the date can be read two ways, each is offered. */
    data class Suggestion(val field: String, val value: String, val shown: String, val source: Source, val asks: Boolean = false)
    class Reading(val suggestions: List<Suggestion>, val kind: DocKind?, /** An expiry in the past, read for sure. */ val expired: Boolean)

    private val EXPIRES = Regex("(?i)(?<![a-z])(?:exp(?:ir(?:es|y|ation|ed))?(?![a-z])|valid (?:until|thru|through|to)(?![a-z])|good thru|fecha de (?:vencimiento|caducidad|expiraci[oó]n)|vence(?![a-z])|v[aá]lid[oa] hasta|caduca|end date|termination date|coverage ends?)")
    private val NUMBER = listOf(
        "(?i)(?:member|subscriber|enrollee) ?(?:id|identification)? ?(?:no\\.?|number|#)?", "(?i)policy ?(?:no\\.?|number|#|id)", "(?i)passport ?(?:no\\.?|number|#)",
        "(?i)(?:4d )?\\b(?:DLN?|LIC(?:ENSE)?|LICENCIA) ?(?:no\\.?|number|#)?", "(?i)(?:document|card|id) ?(?:no\\.?|number|#)").map { Regex("$it(?![a-z])[ :#.]*([A-Z]{0,3} ?[0-9][A-Z0-9 \\-]{4,20})") }
    private val NAME = Regex("(?i)\\b(?:member|subscriber|insured|patient)(?: name)?[ :]+([\\p{L}][\\p{L}.' \\-]{3,40})$")

    /** Pieces of one printed line that the text reader returned apart, put together again from left to right. */
    fun rows(lines: List<PrintLine>): List<String> {
        val out = ArrayList<MutableList<PrintLine>>()
        for (l in lines.sortedBy { it.top + it.bottom }) {
            val mid = (l.top + l.bottom) / 2
            val row = out.lastOrNull()?.takeIf { r -> val f = r[0]; val h = minOf(f.bottom - f.top, l.bottom - l.top); kotlin.math.abs((f.top + f.bottom) / 2 - mid) < h * 0.5f && r.none { it.left < l.right - 0.01f && l.left < it.right - 0.01f } }
            if (row != null) row += l else out += mutableListOf(l)
        }
        return out.map { r -> r.sortedBy { it.left }.joinToString(" ") { it.text.trim() } }
    }

    /** [codes]: the text of barcodes on the page. */
    fun read(pages: List<List<PrintLine>>, codes: List<String>, today: LocalDate): Reading {
        val rows = pages.map(::rows); val all = rows.flatten()
        val text = all.joinToString("\n")
        val out = ArrayList<Suggestion>()
        fun add(field: String, value: String?, source: Source, shown: String = value.orEmpty(), asks: Boolean = false) {
            val v = value?.trim().orEmpty()
            if (v.isNotEmpty() && out.none { it.field == field && it.value.equals(v, true) }) out += Suggestion(field, v, shown.trim(), source, asks)
        }
        fun date(field: String, d: LocalDate?, source: Source) { if (d != null) add(field, DocDates.store(d), source, DocDates.show(d)) }

        // In a scan of several pages the lines stay with their page; a card's back may hold them and its front the rest.
        val mrz = pages.firstNotNullOfOrNull { p -> Mrz.read(p.map { it.text }, today) } ?: rows.firstNotNullOfOrNull { Mrz.read(it, today) }
        mrz?.let { m ->
            date(DocItems.EXPIRY, m.expiry, Source.CHECKED); add("id_number", m.number, Source.CHECKED); date("dob", m.birth, Source.CHECKED)
            add("full_name", listOf(m.given, m.surname).filter { it.isNotEmpty() }.joinToString(" "), Source.CODE); add("issuer", m.issuer, Source.CODE)
        }
        val code = codes.firstNotNullOfOrNull(LicenseCode::read)
        code?.let { c ->
            date(DocItems.EXPIRY, c.expiry, Source.CODE); add("id_number", c.number, Source.CODE); date("dob", c.birth, Source.CODE)
            add("full_name", c.name, Source.CODE); add("address", c.address, Source.CODE); add("issuer", c.state, Source.CODE)
        }

        if (out.none { it.field == DocItems.EXPIRY }) for (r in expiry(all)) when (r) {
            is DocDates.Read.On -> add(DocItems.EXPIRY, DocDates.store(r.date), Source.PRINT, DocDates.show(r))
            is DocDates.Read.Unclear -> r.options.forEach { add(DocItems.EXPIRY, DocDates.store(it), Source.PRINT, DocDates.show(it), asks = true) }
            DocDates.Read.None -> Unit
        }
        if (out.none { it.field == "id_number" }) NUMBER.firstNotNullOfOrNull { rx -> all.firstNotNullOfOrNull { rx.find(it) } }?.let { add("id_number", it.groupValues[1].trim(' ', '-'), Source.PRINT) }
        if (out.none { it.field == "full_name" }) all.firstNotNullOfOrNull { NAME.find(it.trim()) }?.let { add("full_name", it.groupValues[1], Source.PRINT) }

        val kind = when {
            mrz?.isPassport == true -> DocKind.PASSPORT
            code != null -> if (code.isIdCard) DocKind.ID else DocKind.LICENSE
            mrz != null -> if (mrz.format == Mrz.Format.VISA_A || mrz.format == Mrz.Format.VISA_B) DocKind.OTHER else DocKind.ID
            else -> guess(text)
        }
        val dates = out.filter { it.field == DocItems.EXPIRY }
        return Reading(out, kind, dates.isNotEmpty() && dates.none { it.asks } && dates.all { LocalDate.parse(it.value) < today })
    }

    /** What stands after a word such as "Expires", in the same line or the next two. */
    private fun expiry(rows: List<String>): List<DocDates.Read> {
        // If some other date on the page can only be read one way, the page writes all its dates that way.
        val order = rows.asSequence().flatMap { Regex("(?<!\\d)(\\d{1,2})[/\\-.](\\d{1,2})[/\\-.](?:\\d{4}|\\d{2})(?!\\d)").findAll(it) }.mapNotNull { m ->
            val a = m.groupValues[1].toInt(); val b = m.groupValues[2].toInt()
            if (a in 13..31 && b in 1..12) true else if (b in 13..31 && a in 1..12) false else null }.distinct().toList().singleOrNull()
        val out = ArrayList<DocDates.Read>()
        for ((i, row) in rows.withIndex()) for (label in EXPIRES.findAll(row)) {
            val here = DocDates.find(row.substring(label.range.last + 1), order, months = true).firstOrNull()
            val hit = here ?: (1..2).firstNotNullOfOrNull { n -> rows.getOrNull(i + n)?.let { DocDates.find(it, order).lastOrNull() } }
            if (hit != null) out += hit.read
        }
        return out.distinct().take(3)
    }

    private fun guess(text: String): DocKind? = when {
        Regex("(?i)\\bpassport\\b|pasaporte").containsMatchIn(text) -> DocKind.PASSPORT
        Regex("(?i)driv(?:er|ing)\\S* +licen[sc]e|licencia de (?:conducir|manejar)").containsMatchIn(text) -> DocKind.LICENSE
        Regex("(?i)\\b(?:insurance|copay|deductible|medicare|medicaid|subscriber|rx ?bin|policy (?:no|number))\\b").containsMatchIn(text) -> DocKind.INSURANCE
        Regex("(?i)\\b(?:this agreement|agreement between|the parties|contract|lease|landlord|tenant)\\b").containsMatchIn(text) -> DocKind.CONTRACT
        Regex("(?i)\\b(?:identification card|identity card|permanent resident|c[eé]dula)\\b").containsMatchIn(text) -> DocKind.ID
        else -> null
    }
}
