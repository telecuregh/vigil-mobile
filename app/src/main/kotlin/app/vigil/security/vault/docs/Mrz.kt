package app.vigil.security.vault.docs

import java.time.DateTimeException
import java.time.LocalDate

/**
 * The lines of letters, numbers and "<" at the bottom of a passport or on the back of an ID card (ICAO Doc 9303, parts 4 to 7).
 * They carry check digits, so a number or a date that was misread shows. Only what its check digit confirms is returned; the
 * name has none. One known gap: the check digit counts G and 6 the same, so that mix-up goes unnoticed.
 */
object Mrz {
    enum class Format(val length: Int) { TD1(30), TD2(36), TD3(44), VISA_A(44), VISA_B(36) }

    data class Result(
        val format: Format, val type: String, val issuer: String, val nationality: String,
        val number: String?, val birth: LocalDate?, val expiry: LocalDate?,
        val surname: String, val given: String,
        /** The digit over the whole document is right too. Always false for a visa, which has none. */
        val whole: Boolean,
    ) {
        val confirmed get() = listOfNotNull(number, birth, expiry).size
        val isPassport get() = type.startsWith("P") && format == Format.TD3
    }

    // ---- Check digits ------------------------------------------------------------------------------------------------------

    private fun value(c: Char) = when (c) { in '0'..'9' -> c - '0'; in 'A'..'Z' -> c - 'A' + 10; else -> 0 }
    fun check(s: String): Int = s.withIndex().sumOf { (i, c) -> value(c) * (when (i % 3) { 0 -> 7; 1 -> 3; else -> 1 }) } % 10
    private fun ok(field: String, digit: Char, emptyAllowed: Boolean = false) =
        if (digit == '<') emptyAllowed && field.all { it == '<' } else digit.isDigit() && check(field) == digit - '0'

    private fun digit(c: Char) = when (c) { 'O', 'Q', 'D' -> '0'; 'I', 'L' -> '1'; 'Z' -> '2'; 'S' -> '5'; 'G' -> '6'; 'B' -> '8'; else -> c }
    private fun letter(c: Char) = when (c) { '0' -> 'O'; '1' -> 'I'; '2' -> 'Z'; '5' -> 'S'; '6' -> 'G'; '8' -> 'B'; else -> c }
    private val TWINS = mapOf('0' to "OQD", 'O' to "0", 'Q' to "0", 'D' to "0", '1' to "I", 'I' to "1", 'L' to "1", '2' to "Z", 'Z' to "2", '5' to "S", 'S' to "5", '8' to "B", 'B' to "8", '6' to "G", 'G' to "6")

    /**
     * [field] as read if its check digit agrees, else the one reading with one or two look-alikes swapped that does. When several
     * do, there is no telling which is printed, so null.
     */
    private fun number(field: String, digit: Char): String? {
        if (field.all { it == '<' }) return null
        if (ok(field, digit)) return field
        val once = field.indices.flatMap { i -> TWINS[field[i]].orEmpty().map { field.replaceRange(i, i + 1, it.toString()) } }.distinct()
        val fits = once.filter { ok(it, digit) }.ifEmpty {
            once.flatMap { o -> o.indices.filter { o[it] == field[it] }.flatMap { i -> TWINS[o[i]].orEmpty().map { o.replaceRange(i, i + 1, it.toString()) } } }.distinct().filter { ok(it, digit) }
        }
        return fits.singleOrNull()
    }

    private fun date(field: String, digit: Char, today: LocalDate, past: Boolean): LocalDate? {
        if (!field.all { it.isDigit() } || !ok(field, digit)) return null
        val yy = field.take(2).toInt(); val m = field.substring(2, 4).toInt(); val d = field.substring(4).toInt()
        val at = try { LocalDate.of(2000 + yy, m, d) } catch (_: DateTimeException) { return null }
        // Only two digits of the year are printed. Nobody is born in the future, and no document runs for fifty years.
        return if (at > (if (past) today else today.plusYears(50))) try { LocalDate.of(1900 + yy, m, d) } catch (_: DateTimeException) { null } else at
    }

    // ---- Finding the lines -------------------------------------------------------------------------------------------------

    internal fun clean(line: String): String = buildString {
        for (c in line.uppercase()) when (c) {
            '«', '≪', '《' -> append("<<")
            '<', '‹', '〈', '≤', '＜', '⟨', '˂' -> append('<')
            in 'A'..'Z', in '0'..'9' -> append(c)
        }
    }

    /** [line] at the length it must have. A text reader drops or adds "<" in a row of them, so that is where it is mended. */
    private fun fits(line: String, n: Int, slack: Int): List<String> {
        val off = n - line.length
        if (off == 0) return listOf(line)
        if (kotlin.math.abs(off) > slack) return emptyList()
        val runs = Regex("<+").findAll(line).map { it.range }.toList()
        return if (off > 0) (runs.map { r -> line.substring(0, r.first) + "<".repeat(off) + line.substring(r.first) } + line.padEnd(n, '<')).distinct()
        else runs.filter { it.last - it.first + 1 > -off }.map { r -> line.removeRange(r.first, r.first - off) }
    }

    private fun names(field: String): Pair<String, String> {
        val at = field.indexOf("<<")
        fun words(s: String) = s.map(::letter).joinToString("").split('<').filter { it.isNotEmpty() }
            // Rows of "<" are sometimes read as rows of one letter.
            .filterNot { it.length >= 3 && it.all { c -> c == it[0] } }
            .joinToString(" ") { it.lowercase().replaceFirstChar(Char::uppercase) }
        return if (at < 0) words(field) to "" else words(field.substring(0, at)) to words(field.substring(at))
    }

    private fun String.fix(range: IntRange, by: (Char) -> Char) = replaceRange(range, substring(range).map(by).joinToString(""))

    /** TD2, TD3 and visas: everything with a check digit is in the second line. */
    private fun twoLines(f: Format, first: String?, second: String, today: LocalDate): Result {
        val l = second.fix(9..9, ::digit).fix(10..12, ::letter).fix(13..19, ::digit).fix(21..27, ::digit)
        var number = number(l.substring(0, 9), l[9])
        val birth = date(l.substring(13, 19), l[19], today, past = true); val expiry = date(l.substring(21, 27), l[27], today, past = false)
        val last = f.length - 1
        if (f == Format.TD2 && l[9] == '<') number = long(l.substring(0, 9), l.substring(28, last)) ?: number
        val body = l.substring(0, 10).let { if (number != null && number!!.length == 9) number + it[9] else it } + l.substring(13, 20) + l.substring(21, last)
        val whole = (f == Format.TD2 || f == Format.TD3) && ok(body, digit(l[last]))
        val (surname, given) = first?.let { names(it.substring(5)) } ?: ("" to "")
        return Result(f, first?.take(2)?.trim('<').orEmpty(), first?.substring(2, 5)?.map(::letter)?.joinToString("")?.trim('<').orEmpty(), l.substring(10, 13).trim('<'),
            number?.trim('<'), birth, expiry, surname, given, whole)
    }

    private fun threeLines(first: String, second: String, third: String?, today: LocalDate): Result {
        val a = first.fix(2..4, ::letter).fix(14..14, ::digit)
        val b = second.fix(0..6, ::digit).fix(8..14, ::digit).fix(15..17, ::letter).fix(29..29, ::digit)
        var number = number(a.substring(5, 14), a[14])
        if (a[14] == '<') number = long(a.substring(5, 14), a.substring(15)) ?: number
        val fixed = if (number != null && number.length == 9) a.replaceRange(5, 14, number) else a
        val whole = ok(fixed.substring(5) + b.substring(0, 7) + b.substring(8, 15) + b.substring(18, 29), b[29])
        val (surname, given) = third?.let { names(it) } ?: ("" to "")
        return Result(Format.TD1, a.take(2).trim('<'), a.substring(2, 5).trim('<'), b.substring(15, 18).trim('<'), number?.trim('<'),
            date(b.substring(0, 6), b[6], today, past = true), date(b.substring(8, 14), b[14], today, past = false), surname, given, whole)
    }

    /** A number of more than nine characters goes on in the free field, and its check digit comes after it. */
    private fun long(start: String, rest: String): String? {
        val more = rest.substringBefore('<')
        if (more.length < 2) return null
        val all = start + more.dropLast(1)
        return all.takeIf { ok(it, digit(more.last())) }
    }

    /** Looks through the lines read from a page. Null unless at least two of number, birth date and expiry date are confirmed. */
    fun read(lines: List<String>, today: LocalDate): Result? {
        val rows = lines.map(::clean).filter { it.length in 22..60 && (it.count { c -> c == '<' } >= 2 || it.count(Char::isDigit) >= 8) }.take(40)
        val found = ArrayList<Result>()
        for ((i, row) in rows.withIndex()) {
            val before = rows.getOrNull(i - 1); val after = rows.getOrNull(i + 1)
            for (f in Format.entries) {
                val slack = if (f == Format.TD1) 4 else 6
                for (data in fits(row, f.length, slack)) {
                    if (f == Format.TD1) {
                        val top = before?.takeIf { it[0] in "ACI1" }?.let { fits(it, 30, slack) }.orEmpty()
                        val name = after?.takeIf { it.count(Char::isDigit) <= 3 }?.let { (it.take(30)).padEnd(30, '<') }
                        for (t in top) found += threeLines(if (t[0] == '1') "I" + t.drop(1) else t, data, name, today)
                    } else {
                        val visa = f == Format.VISA_A || f == Format.VISA_B
                        val top = before?.takeIf { it.count(Char::isDigit) <= 4 && (it[0] == 'V') == visa && (it[0] in if (f == Format.TD3) "P" else "ACIPV") }?.take(f.length)?.padEnd(f.length, '<')
                        if (top == null && visa) continue
                        found += twoLines(f, top, data, today)
                    }
                }
            }
        }
        return found.filter { it.confirmed >= 2 }.maxWithOrNull(compareBy({ it.whole }, { it.confirmed }, { it.type.isNotEmpty() }, { it.surname.isNotEmpty() }))
    }
}
