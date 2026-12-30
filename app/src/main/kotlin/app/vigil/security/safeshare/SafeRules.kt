package app.vigil.security.safeshare

import kotlin.math.max

/** One word as the text reader saw it, in pixels. [line] counts the reader's own lines, in its reading order. */
data class SafeWord(val text: String, val area: Area, val line: Int)

/** A QR code or barcode, with what it holds. [product]: only the number of an article in a store. */
data class CodeSpot(val text: String, val product: Boolean, val area: Area)

enum class PrivateKind(val title: String) {
    CARD("Card number"), CARD_DETAIL("Card date or security code"), TAX("Social Security or tax number"), BANK("Bank account or routing number"),
    PASSPORT("Passport number"), LICENSE("Driver's license number"), ID_LINES("Code lines of a passport or ID"), ID("ID or member number"),
    SECRET("Password or one-time code"), KEY("Secret key or recovery phrase"), BIRTH("Date of birth"), EMAIL("Email address"), PHONE("Phone number"),
    ADDRESS("Address"), PLACE("Map position"), NAME("Name"), BOOKING("Booking code"), VEHICLE("Vehicle number (VIN)"), CODE("QR code or barcode"),
    LAST_DIGITS("Last digits of a number"), BY_HAND("Box you drew"), LINE("Line you chose"),
}

/**
 * [sure]: its own check digits, its shape or a label next to it say what it is. [on]: covered unless the person says otherwise.
 * A finding that is not sure is on when a miss would cost more than one box too many, and off when it is usually harmless.
 */
data class Finding(val kind: PrivateKind, val text: String, val areas: List<Area>, val sure: Boolean, val on: Boolean = sure)

/**
 * Finds private details among the words read from a page. Pure Kotlin. The words are looked at twice: as rows across the page (a label left
 * of its value, a table) and in the reader's own order (columns, sideways text). Names without a label, faces and signatures are not found.
 */
object SafeRules {
    // ── The words as text, with the way back to the words ──

    private class Strip(val text: String, val who: IntArray)
    /** [words] have their frames set level (see [level]); the true frames are used only for the boxes. */
    private class Doc(val words: List<SafeWord>, val rows: List<List<Int>>, val byPlace: Boolean) {
        val strip = strip(rows)
        val text get() = strip.text
        private val rowOf = IntArray(words.size).also { a -> rows.forEachIndexed { r, w -> w.forEach { a[it] = r } } }

        fun strip(rows: List<List<Int>>): Strip {
            val sb = StringBuilder(); val who = ArrayList<Int>()
            rows.forEachIndexed { r, row ->
                if (r > 0) { sb.append('\n'); who += -1 }
                row.forEachIndexed { i, w ->
                    if (i > 0) { val a = words[row[i - 1]].area; val b = words[w].area
                        sb.append(if (b.left - a.right > 2.2f * max(a.height, b.height)) '\t' else ' '); who += -1 }
                    words[w].text.forEach { sb.append(it); who += w }
                }
            }
            return Strip(sb.toString(), who.toIntArray())
        }

        /** What stands under a label: in the next rows for a page, on the next line for the reader's order. */
        fun below(label: List<Int>): List<Strip> {
            val row = rowOf[label.first()]
            if (!byPlace) return listOfNotNull(rows.getOrNull(row + 1)?.let { strip(listOf(it)) })
            val at = label.map { words[it].area }.reduce(Area::plus); val h = at.height
            return (row + 1..minOf(row + 2, rows.lastIndex)).mapNotNull { r ->
                val from = rows[r].indexOfFirst { words[it].area.right > at.left - h && words[it].area.left < at.right + h }
                if (from < 0 || words[rows[r][from]].area.top - at.bottom !in -0.5f * h..2.2f * h) return@mapNotNull null
                val run = arrayListOf(rows[r][from])
                for (k in from + 1..rows[r].lastIndex) { val a = words[rows[r][k - 1]].area; val b = words[rows[r][k]].area; if (b.left - a.right > 2.2f * max(a.height, b.height)) break; run += rows[r][k] }
                strip(listOf(run))
            }
        }
    }

    /** A page held a little askew: its rows climb or fall across the page, and a label would meet the value of the row above. */
    private fun level(words: List<SafeWord>): List<SafeWord> {
        val slopes = words.groupBy { it.line }.values.mapNotNull { l -> val a = l.minBy { it.area.left }.area; val b = l.maxBy { it.area.left }.area
            if (b.midX - a.midX > 4 * max(a.height, b.height)) (b.midY - a.midY) / (b.midX - a.midX) else null }.sorted()
        val s = slopes.getOrNull(slopes.size / 2)?.takeIf { it in -0.2f..0.2f } ?: return words
        return words.map { w -> val d = s * w.area.midX; w.copy(area = w.area.copy(top = w.area.top - d, bottom = w.area.bottom - d)) }
    }

    private fun rows(words: List<SafeWord>): List<List<Int>> {
        val lines = words.indices.groupBy { words[it].line }.values.map { it to it.map { i -> words[i].area }.reduce(Area::plus) }.sortedBy { it.second.midY }
        val rows = ArrayList<MutableList<Pair<List<Int>, Area>>>()
        for (l in lines) rows.takeLast(4).lastOrNull { r -> r.any { SafeAreas.sameRow(it.second, l.second) } }?.add(l) ?: rows.add(mutableListOf(l))
        return rows.map { r -> r.flatMap { it.first }.sortedBy { words[it].area.left } }
    }

    // ── Digits as a camera reads them ──

    /** Letters that the reader puts where a digit stands. */
    private const val D = "[0-9OoQDlI|SBZ]"
    private fun digit(c: Char): Char? = when (c) { in '0'..'9' -> c; 'O', 'o', 'Q', 'D' -> '0'; 'l', 'I', '|' -> '1'; 'S' -> '5'; 'B' -> '8'; 'Z' -> '2'; else -> null }
    internal fun digits(s: String) = s.mapNotNull(::digit).joinToString("")
    /** Mostly real digits, so that a word like "SOLID" is not taken for a number. */
    private fun numeric(s: String): Boolean { val n = s.count { digit(it) != null }; return n > 0 && s.count(Char::isDigit) * 10 >= n * 6 }

    internal fun luhn(d: String): Boolean = d.isNotEmpty() && d.any { it != '0' } && d.reversed().mapIndexed { i, c -> val v = c - '0'; if (i % 2 == 0) v else (v * 2).let { if (it > 9) it - 9 else it } }.sum() % 10 == 0
    internal fun brand(d: String): Boolean {
        val n = d.length; val p2 = d.take(2).toInt(); val p3 = d.take(3).toInt(); val p4 = d.take(4).toInt()
        return when {
            d[0] == '4' -> n == 13 || n == 16 || n == 19
            p2 in 51..55 || p4 in 2221..2720 -> n == 16
            p2 == 34 || p2 == 37 -> n == 15
            p4 == 6011 || p3 in 644..649 || p2 == 65 || p2 == 62 || p2 == 81 || p2 == 60 -> n in 16..19
            p4 in 3528..3589 -> n in 16..19
            p3 in 300..305 || p2 == 36 || p2 == 38 || p2 == 39 -> n == 14
            p2 == 50 || p2 in 56..58 || p2 == 63 || p2 == 67 -> n in 16..19
            else -> false
        }
    }
    internal fun routing(d: String): Boolean = d.length == 9 && d.take(2).toInt().let { it in 1..12 || it in 21..32 || it in 61..72 || it == 80 } &&
        (3 * (d[0] - '0' + (d[3] - '0') + (d[6] - '0')) + 7 * (d[1] - '0' + (d[4] - '0') + (d[7] - '0')) + (d[2] - '0') + (d[5] - '0') + (d[8] - '0')) % 10 == 0
    /** A Social Security number the government can have given out, or an ITIN. */
    internal fun taxNumber(d: String): Boolean = d.length == 9 && d.substring(3, 5) != "00" && d.substring(5) != "0000" &&
        d.take(3).toInt().let { a -> if (a >= 900) d.substring(3, 5).toInt().let { it in 50..65 || it in 70..88 || it in 90..92 || it in 94..99 } else a != 0 && a != 666 }
    internal fun iban(s: String): Boolean {
        if (s.length !in 15..34 || !s[0].isLetter() || !s[1].isLetter()) return false
        val turned = s.drop(4) + s.take(4); var m = 0
        for (c in turned) { val v = if (c.isDigit()) c - '0' else c.uppercaseChar() - 'A' + 10; if (v !in 0..35) return false; m = (m * (if (v > 9) 100 else 10) + v) % 97 }
        return m == 1
    }
    internal fun vin(s: String): Boolean {
        if (s.length != 17 || s.count(Char::isDigit) < 4 || s.none(Char::isLetter)) return false
        val value = "0123456789.ABCDEFGH..JKLMN.P.R..STUVWXYZ"; val weight = intArrayOf(8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)
        val sum = s.indices.sumOf { i -> value.indexOf(s[i]).also { if (it < 0) return false } % 10 * weight[i] }
        return s[8] == if (sum % 11 == 10) 'X' else '0' + sum % 11
    }

    // ── Labels ──

    private fun re(s: String) = Regex(s, RegexOption.IGNORE_CASE)
    private val FILL = re("[\\s:#.=\\-–—]*(?:(?:no|num|number|nbr|nr|nro|n[uú]mero|is|es|id|n[°º])\\b[\\s:#.=\\-–—]*){0,2}")
    private const val END = "(?![\\p{L}\\p{N}])"
    private const val START = "(?<![\\p{L}\\p{N}])"

    private val CARD_WORD = re("\\b(?:card|visa|master ?card|amex|american express|discover|debit|credit|tarjeta|valid thru|exp(?:ires|iry)?)\\b")
    private val OTHER_NUMBER = re("\\b(?:tracking|imei|order|invoice|serial|reference|ref|sku|case|ticket|item)\\b")
    private val CARD_LABEL = re("\\b(?:card|tarjeta)(?: no\\b| number| num| #|:)")
    private val CVV = re("\\b(?:cvv2?|cvc2?|cid|csc|security code)\\b")
    private val EXPIRY = Regex("$START(?:0[1-9]|1[0-2])\\s?/\\s?(?:20)?[2-4]\\d$END")
    private val TAX_LABEL = re("\\b(?:ssn|s\\.s\\.n\\.?|social security|soc\\.? sec\\.?|itin|taxpayer id(?:entification)?|seguro social|(?:my |your |his |her )social(?= ?(?:is\\b|:|#|number)))\\b(?: (?:number|no|card|#))?|\\bss ?#")
    private val EIN_LABEL = re("\\b(?:ein|fein|employer id(?:entification)?|tax id)\\b")
    private val ROUTING_LABEL = re("\\b(?:routing|aba|rtn|transit|ruta)\\b")
    private val ACCOUNT_LABEL = re("\\b(?:account|acct|a/c|checking|savings|cuenta)\\b(?: (?:number|no|num))?\\b\\.?")
    private val PASSPORT_LABEL = re("\\b(?:passport|pasaporte|passeport)\\b(?: (?:card|book))?")
    private val LICENSE_LABEL = re("(?:\\b|(?<=\\d))(?:driver'?s?|driving|operator'?s?|drivers) ?(?:licen[sc]e|lic)\\b|\\bdln?\\b|\\blic(?:en[sc]e)?\\.? ?(?:no|number|#)|\\blicencia(?: de conducir)?\\b|\\b4d\\b(?: number| no\\b\\.?)?")
    private val LICENSE_PAGE = re("\\b(?:driver'?s? licen[sc]e|driving licen[sc]e|identification card|real id)\\b")
    private val ID_LABEL = re("\\b(?:national id|id(?:entity|entification)?(?: card)? ?(?:no|number|#)|member ?(?:id|no|number|#)|membership (?:no|number)|subscriber ?(?:id|no|number)|policy ?(?:id|no|number|#)|group ?(?:no|number|#)|medicare(?: number)?|medicaid(?: id| number)?|patient ?(?:id|no|number)|mrn|student ?(?:id|no|number)|employee ?(?:id|no|number)|a-?number|alien (?:registration|number)(?: number)?|uscis ?#?|social insurance|sin|nhs(?: number| no)?|national insurance|ni number|aadhaar|pan|curp|dni|c[eé]dula|p[oó]liza|n[uú]mero de (?:miembro|afiliado|identificaci[oó]n|paciente|extranjero)|nin|bvn|voter(?: id| card| identification)?|ghana ?card|document (?:no|number)|case number)\\b")
    /** The number US immigration gives a person. */
    private val ALIEN_LABEL = re("(?<![\\p{L}\\p{N}-])a ?#|\\balien (?:registration )?(?:number|no\\b\\.?|#)|\\buscis ?(?:number|no\\b\\.?|#)|\\bn[uú]mero de extranjero\\b")
    private val ALIEN = Regex("${START}A ?-?\\d{3}[- ]\\d{3}[- ]\\d{3}$END")
    private val ALIEN_SOLID = Regex("${START}A\\d{9}$END")
    private val BIRTH_LABEL = re("(?:\\b|(?<=\\d))(?:dob|d\\.o\\.b\\.?|date of birth|birth ?date|birth ?day|born|fecha de nacimiento|nacimiento|date de naissance)\\b\\.?(?: on)?|\\bnac(?:i[oó]|id[oa])(?= )(?: el\\b)?")
    private val PHONE_LABEL = re("\\b(?:phone|tel|telephone|mobile|cell|cellphone|whats ?app|fax|call|text|contact|momo|tel[eé]fono|celular|m[oó]vil)\\b\\.?")
    private val CODE_LABEL = re("\\b(?:one[- ]?time|verification|security|access|log ?in|sign[- ]?in|confirmation|auth(?:entication|orization)?|2fa|two[- ]factor|sms|reset|activation|unlock) (?:pass)?(?:code|pin|password)\\b|\\botp\\b|\\bpass ?code\\b|\\bpin\\b|\\bc[oó]digo(?: de (?:verificaci[oó]n|seguridad|acceso))?\\b|\\b(?:gate|door|alarm|entry) code\\b|(?<!zip |area |post |postal |country |promo |dress |error |discount |coupon |qr |bar |source |sort |color )\\bcode(?= ?(?:is|:))")
    private val CODE_FIRST = re("$START(\\d{4,8}|\\d{3}[ -]\\d{3}|[a-z]-\\d{4,8}) (?:is|es) (?:your|the|my|su|tu|mi|el|la)\\b[^\\n]{0,50}\\b(?:code|otp|pin|password|passcode|c[oó]digo|clave|contrase[nñ]a)\\b")
    private val PASSWORD = re("\\b(?:password|passwd|pwd|passphrase|contrase[nñ]a|clave|wi-?fi key|network key|pass(?= ?:))(?:[ \\t]+(is|es)\\b|[ \\t]*[:=])[ \\t:=]*(\\S{3,64})([ \\t]+\\S)?")
    private val PASSWORD_FIRST = re("(?<!\\S)(\\S{4,64}) (?:is|es) (?:my|our|mi|nuestra) (?:[\\p{L}-]{1,12} )?(?:password|passphrase|contrase[nñ]a|clave)(?![\\p{L}])")
    /** Between a value and a label that comes after it: "123456789 is my SSN", "123456789 (SSN)". */
    private const val IS_MY = "\\s?(?:(?i:\\b(?:is|es)\\s(?:(?:my|his|her|our|your|the|mi|su|tu|el|la)\\s)?(?:(?:new|full|bank|nuevo|nueva)\\s)?(?:n[uú]mero de(?:l| la| mi)?\\s)?)|\\(\\s?)$"
    /** What may follow such a label. "20000 is the account minimum" is no account number. */
    private val LABEL_ENDS = re("(?: ?(?:card |de conducir ?|bancaria ?)?(?:number|no\\b|#))?\\s*(?:[.,;:!?)\\n\\t]|$)")
    private val PASSWORD_ALONE = re("^[ \\t]*(?:[\\p{L}-]{1,12} )?(?:password|passwd|passphrase|contrase[nñ]a|wi-?fi key|network key)[ \\t]*$")
    private val NOT_A_PASSWORD = setOf("incorrect", "required", "expired", "wrong", "not", "too", "invalid", "weak", "strong", "your", "the", "a", "an", "to", "must", "reset", "changed", "correct", "missing", "protected", "never", "always", "now", "about", "being", "and", "or", "in", "on", "forgotten", "at", "case")
    private val NAME_LABEL = re("\\b(?:(?:full|first|last|middle|given|patient|customer|cardholder|account holder|member|employee|student|passenger|legal|insured|beneficiary)(?:'s)? name|name(?= ?:)|surname|cardholder|account holder|passenger(?= ?:)|patient(?= ?:)|ship to|bill to|deliver to|nombre(?= ?:)|apellidos?)\\b")
    private val BOOKING_LABEL = re("\\b(?:confirmation|booking|reservation|record locator|pnr|e-?ticket)(?: (?:code|ref(?:erence)?|number|no|#))?\\b")
    private val ADDRESS_LABEL = re("\\b(?:(?:home |mailing |billing |shipping |street |residential )?address|direcci[oó]n|domicilio)\\b(?= ?:)")

    private val ACCOUNT_VALUE = Regex("$D(?:[ -]?$D){4,19}$END")
    private val ID_VALUE = Regex("[A-Za-z\$]{0,5}[ -]?\\d[\\dA-Za-z]*(?:[ -]\\d[\\dA-Za-z]*){0,5}$END")
    private val DATE = Regex("(?:(?i:\\d{1,2} de (?:enero|febrero|marzo|abril|mayo|junio|julio|agosto|sep?tiembre|octubre|noviembre|diciembre) (?:de |del )?\\d{4})|\\d{1,2}\\s?[/.\\- ]\\s?\\d{1,2}\\s?[/.\\- ]\\s?(?:\\d{4}|\\d{2})|\\d{4}[/.-]\\d{1,2}[/.-]\\d{1,2}|(?i:(?:\\d{1,2}(?:st|nd|rd|th)?[ -])?(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|ene|abr|ago|dic)[a-z]*\\.?[ -](?:\\d{1,2}(?:st|nd|rd|th)?,?[ -])?(?:\\d{4}|\\d{2})))$END")
    private val PHONE_VALUE = Regex("\\+?[(]?\\d(?:[ ().\\-–]{0,3}\\d){8,14}$END")
    private val CODE_VALUE = Regex("(?:[A-Z]-)?(?:\\d{4,8}|\\d{3}[ -]\\d{3,4})$END")
    private val PERSON = Regex("\\p{Lu}[\\p{L}'’.-]*(?:,? \\p{Lu}[\\p{L}'’.-]*){0,4}")
    private val BOOKING_VALUE = Regex("(?=[A-Z0-9]*[A-Z])[A-Z0-9]{6,8}$END|\\d{8,14}$END")

    // ── Shapes ──

    private val GROUP = Regex("$START$D+$END")
    private val CARD_SHAPES = setOf(listOf(16), listOf(15), listOf(13), listOf(14), listOf(19), listOf(4, 4, 4, 4), listOf(4, 6, 5), listOf(4, 6, 4), listOf(4, 4, 4, 4, 3), listOf(8, 8), listOf(4, 12), listOf(12, 4), listOf(4, 4, 8), listOf(8, 4, 4), listOf(4, 8, 4), listOf(4, 11), listOf(10, 5))
    private val TAX_SHAPE = Regex("(?<![\\p{L}\\p{N}-])($D{3})( ?[-–—] ?| ?\\. ?| )($D{2})( ?[-–—] ?| ?\\. ?| )($D{4})(?![\\p{L}\\p{N}-])")
    private val NINE = Regex("$D(?:[ \\-–.]{0,2}$D){8}$END")
    private val EIN = Regex("$D{2} ?[-–] ?$D{7}$END")
    private val CHECK_LINE = Regex("$START($D{9})[^\\p{L}\\p{N}\\n]{1,6}($D(?:[ -]?$D){5,16})$END")
    private val IBAN = Regex("$START[A-Z]{2}\\d{2}(?: ?[A-Z0-9]){11,30}")
    private val EMAIL = re("[a-z0-9][a-z0-9._%+-]* ?@ ?[a-z0-9-]+(?: ?\\. ?[a-z0-9-]{2,}){1,4}")
    private val OFFICE_EMAIL = re("^(?:info|support|help|contact|sales|service|customerservice|customer\\.service|no-?reply|do-?not-?reply|hello|office|admin|press|billing|care)@")
    private val US_PHONE = Regex("(?<![\\p{L}\\p{N}+/.\\-])(?:\\+?1[ .\\-–]{0,2})?(\\( ?[2-9]\\d{2} ?\\)|[2-9]\\d{2}(?=[ .\\-–]))([ .\\-–]{0,3})[2-9]\\d{2}[ .\\-–]{1,3}\\d{4}(?![\\p{L}\\p{N}-])")
    private val PLUS_PHONE = Regex("\\+ ?\\d(?:[ ().\\-–]{0,3}\\d){7,14}$END")
    private val TOLL_FREE = Regex("^1?(?:800|888|877|866|855|844|833)")
    private val GHANA = Regex("${START}GHA ?[-–] ?$D{9} ?[-–] ?$D$END")
    private val NINO = Regex("$START[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\\d{2} ?\\d{2} ?\\d{2} ?[A-D]$END")
    private val MEDICARE = Regex("$START[1-9][AC-HJKMNP-RT-Y][0-9AC-HJKMNP-RT-Y]\\d ?-? ?[AC-HJKMNP-RT-Y][0-9AC-HJKMNP-RT-Y]\\d ?-? ?[AC-HJKMNP-RT-Y]{2}\\d{2}$END")
    private val VIN = Regex("$START[A-HJ-NPR-Z0-9]{17}$END")
    private val PLACE = Regex("(?<![\\d.])-?\\d{1,2}\\.\\d{4,}°? ?[NS]?,? ?-?\\d{1,3}\\.\\d{4,}°? ?[EW]?(?![\\d.])")
    /** Degrees, minutes and seconds, as map apps show them; the reader can take ° for º, o or *. Then degrees with a letter, a label, and Google's short place codes. */
    private const val DEGREE = "\\s?[°º˚o*]\\s?"
    private const val MINUTES = "\\d{1,2}(?:[.,]\\d+)?\\s?['’′´`]\\s?(?:\\d{1,2}(?:[.,]\\d+)?\\s?(?:[\"”“″]|['’′´`]{1,2})\\s?)?"
    private val PLACES = listOf(Regex("(?<![\\d.])\\d{1,2}$DEGREE$MINUTES[NS]\\b[,;\\s]{0,3}\\d{1,3}$DEGREE$MINUTES[EWO]$END"),
        Regex("(?<![\\d.])\\d{1,2}[.,]\\d{2,}\\s?[°º˚]\\s?[NS]\\b[,;\\s]{0,3}\\d{1,3}[.,]\\d{2,}\\s?[°º˚]\\s?[EWO]$END"),
        Regex("$START(?i:lat(?:itude|itud)?)\\.?\\s?[:=]?\\s?-?\\d{1,2}\\.\\d{2,}[^\\p{L}\\p{N}\\n-]{0,4}\\s?(?i:lon(?:g|gitude|gitud)?|lng)\\.?\\s?[:=]?\\s?-?\\d{1,3}\\.\\d{2,}"))
    private val PLUS_CODE = Regex("$START(?=[^+]{0,8}\\d)(?=[^+]{0,8}[A-Z])[2-9CFGHJMPQRVWX]{4,8}\\+[2-9CFGHJMPQRVWX]{2,3}$END")
    private val PART = re("(?:[x*•#]{2,}[ -]?)+\\d{2,6}$END|\\bending (?:in|with) \\d{4}$END")
    private val LICENSE_ALONE = Regex("$START[A-Z\$]{1,2}\\d{6,13}$END")

    private val LICENSE_NAME = Regex("(?:^|(?<=[\\n\\t]))[12] ?[A-Z][A-Z'-]+(?: [A-Z][A-Z'-]*){0,3}(?=[\\n\\t]|$)")
    private val CARD_NAME = Regex("(?:^|(?<=[\\n\\t]))[A-Z][A-Z'-]+(?: [A-Z][A-Z'.-]*){1,3}(?=[\\n\\t]|$)")
    private val NOT_A_NAME = re("\\b(?:bank|visa|debit|credit|card|gold|platinum|business|rewards|express|american|valid|thru|member|since|master ?card|discover|world|signature|good|month|year|union|federal|cash|electronic|use|only|authorized|expires|prepaid)\\b")
    private val FULL_NAME = Regex("\\p{Lu}[\\p{L}'’.-]+(?: \\p{Lu}[\\p{L}'’.-]*){1,3}")

    private const val WORDS = "(?:[A-Z0-9][\\w.'’-]* ){1,4}?"
    private const val SUFFIX = "street|st|avenue|ave|av|road|rd|lane|ln|drive|dr|boulevard|blvd|court|ct|circle|cir|way|place|pl|terrace|ter|parkway|pkwy|highway|hwy|trail|trl|square|sq|loop|alley|crescent|close"
    private const val UNIT = "(?:,? ?(?i:apt|apartment|unit|suite|ste|fl|floor|rm|room|lot|#)\\.? ?#?[A-Za-z0-9-]{1,6})?"
    private val STREET = Regex("$START\\d{1,6}[A-Za-z]?(?:-\\d{1,4})? (?:[NSEW][EW]?\\.? )?($WORDS)(?i:$SUFFIX)\\b\\.?(?: [NSEW][EW]?\\b)?$UNIT")
    private val STREET_SMALL = Regex("$START\\d{1,6} (?:[a-z]+ ){1,2}(?:street|st|avenue|ave|road|rd|lane|ln|drive|blvd|boulevard)\\b")
    private val STREET_FIRST = Regex("$START(?i:calle|avenida|av\\.|carrera|rua|rue|via|plaza)\\.? (?:[\\p{L}0-9.'-]+ ){0,4}?(?:#|No\\.? ?)?\\d{1,5}\\b")
    private val PO_BOX = re("\\bp\\.? ?o\\.? ?box ?#?\\d+")
    private val NOT_STREET = re("\\b(?:the|hours?|hrs?|days?|am|pm|min(?:ute)?s?|miles?|years?|months?|weeks?|percent|points?|people|stars?|items?|easy|best|top|more|free|new|steps?|gb|mb|jan(?:uary)?|feb(?:ruary)?|march|april|june|july|august|sept(?:ember)?|october|november|december)\\b")
    private const val STATES = "AL|AK|AZ|AR|CA|CO|CT|DE|DC|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|PR|RI|SC|SD|TN|TX|UT|VT|VA|VI|WA|WV|WI|WY|GU"
    private val CITY = Regex("(?:[A-Z][A-Za-z.'’-]+ ){0,3}[A-Z][A-Za-z.'’-]+,?[ \\t]+(?:$STATES)\\.?,?[ \\t]+$D{5}(?: ?[-–] ?\\d{4})?$END")
    private val ZIP_LABEL = re("\\b(?:zip code|zip|postal code|post ?code)\\b")
    private val UK_POST = Regex("$START(?:[A-Z]{1,2}\\d[A-Z\\d]?) \\d[ABD-HJLNP-UW-Z]{2}$END")
    private val CA_POST = Regex("$START[ABCEGHJ-NPRSTVXY]\\d[A-Z] ?\\d[A-Z]\\d$END")
    private val UK_WORD = re("\\b(?:united kingdom|uk|england|scotland|wales|london|postcode)\\b")

    private val KEY = Regex("(?:sk-[A-Za-z0-9_-]{16,}|[sprw]k_(?:live|test)_[A-Za-z0-9]{10,}|whsec_[A-Za-z0-9]{16,}|(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[\\w-]{16,}|xox[abeprs]-[\\w-]{10,}|AIza[\\w-]{30,}|ya29\\.[\\w-]{20,}|SG\\.[\\w-]{10,}\\.[\\w-]{10,}|npm_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|eyJ[\\w-]{8,}\\.[\\w.-]{8,}|[xyz]prv[1-9A-HJ-NP-Za-km-z]{50,}|AGE-SECRET-KEY-1[A-Z0-9]{20,})")
    private val KEY_LABEL = re("\\b(?:api[ _-]?key|api[ _-]?secret|client[ _-]?secret|secret[ _-]?(?:access[ _-]?)?key|access[ _-]?(?:key|token)|auth[ _-]?token|bearer|private[ _-]?key|license[ _-]?key|product[ _-]?key)[ \\t]*[:=]?[ \\t]*([A-Za-z0-9+/_.=-]{12,})")
    private val WALLET_KEY = Regex("$START[5KL][1-9A-HJ-NP-Za-km-z]{50,51}$END")
    private val PEM = re("-{2,} ?BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)? ?-{2,}")
    private val PEM_END = re("-{2,} ?END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)? ?-{2,}")
    private val PHRASE_LABEL = re("\\b(?:seed|recovery|secret recovery|backup|mnemonic|wallet|secret) (?:phrase|words)\\b|\\bmnemonic\\b")
    private val NUMBERED = Regex("$START(\\d{1,2})[.):]? ?([a-z]{3,8})$END")

    // ── Looking ──

    private class Pages(val out: ArrayList<Finding> = ArrayList(), val taken: ArrayList<Set<Int>> = ArrayList(), val covered: HashSet<Int> = HashSet())

    /** Stands for a covered spot when a finished copy is read again, so that a label is not matched with the next number after its covered value. */
    const val COVERED = "\u2588"

    fun find(words: List<SafeWord>, codes: List<CodeSpot> = emptyList()): List<Finding> {
        val all = words.filter { it.text.isNotBlank() }
        val kept = Pages()
        if (all.isNotEmpty()) {
            val flat = level(all)
            look(Doc(flat, rows(flat), true), all, kept)
            if (all.none { it.text == COVERED }) look(Doc(flat, all.indices.groupBy { all[it].line }.values.toList(), false), all, kept)
        }
        // A suggestion that lies wholly under boxes that are on anyway has nothing to add.
        val findings = kept.out.filterIndexed { i, f -> f.on || !kept.covered.containsAll(kept.taken[i]) }
        return (findings + codes.map { CodeSpotRule.finding(it) }).sortedWith(compareBy({ it.areas.first().top }, { it.areas.first().left }))
    }

    private fun look(doc: Doc, words: List<SafeWord>, kept: Pages) {
        val text = doc.text
        fun add(kind: PrivateKind, strip: Strip, range: IntRange, sure: Boolean, on: Boolean = sure) {
            val who = range.mapNotNull { strip.who.getOrNull(it)?.takeIf { w -> w >= 0 } }.toSortedSet()
            if (who.isEmpty() || kept.covered.containsAll(who)) return
            val same = kept.taken.indexOfFirst { it == who }
            // Found before as a suggestion, and now something says what it is.
            if (same >= 0) { if (on && !kept.out[same].on) { kept.out.removeAt(same); kept.taken.removeAt(same) } else return }
            val shown = strip.text.substring(range.first.coerceAtLeast(0), (range.last + 1).coerceAtMost(strip.text.length)).replace(Regex("\\s+"), " ").trim()
            kept.out += Finding(kind, shown, SafeAreas.join(who.map { words[it].area }), sure, on); kept.taken += who
            if (on) kept.covered += who
        }
        fun all(kind: PrivateKind, r: Regex, sure: Boolean = true, on: Boolean = sure, ok: (String) -> Boolean = { true }) =
            r.findAll(text).forEach { if (ok(it.value)) add(kind, doc.strip, it.range, sure, on) }
        fun before(r: IntRange, n: Int = 48) = text.substring((r.first - n).coerceAtLeast(0), r.first)
        fun near(r: IntRange, n: Int = 48) = text.substring((r.first - n).coerceAtLeast(0), (r.last + 1 + n).coerceAtMost(text.length))

        /** A value right after its label on the same row, or else under the label. */
        fun labelled(kind: PrivateKind, label: Regex, value: Regex, sure: Boolean = true, on: Boolean = sure, ok: (String) -> Boolean = { true }) {
            for (m in label.findAll(text)) {
                val rowEnd = text.indexOf('\n', m.range.last + 1).let { if (it < 0) text.length else it }
                val from = FILL.matchAt(text, m.range.last + 1)?.let { it.range.last + 1 } ?: (m.range.last + 1)
                if (text.getOrNull(from) == COVERED[0]) continue
                val here = if (from < rowEnd) value.matchAt(text, from)?.takeIf { it.range.last < rowEnd && ok(it.value) } else null
                if (here != null) { add(kind, doc.strip, here.range, sure, on); continue }
                val who = m.range.mapNotNull { doc.strip.who[it].takeIf { w -> w >= 0 } }.distinct()
                if (who.isEmpty()) continue
                for (s in doc.below(who)) {
                    if (s.text.startsWith(COVERED)) break
                    val v = value.matchAt(s.text, FILL.matchAt(s.text, 0)?.let { it.range.last + 1 } ?: 0) ?: continue
                    if (ok(v.value)) { add(kind, s, v.range, sure, on); break }
                }
            }
        }

        /** A value whose label comes after it, with "is" or a bracket between them, so that the next column's label does not count. */
        fun labelAfter(kind: PrivateKind, value: Regex, label: Regex, ok: (String) -> Boolean = { true }) {
            val before = Regex("$START(${value.pattern})$IS_MY")
            for (m in label.findAll(text)) {
                if (LABEL_ENDS.matchAt(text, m.range.last + 1) == null) continue
                val from = text.lastIndexOf('\n', m.range.first) + 1
                val v = before.find(text.substring(from, m.range.first))?.groups?.get(1) ?: continue
                if (ok(v.value)) add(kind, doc.strip, from + v.range.first..from + v.range.last, true, true)
            }
        }

        keys(doc, ::add)
        idLines(doc, ::add)
        cards(doc, ::add) { near(it) }
        labelled(PrivateKind.CARD_DETAIL, CVV, Regex("$D{3,4}$END"), ok = ::numeric)

        // Social Security numbers: the 3-2-4 shape with dashes is enough, other separators need a label to be sure.
        labelled(PrivateKind.TAX, TAX_LABEL, NINE, ok = ::numeric)
        labelAfter(PrivateKind.TAX, NINE, Regex("(?i)\\bsocial\\b(?! security)|" + TAX_LABEL.pattern, RegexOption.IGNORE_CASE), ::numeric)
        for (m in TAX_SHAPE.findAll(text)) {
            val d = digits(m.value); if (!numeric(m.value) || !taxNumber(d)) continue
            val dash = m.groupValues[2].any { it in "-–—" } || m.groupValues[4].any { it in "-–—" }
            if (dash) add(PrivateKind.TAX, doc.strip, m.range, true, true) else add(PrivateKind.TAX, doc.strip, m.range, false, m.groupValues[2].isBlank())
        }
        labelled(PrivateKind.TAX, EIN_LABEL, EIN, ok = ::numeric)

        all(PrivateKind.BANK, IBAN) { iban(it.replace(" ", "")) }
        // The pattern takes as much as it can: a shorter piece can be the real number when words follow it.
        for (m in IBAN.findAll(text)) { val tight = m.value; for (n in tight.length downTo 15) { val piece = tight.take(n); if (iban(piece.replace(" ", ""))) { add(PrivateKind.BANK, doc.strip, m.range.first until m.range.first + n, true, true); break } } }
        labelled(PrivateKind.BANK, Regex("\\bIBAN\\b"), Regex("[A-Z]{2}[0-9O]{2}(?: ?[A-Z0-9]){8,30}"))
        labelled(PrivateKind.BANK, ROUTING_LABEL, NINE) { numeric(it) }
        labelled(PrivateKind.BANK, ACCOUNT_LABEL, ACCOUNT_VALUE, ok = ::numeric)
        labelAfter(PrivateKind.BANK, NINE, ROUTING_LABEL, ::numeric); labelAfter(PrivateKind.BANK, ACCOUNT_VALUE, ACCOUNT_LABEL, ::numeric)
        // The label is on the page and the check digit fits, but they do not stand together.
        if (ROUTING_LABEL.containsMatchIn(text)) GROUP.findAll(text).forEach { if (it.value.all(Char::isDigit) && routing(it.value)) add(PrivateKind.BANK, doc.strip, it.range, false, true) }
        val isCheck = Regex("(?i)pay to the|order of|\\bmemo\\b|dollars").containsMatchIn(text)
        for (m in CHECK_LINE.findAll(text)) if (numeric(m.value) && routing(digits(m.groupValues[1]))) add(PrivateKind.BANK, doc.strip, m.range, isCheck, true)

        labelled(PrivateKind.PASSPORT, PASSPORT_LABEL, Regex("[A-Z]{0,2}$D{6,9}$END"), ok = ::numeric)
        labelled(PrivateKind.LICENSE, LICENSE_LABEL, ID_VALUE) { v -> v.count(Char::isDigit) >= 4 && DATE.matchAt(v, 0) == null }
        labelAfter(PrivateKind.LICENSE, Regex("[A-Z]{0,2}\\d{5,14}$END"), LICENSE_LABEL)
        if (LICENSE_PAGE.containsMatchIn(text)) { all(PrivateKind.LICENSE, LICENSE_ALONE, sure = false, on = true); all(PrivateKind.NAME, LICENSE_NAME, sure = false, on = true) }
        labelAfter(PrivateKind.PASSPORT, Regex("[A-Z]{0,2}$D{6,9}$END"), PASSPORT_LABEL, ::numeric)
        labelled(PrivateKind.ID, ALIEN_LABEL, Regex("A?-?$D{3}[- ]?$D{3}[- ]?$D{1,3}$END")) { numeric(it.removePrefix("A")) }
        all(PrivateKind.ID, ALIEN); all(PrivateKind.ID, ALIEN_SOLID, sure = false, on = true)
        all(PrivateKind.VEHICLE, VIN) { vin(it) }
        all(PrivateKind.ID, GHANA); all(PrivateKind.ID, MEDICARE)
        labelled(PrivateKind.ID, ID_LABEL, ID_VALUE) { v -> v.count(Char::isDigit) >= 4 && DATE.matchAt(v, 0) == null }
        all(PrivateKind.ID, NINO, sure = false, on = true) { s -> s.take(2) !in setOf("BG", "GB", "NK", "KN", "TN", "NT", "ZZ") }

        // Passwords and codes.
        for (m in PASSWORD.findAll(text)) { val v = m.groups[2]!!; val word = v.value.trimEnd('.', ',', '!', '?')
            // "The password is saved on this phone" is a sentence; "the password is sunshine" is not.
            val sentence = m.groups[1] != null && m.groups[3] != null && word.all { it.isLowerCase() }
            if (word.lowercase() !in NOT_A_PASSWORD && !sentence) add(PrivateKind.SECRET, doc.strip, v.range, true, true) }
        doc.rows.forEach { row -> if (PASSWORD_ALONE.containsMatchIn(row.joinToString(" ") { words[it].text })) doc.below(row).firstOrNull()?.let { s ->
            val v = Regex("\\S{4,64}").matchAt(s.text, 0)
            if (v != null && !s.text.trim().contains(' ') && v.value.any(Char::isLetter) && v.value.any { !it.isLetter() }) add(PrivateKind.SECRET, s, v.range, false, true) } }
        for (m in CODE_FIRST.findAll(text)) add(PrivateKind.SECRET, doc.strip, m.groups[1]!!.range, true, true)
        for (m in PASSWORD_FIRST.findAll(text)) { val v = m.groups[1]!!; if (v.value.any { !it.isLetter() }) add(PrivateKind.SECRET, doc.strip, v.range, true, true) }
        labelled(PrivateKind.SECRET, CODE_LABEL, CODE_VALUE)

        labelled(PrivateKind.BIRTH, BIRTH_LABEL, DATE); labelAfter(PrivateKind.BIRTH, DATE, BIRTH_LABEL)
        for (m in EMAIL.findAll(text)) { val office = OFFICE_EMAIL.containsMatchIn(m.value.replace(" ", "")); add(PrivateKind.EMAIL, doc.strip, m.range, !office, !office) }
        phones(doc, ::add, ::before)
        labelled(PrivateKind.PHONE, PHONE_LABEL, PHONE_VALUE) { v -> DATE.matchAt(v, 0) == null && !TOLL_FREE.containsMatchIn(digits(v)) }
        addresses(doc, ::add) { near(it, 90) }
        labelled(PrivateKind.ADDRESS, ADDRESS_LABEL, Regex("(?=[^\\n\\t]*\\d)[^\\n\\t@]{6,90}"), sure = false, on = true)

        labelAfter(PrivateKind.PHONE, PHONE_VALUE, PHONE_LABEL) { !TOLL_FREE.containsMatchIn(digits(it)) }
        all(PrivateKind.PLACE, PLACE); PLACES.forEach { all(PrivateKind.PLACE, it) }; all(PrivateKind.PLACE, PLUS_CODE, sure = false, on = true)
        labelled(PrivateKind.BOOKING, BOOKING_LABEL, BOOKING_VALUE, sure = false, on = true) { v -> v.any(Char::isDigit) || v.length == 6 }
        labelled(PrivateKind.NAME, NAME_LABEL, PERSON, sure = false, on = true) { v -> v.length >= 3 && !NAME_LABEL.containsMatchIn(v) && !ADDRESS_LABEL.containsMatchIn("$v:") }
        all(PrivateKind.LAST_DIGITS, PART, sure = false)
    }

    private fun cards(doc: Doc, add: (PrivateKind, Strip, IntRange, Boolean, Boolean) -> Unit, near: (IntRange) -> String) {
        val text = doc.text; val groups = GROUP.findAll(text).toList(); var i = 0; var found = false
        while (i < groups.size) {
            var best: IntRange? = null; var sure = false; var to = i; var len = 0; val shape = ArrayList<Int>()
            for (j in i..minOf(i + 4, groups.lastIndex)) {
                if (j > i && !text.substring(groups[j - 1].range.last + 1, groups[j].range.first).let { it.length <= 3 && it.all { c -> c.isWhitespace() || c in "-–—.·" } }) break
                val n = groups[j].value.length; len += n; shape += n
                if (len > 19) break
                if (len < 13) continue
                val range = groups[i].range.first..groups[j].range.last; val raw = text.substring(range)
                val d = digits(raw); if (!numeric(raw) || !brand(d)) continue
                val around = near(range); val card = CARD_WORD.containsMatchIn(around); val known = shape in CARD_SHAPES
                // A wrong last digit is often the reader's mistake, so four groups of four next to a card's own words are covered too.
                val yes = luhn(d) && (known && !OTHER_NUMBER.containsMatchIn(around) || card)
                val maybe = !yes && (luhn(d) && known || shape == listOf(4, 4, 4, 4) || known && card)
                if (yes || maybe && best == null) { best = range; sure = yes; to = j }
                if (yes) break
            }
            if (best != null) { add(PrivateKind.CARD, doc.strip, best, sure, sure || !OTHER_NUMBER.containsMatchIn(near(best))); found = found || sure; i = to + 1 } else i++
        }
        if (found) for (m in CARD_NAME.findAll(text)) if (!NOT_A_NAME.containsMatchIn(m.value)) add(PrivateKind.NAME, doc.strip, m.range, false, true)
        for (m in CARD_LABEL.findAll(text)) { val from = FILL.matchAt(text, m.range.last + 1)?.let { it.range.last + 1 } ?: continue
            Regex("$D{4}(?:[ -]?$D){8,15}$END").matchAt(text, from)?.takeIf { numeric(it.value) }?.let { add(PrivateKind.CARD, doc.strip, it.range, true, true) } }
        for (m in EXPIRY.findAll(text)) if (found || Regex("(?i)valid|exp|thru|vence").containsMatchIn(text.substring((m.range.first - 20).coerceAtLeast(0), m.range.first)) && CARD_WORD.containsMatchIn(near(m.range).replace(Regex("(?i)valid thru|exp\\w*"), "")))
            add(PrivateKind.CARD_DETAIL, doc.strip, m.range, true, true)
    }

    private fun phones(doc: Doc, add: (PrivateKind, Strip, IntRange, Boolean, Boolean) -> Unit, before: (IntRange, Int) -> String) {
        for (m in US_PHONE.findAll(doc.text)) {
            val d = digits(m.value).takeLast(10)
            val spacesOnly = '(' !in m.value && m.value.none { it in ".-–" }
            when {
                TOLL_FREE.containsMatchIn(d) -> add(PrivateKind.PHONE, doc.strip, m.range, false, false)   // A company's free line, not a person's.
                else -> add(PrivateKind.PHONE, doc.strip, m.range, !spacesOnly || '+' in m.value || PHONE_LABEL.containsMatchIn(before(m.range, 24)), true)
            }
        }
        for (m in PLUS_PHONE.findAll(doc.text)) add(PrivateKind.PHONE, doc.strip, m.range, true, !TOLL_FREE.containsMatchIn(digits(m.value)))
        for (m in Regex("(?<![\\p{L}\\p{N}.,/-])[2-9]\\d{2}[2-9]\\d{6}(?![\\p{L}\\p{N}.,/-])").findAll(doc.text)) add(PrivateKind.PHONE, doc.strip, m.range, false, false)
    }

    private fun addresses(doc: Doc, add: (PrivateKind, Strip, IntRange, Boolean, Boolean) -> Unit, near: (IntRange) -> String) {
        val text = doc.text
        val cities = CITY.findAll(text).toList()
        for (m in STREET.findAll(text)) {
            if (NOT_STREET.containsMatchIn(m.groupValues[1]) || '\n' in m.value) continue
            val placed = cities.any { it.range.first - m.range.last in -5..120 } || CA_POST.containsMatchIn(near(m.range)) || UK_POST.containsMatchIn(near(m.range))
            add(PrivateKind.ADDRESS, doc.strip, m.range, placed, true)
            // The line above an address is usually whose address it is.
            if (!doc.byPlace && (m.range.first == 0 || text[m.range.first - 1] == '\n')) { val end = m.range.first - 1; if (end > 0) { val from = text.lastIndexOf('\n', end - 1) + 1
                if (FULL_NAME.matches(text.substring(from, end)) && !NOT_A_NAME.containsMatchIn(text.substring(from, end))) add(PrivateKind.NAME, doc.strip, from until end, false, true) } }
        }
        for (m in PO_BOX.findAll(text)) add(PrivateKind.ADDRESS, doc.strip, m.range, true, true)
        for (m in cities) add(PrivateKind.ADDRESS, doc.strip, m.range, true, true)
        for (m in STREET_FIRST.findAll(text)) add(PrivateKind.ADDRESS, doc.strip, m.range, false, true)
        for (m in STREET_SMALL.findAll(text)) if (!NOT_STREET.containsMatchIn(m.value)) add(PrivateKind.ADDRESS, doc.strip, m.range, false, false)
        for (m in ZIP_LABEL.findAll(text)) FILL.matchAt(text, m.range.last + 1)?.let { Regex("\\d{5}(?:-\\d{4})?$END").matchAt(text, it.range.last + 1) }?.let { add(PrivateKind.ADDRESS, doc.strip, it.range, true, true) }
        for (m in CA_POST.findAll(text)) add(PrivateKind.ADDRESS, doc.strip, m.range, false, ' ' in m.value)
        val uk = UK_WORD.containsMatchIn(text)
        for (m in UK_POST.findAll(text)) add(PrivateKind.ADDRESS, doc.strip, m.range, uk, uk)
    }

    /** Passport and ID code lines. The reader often sees « for << and puts spaces in, so a row is judged with its spaces taken out. */
    private fun idLines(doc: Doc, add: (PrivateKind, Strip, IntRange, Boolean, Boolean) -> Unit) {
        var from = 0
        for (row in doc.text.split('\n')) {
            val raw = row.filter { !it.isWhitespace() }.replace("«", "<<").replace("‹", "<")
            // In a long row of < the reader also sees small c, e and k.
            val s = if (raw.count { it == '<' } >= 3) raw.map { if (it.isLowerCase()) '<' else it }.joinToString("") else raw
            val clean = s.length in 26..60 && s.count { it.isUpperCase() || it.isDigit() || it == '<' } >= s.length * 0.92
            val names = Regex("^[PVIAC][A-Z0-9<][A-Z<]{3}").containsMatchIn(s) && s.count { it == '<' } >= 3
            val numbers = Regex("[A-Z0-9<]{9}[0-9O][A-Z]{1,3}<{0,2}[0-9O]{7}[MFX<][0-9O]{7}").containsMatchIn(s)
            val numbersSmall = Regex("^[0-9O]{7}[MFX<][0-9O]{7}[A-Z]{3}").containsMatchIn(s)
            if (clean && (names || numbers || numbersSmall || s.count { it == '<' } >= 5)) add(PrivateKind.ID_LINES, doc.strip, from until from + row.length, true, true)
            from += row.length + 1
        }
    }

    private fun keys(doc: Doc, add: (PrivateKind, Strip, IntRange, Boolean, Boolean) -> Unit) {
        val text = doc.text
        // A long key runs on: lines after it that are one solid piece of key letters belong to it.
        fun runsOn(end: Int): Int { var e = end
            while (e < text.length && text[e] == '\n') { val next = text.indexOf('\n', e + 1).let { if (it < 0) text.length else it }; val l = text.substring(e + 1, next).trim()
                if (l.length < 12 || ' ' in l || !l.all { it.isLetterOrDigit() || it in "+/_=.-" } || l.none(Char::isDigit) && l.length < 24) break; e = next }
            return e }
        for (m in PEM.findAll(text)) add(PrivateKind.KEY, doc.strip, m.range.first until (PEM_END.find(text, m.range.last)?.let { it.range.last + 1 } ?: text.length), true, true)
        for (m in KEY.findAll(text)) add(PrivateKind.KEY, doc.strip, m.range.first until runsOn(m.range.last + 1), true, true)
        for (m in KEY_LABEL.findAll(text)) { val v = m.groups[1]!!; if (v.value.any(Char::isDigit)) add(PrivateKind.KEY, doc.strip, v.range.first until runsOn(v.range.last + 1), true, true) }
        for (m in WALLET_KEY.findAll(text)) if (m.value.any(Char::isDigit)) add(PrivateKind.KEY, doc.strip, m.range, true, true)
        // Recovery phrases: twelve or more small words, numbered or after a label.
        val label = PHRASE_LABEL.find(text)
        val numbered = NUMBERED.findAll(text).toList()
        if (numbered.map { it.groupValues[1].toInt() }.filter { it in 1..24 }.toSet().size >= 12 || label != null && numbered.size >= 8) numbered.forEach { add(PrivateKind.KEY, doc.strip, it.groups[2]!!.range, label != null, true) }
        if (label != null) Regex("(?<![\\w])(?:[a-z]{3,8}[\\s,]+){11,23}[a-z]{3,8}(?!\\w)").findAll(text).forEach { m ->
            val w = m.value.split(Regex("[\\s,]+")); if (w.none { it in PLAIN }) add(PrivateKind.KEY, doc.strip, m.range, true, true) }
    }
    /** Words of ordinary sentences that are in no recovery phrase list. */
    private val PLAIN = setOf("the", "and", "your", "with", "for", "from", "are", "not", "them", "into", "was", "has", "its", "you", "our", "but", "keep", "these", "those", "write", "anyone")

    // ── Checking the result ──

    private val SAME = mapOf('o' to '0', 'q' to '0', 'd' to '0', 'l' to '1', 'i' to '1', 's' to '5', 'b' to '8', 'z' to '2')
    /** Letters and digits only, with look-alikes made equal, so that two readings of the same thing compare equal. */
    fun fold(s: String): String = s.lowercase().filter(Char::isLetterOrDigit).map { SAME[it] ?: it }.joinToString("")

    /** Shorter than this, a value would match by chance and is not searched for. */
    const val SHORTEST = 4

    /**
     * Where the covered [texts] can still be read among [words], written the same way. Texts of 4 or 5 letters and digits (a PIN) count only
     * where they stand alone; longer ones also inside a longer piece.
     */
    fun stillThere(words: List<SafeWord>, texts: Collection<String>): List<Pair<String, List<Area>>> {
        val sb = StringBuilder(); val who = ArrayList<Int>(); val starts = ArrayList<Boolean>(); val ends = ArrayList<Boolean>()
        words.forEachIndexed { i, w -> w.text.forEachIndexed { k, c -> if (c.isLetterOrDigit()) fold(c.toString()).forEach {
            sb.append(it); who += i; starts += w.text.getOrNull(k - 1)?.isLetterOrDigit() != true; ends += w.text.getOrNull(k + 1)?.isLetterOrDigit() != true } } }
        val all = sb.toString()
        return texts.map { it to fold(it) }.filter { it.second.length >= SHORTEST }.distinctBy { it.second }.flatMap { (shown, t) ->
            generateSequence(all.indexOf(t).takeIf { it >= 0 }) { all.indexOf(t, it + 1).takeIf { n -> n >= 0 } }
                .filter { at -> val to = at + t.length - 1
                    if (t.length < 6) starts[at] && ends[to]
                    else t.any { !it.isDigit() } || (starts[at] || !all[at - 1].isDigit()) && (ends[to] || !all[to + 1].isDigit()) }
                .map { at -> shown to SafeAreas.join((at until at + t.length).map { who[it] }.distinct().map { words[it].area }) }.toList()
        }
    }
}

/** What a code holds decides whether it is private: a bare web address on a poster is not, a ticket or a Wi-Fi code is. */
internal object CodeSpotRule {
    fun finding(c: CodeSpot): Finding {
        val t = c.text.trim(); val low = t.lowercase()
        val web = low.startsWith("http://") || low.startsWith("https://") || low.startsWith("www.")
        val bare = web && '?' !in t && '#' !in t && low.substringAfter("://").substringAfter('/', "").length <= 24 && t.none { it == '@' }
        val plain = c.product || bare
        return Finding(PrivateKind.CODE, if (web) t.take(80) else "", listOf(c.area), !plain, !plain)
    }
}
