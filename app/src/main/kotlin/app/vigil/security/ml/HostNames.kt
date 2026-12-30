package app.vigil.security.ml

import java.lang.Character.UnicodeScript
import java.text.Normalizer
import java.util.Locale

/**
 * Reads the host part of a link the way a browser does, so that Vigil judges the site that really opens.
 * Rules: WHATWG URL Standard ("host parser", "IPv4 parser") and Unicode UTS #46 as that standard uses it. Pure Kotlin.
 *
 * It is stricter than a browser on purpose: where a browser accepts a name that cannot be a site on the internet, this
 * says null. Null means "nobody can tell which site this is", and the link check never calls such a link safe.
 */
object HostNames {
    private const val MAX_NAME = 253
    private const val MAX_LABEL = 63
    private val HEX_GROUP = Regex("^[0-9a-f]{1,4}$")

    /** [raw] in the ASCII form a browser looks up ("xn--mller-kva.de"), without a final dot, or null when no browser would open it. */
    fun read(raw: String): String? {
        if (raw.isEmpty() || raw.length > 4_000) return null
        if (raw.startsWith("[")) return raw.lowercase(Locale.ROOT).takeIf { it.endsWith("]") && ipv6(it.substring(1, it.length - 1)) }
        val name = map(if ('%' in raw) UrlRedirects.percentDecode(raw) else raw)?.removeSuffix(".") ?: return null
        if (name.isEmpty()) return null
        val labels = name.split('.')
        if (endsInNumber(labels.last())) return ipv4(labels)
        val ascii = labels.map { label(it) ?: return null }
        if (labels.any(::hasRightToLeft) || ascii.zip(labels).any { (a, l) -> a.startsWith("xn--") && l == a && hasRightToLeft(decodeLabel(a)) })
            if (!labels.all { bidiOk(decodeLabel(it)) }) return null
        return ascii.joinToString(".").takeIf { it.length <= MAX_NAME }
    }

    /** The name as a person reads it: every "xn--" part that is valid is decoded, the rest stays as it is. */
    fun display(ascii: String): String = if ("xn--" !in ascii) ascii else ascii.split('.').joinToString(".", transform = ::decodeLabel)

    // ------------------------------------------------------------------ letters

    /** Characters that are dropped without a trace: soft hyphen, zero width space, variation selectors and the like. */
    private fun ignored(c: Int) = c == 0xAD || c == 0x34F || c == 0x200B || c == 0x2060 || c == 0x2064 || c == 0xFEFF || c in 0x180B..0x180D || c == 0x180F ||
        c in 0xFE00..0xFE0F || c in 0xE0100..0xE01EF || c in 0x1BCA0..0x1BCA3

    /** Characters browsers refuse, or read in more than one way, while the usual normalization would quietly make them something ordinary. */
    private fun refused(c: Int) = c == 0x1E9E || c in 0x10A0..0x10CD || c in 0x13A0..0x13FD || c in 0xAB70..0xABBF || c in 0x1C80..0x1C88 || c in REFUSED ||
        (c in 0x1F80..0x1FFF && '\u0345' in Normalizer.normalize(String(Character.toChars(c)), Normalizer.Form.NFD)) ||
        // "1.", "..." and the like in one character. The full-width and ideographic full stops are real dots.
        (c != 0xFF0E && c != 0x3002 && c != 0xFF61 && Normalizer.normalize(String(Character.toChars(c)), Normalizer.Form.NFKC).any { it == '.' || it == '\u3002' })
    private val REFUSED = setOf(0x345, 0x3F2, 0x3F9, 0x4C0, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x1806, 0x2132, 0x2183, 0x3164, 0xFFA0, 0x2F868, 0x2F874, 0x2F91F, 0x2F95F, 0x2F9BF,
        0x1D6D3, 0x1D70D, 0x1D747, 0x1D781, 0x1D7BB)

    /** Lower case and compatibility forms (full width, circled letters, ligatures) as UTS #46 maps them. Null when a character is not allowed at all. */
    private fun map(s: String): String? {
        val dropped = StringBuilder(s.length)
        var i = 0
        while (i < s.length) {
            val c = s.codePointAt(i); i += Character.charCount(c)
            if (ignored(c)) continue
            if (c > 127 && refused(c)) return null
            dropped.appendCodePoint(c)
        }
        val n = Normalizer.normalize(dropped, Normalizer.Form.NFKC)
        val low = StringBuilder(n.length)
        i = 0
        while (i < n.length) {
            val c = n.codePointAt(i); i += Character.charCount(c)
            // One character at a time: a whole word would turn a final Greek sigma into its other form, a browser does not.
            if (c == 0x3002) low.append('.') else if (!ignored(c)) low.append(String(Character.toChars(c)).lowercase(Locale.ROOT))
        }
        return Normalizer.normalize(low, Normalizer.Form.NFKC)
    }

    private fun plain(c: Char) = c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '_'

    private fun label(l: String): String? {
        if (l.isEmpty()) return null
        if (l.all { it.code < 128 }) {
            if (!l.all(::plain) || l.length > MAX_LABEL) return null
            if (!l.startsWith("xn--")) return l
            // The coded form must be exactly what coding the decoded name gives, or a browser refuses it.
            val u = Punycode.decode(l.substring(4)) ?: return null
            if (u.isEmpty() || u.all { it.code < 128 } || map(u) != u || !allowed(u)) return null
            return l.takeIf { Punycode.encode(u) == l.substring(4) }
        }
        if (l.startsWith("xn--") || !allowed(l)) return null
        return ("xn--" + (Punycode.encode(l) ?: return null)).takeIf { it.length <= MAX_LABEL }
    }

    private fun decodeLabel(l: String): String = if (l.startsWith("xn--") && label(l) != null) Punycode.decode(l.substring(4)) ?: l else l

    /** What may stand in a name that is not plain ASCII. */
    private fun allowed(l: String): Boolean {
        var i = 0; var before = -1
        while (i < l.length) {
            val c = l.codePointAt(i)
            val ok = when {
                c < 128 -> plain(c.toChar())
                // Joiners matter in some Indic scripts, right after a virama. Anywhere else they only hide something.
                c == 0x200C || c == 0x200D -> before in VIRAMAS || (c == 0x200C && before >= 0 && joinsNext(before) && i + 1 < l.length && UnicodeScript.of(l.codePointAt(i + 1)) == UnicodeScript.ARABIC)
                c in 0xFFFC..0xFFFD || c in 0xE0000..0xE0FFF || c in 0x2FF0..0x2FFF || c == 0x2F00 -> false
                else -> when (Character.getType(c).toByte()) {
                    Character.CONTROL, Character.FORMAT, Character.SURROGATE, Character.PRIVATE_USE, Character.UNASSIGNED, Character.SPACE_SEPARATOR,
                    Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR, Character.UPPERCASE_LETTER, Character.TITLECASE_LETTER -> false
                    Character.NON_SPACING_MARK, Character.COMBINING_SPACING_MARK, Character.ENCLOSING_MARK -> before >= 0
                    else -> true
                }
            }
            if (!ok) return false
            before = c; i += Character.charCount(c)
        }
        return true
    }
    private val VIRAMAS = setOf(0x94D, 0x9CD, 0xA4D, 0xACD, 0xB4D, 0xBCD, 0xC4D, 0xCCD, 0xD4D, 0xDCA, 0xE3A, 0xF84, 0x1039, 0x17D2)

    /** Arabic-script letters that connect to the letter after them; Persian names use the joiner only after these. */
    private fun joinsNext(c: Int) = c in 0x626..0x6D3 && UnicodeScript.of(c) == UnicodeScript.ARABIC && Character.getType(c) == Character.OTHER_LETTER.toInt() &&
        c != 0x627 && c != 0x629 && c !in 0x62F..0x632 && c != 0x648 && c !in 0x671..0x677 && c !in 0x688..0x699 && c != 0x6C0 && c !in 0x6C3..0x6CB && c != 0x6CD && c != 0x6CF && c !in 0x6D2..0x6D3

    // ------------------------------------------------------------------ right to left (RFC 5893)

    private fun direction(c: Int) = Character.getDirectionality(c)
    private fun rtl(d: Byte) = d == Character.DIRECTIONALITY_RIGHT_TO_LEFT || d == Character.DIRECTIONALITY_RIGHT_TO_LEFT_ARABIC || d == Character.DIRECTIONALITY_ARABIC_NUMBER
    private fun hasRightToLeft(l: String) = l.any { it.code > 0x58F } && l.codePoints().anyMatch { rtl(direction(it)) }

    private fun bidiOk(l: String): Boolean {
        val d = l.codePoints().toArray().map(::direction)
        val last = d.lastOrNull { it != Character.DIRECTIONALITY_NONSPACING_MARK } ?: return false
        val digit = Character.DIRECTIONALITY_EUROPEAN_NUMBER; val arabicDigit = Character.DIRECTIONALITY_ARABIC_NUMBER
        return when (d.first()) {
            Character.DIRECTIONALITY_RIGHT_TO_LEFT, Character.DIRECTIONALITY_RIGHT_TO_LEFT_ARABIC ->
                d.none { it == Character.DIRECTIONALITY_LEFT_TO_RIGHT } && (rtl(last) || last == digit) && !(digit in d && arabicDigit in d)
            Character.DIRECTIONALITY_LEFT_TO_RIGHT -> d.none(::rtl) && (last == Character.DIRECTIONALITY_LEFT_TO_RIGHT || last == digit)
            else -> false
        }
    }

    // ------------------------------------------------------------------ IP addresses

    private fun endsInNumber(l: String) = l.isNotEmpty() && (l.all { it in '0'..'9' } || (l.startsWith("0x") && l.drop(2).all { it in '0'..'9' || it in 'a'..'f' }))

    /** "3232235777", "0xc0.0xa8.1.1" and "192.168.257" are all ways to write an IP address. */
    private fun ipv4(parts: List<String>): String? {
        if (parts.size !in 1..4) return null
        val n = parts.map { p ->
            when {
                p.isEmpty() || p.length > 24 || !p.all { it in '0'..'9' || it in 'a'..'f' || it == 'x' } -> null
                p.startsWith("0x") -> if (p.length == 2) 0L else p.substring(2).trimStart('0').ifEmpty { "0" }.toLongOrNull(16)
                p.length > 1 && p[0] == '0' -> p.toLongOrNull(8)
                else -> p.toLongOrNull()
            } ?: return null
        }
        if (n.any { it < 0 } || n.dropLast(1).any { it > 255 } || n.last() >= (1L shl (8 * (5 - n.size)))) return null
        var v = n.last()
        n.dropLast(1).forEachIndexed { i, b -> v += b shl (8 * (3 - i)) }
        return "${v shr 24 and 255}.${v shr 16 and 255}.${v shr 8 and 255}.${v and 255}"
    }

    private fun ipv6(s: String): Boolean {
        val halves = s.split("::")
        if (halves.size > 2) return false
        var groups = 0
        halves.forEachIndexed { h, half ->
            if (half.isEmpty()) return@forEachIndexed
            val parts = half.split(':')
            parts.forEachIndexed { i, p ->
                when {
                    HEX_GROUP.matches(p) -> groups++
                    h == halves.lastIndex && i == parts.lastIndex && '.' in p && p.split('.').let { q -> q.size == 4 && q.all { n -> n.length in 1..3 && n.all { it in '0'..'9' } && (n == "0" || n[0] != '0') && n.toInt() < 256 } } -> groups += 2
                    else -> return false
                }
            }
        }
        return if (halves.size == 2) groups <= 7 else groups == 8
    }

    // ------------------------------------------------------------------ look-alike letters

    enum class Trick { MIXED_SCRIPTS, IMITATES_LATIN }

    private val EAST_ASIAN = listOf(
        setOf(UnicodeScript.LATIN, UnicodeScript.HAN, UnicodeScript.HIRAGANA, UnicodeScript.KATAKANA),
        setOf(UnicodeScript.LATIN, UnicodeScript.HAN, UnicodeScript.HANGUL), setOf(UnicodeScript.LATIN, UnicodeScript.HAN, UnicodeScript.BOPOMOFO))
    /** Scripts with letters that look just like Latin ones. */
    private val LIKE_LATIN = setOf(UnicodeScript.CYRILLIC, UnicodeScript.GREEK, UnicodeScript.ARMENIAN, UnicodeScript.CHEROKEE, UnicodeScript.COPTIC, UnicodeScript.LISU)
    /** Country endings where a whole word in Cyrillic or Greek is ordinary. */
    private val OWN_SCRIPT_TLDS = setOf("ru", "su", "by", "ua", "bg", "kz", "mk", "rs", "mn", "uz", "kg", "tj", "gr", "cy", "am", "eu")

    /**
     * Whether a name mixes writing systems the way look-alike names do. Each part between dots is read by itself: "日本語.jp"
     * and "президент.com" are ordinary, "pаypal.com" with a Cyrillic letter is not. Accented letters are Latin letters.
     * Based on Unicode UTS #39 ("highly restrictive") and Chrome's rules for showing international names.
     */
    fun trick(display: String): Trick? {
        val parts = display.split('.')
        val tld = parts.last()
        for (p in parts) {
            if (p.all { it.code < 128 }) continue
            val scripts = p.codePoints().toArray().map { UnicodeScript.of(it) }.filter { it != UnicodeScript.COMMON && it != UnicodeScript.INHERITED }.toSet()
            if (scripts.size > 1 && EAST_ASIAN.none { it.containsAll(scripts) } && !(scripts.size == 2 && UnicodeScript.LATIN in scripts && scripts.none { it in LIKE_LATIN }))
                return Trick.MIXED_SCRIPTS
            if (p !== tld && tld.all { it.code < 128 } && tld !in OWN_SCRIPT_TLDS && scripts.size == 1 && scripts.first() in LIKE_LATIN && plainLetters(p).let { s -> s.all { it.code < 128 } })
                return Trick.IMITATES_LATIN
        }
        return null
    }

    /** What a name looks like at a glance: look-alike letters and accents replaced by plain Latin letters. */
    fun plainLetters(display: String): String {
        val sb = StringBuilder(display.length)
        for (c in Normalizer.normalize(display, Normalizer.Form.NFD)) {
            if (Character.getType(c) == Character.NON_SPACING_MARK.toInt()) continue
            sb.append(TextNormalizer.CONFUSABLES[c] ?: LATIN_LIKE[c] ?: c.toString())
        }
        return sb.toString().lowercase(Locale.ROOT)
    }
    private val LATIN_LIKE = mapOf('ı' to "i", 'ł' to "l", 'ø' to "o", 'đ' to "d", 'ħ' to "h", 'ŧ' to "t", 'ƅ' to "b", 'ӏ' to "l", 'ј' to "j", 'һ' to "h", 'ԛ' to "q", 'ԝ' to "w", 'ո' to "n", 'օ' to "o", 'ց' to "g")
}

/** RFC 3492. Android's own converter follows the older IDNA 2003 rules ("ß" becomes "ss"), which browsers no longer do. */
internal object Punycode {
    private const val BASE = 36; private const val T_MIN = 1; private const val T_MAX = 26

    private fun adapt(delta: Int, points: Int, first: Boolean): Int {
        var d = if (first) delta / 700 else delta / 2
        d += d / points
        var k = 0
        while (d > (BASE - T_MIN) * T_MAX / 2) { d /= BASE - T_MIN; k += BASE }
        return k + (BASE - T_MIN + 1) * d / (d + 38)
    }
    private fun threshold(k: Int, bias: Int) = (k - bias).coerceIn(T_MIN, T_MAX)
    private fun digit(d: Int) = if (d < 26) 'a' + d else '0' + (d - 26)

    fun encode(s: String): String? {
        val input = s.codePoints().toArray()
        if (input.size > 250) return null
        val out = StringBuilder()
        input.forEach { if (it < 128) out.append(it.toChar()) }
        val basic = out.length
        if (basic > 0) out.append('-')
        var n = 128; var delta = 0; var bias = 72; var done = basic
        while (done < input.size) {
            val m = input.filter { it >= n }.minOrNull() ?: return null
            if ((m - n).toLong() * (done + 1) + delta > Int.MAX_VALUE) return null
            delta += (m - n) * (done + 1); n = m
            for (c in input) {
                if (c < n) delta++
                if (c != n) continue
                var q = delta; var k = BASE
                while (true) {
                    val t = threshold(k, bias)
                    if (q < t) break
                    out.append(digit(t + (q - t) % (BASE - t))); q = (q - t) / (BASE - t); k += BASE
                }
                out.append(digit(q))
                bias = adapt(delta, done + 1, done == basic); delta = 0; done++
            }
            delta++; n++
        }
        return out.toString()
    }

    fun decode(s: String): String? {
        val cut = s.lastIndexOf('-')
        val out = ArrayList<Int>()
        if (cut > 0) s.substring(0, cut).forEach { out += it.code }
        var n = 128; var i = 0; var bias = 72; var at = if (cut > 0) cut + 1 else 0
        while (at < s.length) {
            val old = i; var w = 1L; var k = BASE; var v = i.toLong()
            while (true) {
                val c = s.getOrNull(at++) ?: return null
                val d = when (c) { in 'a'..'z' -> c - 'a'; in '0'..'9' -> c - '0' + 26; else -> return null }
                v += d * w
                if (v > Int.MAX_VALUE) return null
                val t = threshold(k, bias)
                if (d < t) break
                w *= BASE - t; k += BASE
                if (w > Int.MAX_VALUE) return null
            }
            i = v.toInt()
            bias = adapt(i - old, out.size + 1, old == 0)
            n += i / (out.size + 1); i %= out.size + 1
            if (n > 0x10FFFF || n in 0xD800..0xDFFF) return null
            out.add(i++, n)
        }
        return StringBuilder().apply { out.forEach { appendCodePoint(it) } }.toString()
    }
}
