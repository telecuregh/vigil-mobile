package app.vigil.security.ml

import java.text.Normalizer

/**
 * Evasion normalisation. MIRROR of ml/features.py::normalize — keep in sync.
 * Defeats: Unicode compatibility forms (ﬁ, fullwidth), zero-width / bidi control characters,
 * Cyrillic/Greek look-alike letters, repeated-character padding, and in-word leetspeak (acc0unt, p@ssword).
 */
object TextNormalizer {
    val CONFUSABLES: Map<Char, String> = mapOf('а' to "a", 'е' to "e", 'о' to "o", 'р' to "p", 'с' to "c", 'х' to "x", 'у' to "y", 'і' to "i", 'ѕ' to "s", 'ԁ' to "d", 'ɡ' to "g", 'ⅼ' to "l", 'ո' to "n", 'ս' to "u",
        'ա' to "a", 'ο' to "o", 'ν' to "v", 'α' to "a", 'ρ' to "p", 'τ' to "t", 'ι' to "i", 'κ' to "k", 'ⲟ' to "o", 'ɑ' to "a", 'ϲ' to "c", 'ʏ' to "y", 'ꓲ' to "l", 'ꭱ' to "r", 'ꮪ' to "s",
        'А' to "A", 'В' to "B", 'Е' to "E", 'К' to "K", 'М' to "M", 'Н' to "H", 'О' to "O", 'Р' to "P", 'С' to "C", 'Т' to "T", 'Х' to "X", 'Ι' to "I", 'Ο' to "O", 'Ρ' to "P", 'Τ' to "T", 'Κ' to "K", 'Α' to "A", 'Β' to "B", 'Ε' to "E", 'Ζ' to "Z", 'Η' to "H", 'Μ' to "M", 'Ν' to "N", 'Υ' to "Y", 'Χ' to "X",
        'ℓ' to "l", 'ⅰ' to "i", 'ⅴ' to "v", 'ⅹ' to "x", '¡' to "i", '|' to "l", 'ß' to "ss", '€' to "e", '£' to "l")
    private val LEET = mapOf('0' to 'o', '1' to 'l', '3' to 'e', '4' to 'a', '5' to 's', '7' to 't', '@' to 'a', '$' to 's', '!' to 'i')
    private val REPEAT = Regex("(.)\\1{2,}", RegexOption.DOT_MATCHES_ALL)

    fun normalize(text: String): String {
        var t = Normalizer.normalize(text, Normalizer.Form.NFKC)
        val sb = StringBuilder(t.length)
        for (c in t) {
            if (Character.getType(c) == Character.FORMAT.toInt()) continue
            val m = CONFUSABLES[c]
            if (m != null) sb.append(m) else sb.append(c)
        }
        t = REPEAT.replace(sb.toString(), "$1$1")
        val out = StringBuilder(t.length)
        val n = t.length
        for (i in 0 until n) {
            val c = t[i]
            val l = LEET[c]
            if (l != null && i > 0 && i < n - 1 && t[i - 1].isLetter() && t[i + 1].isLetter()) out.append(l) else out.append(c)
        }
        return out.toString()
    }
}
