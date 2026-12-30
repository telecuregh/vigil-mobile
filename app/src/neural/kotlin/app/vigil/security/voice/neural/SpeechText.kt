package app.vigil.security.voice.neural

/*
 * Turns a reply into what the natural voice can say. Nothing from Android, so it is tested.
 *
 * The engine drops any English word it does not have, and any digit, without saying so. In a warning that can turn the
 * meaning around, so everything is checked first: what cannot be said completely is left to the phone's own voice.
 */
object SpeechText {
    /** One piece per sentence, so the first can play while the next is made. Very long ones are cut at a comma or a space. */
    fun sentences(text: String, max: Int = 220): List<String> {
        val out = ArrayList<String>()
        var held = ""
        for (part in text.split(Regex("""(?<=[.!?…])\s+|\n+"""))) {
            var s = (if (held.isEmpty()) part else "$held $part").trim()
            held = ""
            if (s.isEmpty()) continue
            // "Hi." on its own makes a clipped, hurried sound.
            if (s.length < 12) { held = s; continue }
            while (s.length > max) {
                val head = s.take(max)
                val cut = head.indexOfLast { it == ',' || it == ';' || it == ':' }.takeIf { it > max / 3 } ?: head.lastIndexOf(' ').takeIf { it > 0 } ?: (max - 1)
                out += s.take(cut + 1).trim()
                s = s.drop(cut + 1).trim()
            }
            if (s.isNotEmpty()) out += s
        }
        if (held.isNotEmpty()) out += held
        return out
    }
}

/**
 * English to sound symbols, from the engine's own word list. The list holds mostly base words, so "apps", "opened" and
 * "arriving" are made from "app", "open" and "arrive" by the usual rules.
 */
object EnglishSpeech {
    /** Letter names. */
    private val LETTERS = listOf("ˈA", "bˈi", "sˈi", "dˈi", "ˈi", "ˈɛf", "ʤˈi", "ˈAʧ", "ˈI", "ʤˈA", "kˈA", "ˈɛl", "ˈɛm", "ˈɛn",
        "ˈO", "pˈi", "kjˈu", "ˈɑɹ", "ˈɛs", "tˈi", "jˈu", "vˈi", "dˈʌbᵊlju", "ˈɛks", "wˈI", "zˈi")
    /** Words this app says that the list does not have. */
    private val OURS = mapOf("amdan" to "ˈæmdæn", "smishing" to "smˈɪʃɪŋ", "quishing" to "kwˈɪʃɪŋ", "vishing" to "vˈɪʃɪŋ",
        "stalkerware" to "stˈɔkəɹwˌɛɹ", "spyware" to "spˈIwˌɛɹ", "passkey" to "pˈæskˌi", "deepfake" to "dˈipfˌAk", "gov" to "ɡˈʌv",
        "gmail" to "ʤˈimˌAl", "whatsapp" to "wˈʌtsˌæp", "lookup" to "lˈʊkˌʌp", "lookalike" to "lˈʊkəlˌIk", "payee" to "pAˈi",
        "autofill" to "ˈɔtOfˌɪl", "config" to "kˈɑnfɪɡ", "microsoft" to "mˈIkɹOsˌɔft", "wireguard" to "wˈIəɹɡˌɑɹd", "liveness" to "lˈIvnəs",
        "paypal" to "pˈApˌæl", "firefox" to "fˈIəɹfˌɑks", "icloud" to "ˈIklˌWd", "itunes" to "ˈItˌunz", "wifi" to "wˈIfˌI",
        "blocklist" to "blˈɑklˌɪst", "samsung" to "sˈæmsˌʌŋ", "dropbox" to "dɹˈɑpbˌɑks", "onedrive" to "wˈʌndɹˌIv", "fedex" to "fˈɛdˌɛks")
    /** Said letter by letter although the word list may have them as a word. */
    private val SPELLED = setOf("VPN", "SMS", "URL", "APK", "OTP", "QR", "USB", "GPS", "AI", "IP", "ID", "PC", "OK")

    /** The word list: a word, then its sounds with spaces between them. */
    fun words(lexicon: Sequence<String>): Map<String, String> {
        val out = HashMap<String, String>(250_000)
        for (line in lexicon) {
            val cut = line.indexOf(' ')
            if (cut > 0) out[line.substring(0, cut).lowercase()] = line.substring(cut + 1).replace(" ", "")
        }
        return out
    }

    /** [sentence] as sound symbols, or null when some part of it cannot be said. */
    fun prepare(sentence: String, known: (String) -> String?): String? {
        val text = numbers(sentence.replace('’', '\'').replace('‘', '\'').replace("&", " and ").replace("+", " plus "))
        val out = StringBuilder()
        var at = 0
        for (m in Regex("""\p{L}[\p{L}\p{M}']*(?:-\p{L}[\p{L}\p{M}']*)*""").findAll(text)) {
            val between = punctuation(text.substring(at, m.range.first)) ?: return null
            // "Wi-Fi" is one entry of the word list; most other joined words are looked up part by part.
            val joined = if ('-' in m.value) known(m.value.lowercase()) else null
            out.append(between).append(joined ?: m.value.split('-').map { word(it, known) ?: return null }.joinToString(" "))
            at = m.range.last + 1
        }
        out.append(punctuation(text.substring(at)) ?: return null)
        return out.toString().replace(Regex(" {2,}"), " ").replace(Regex(" (?=[.,!?;:])"), "").trim().takeIf { s -> s.any { it.isLetter() } }
    }

    /** Marks the voice pauses at are kept, joiners become a space, and anything that carries meaning refuses. */
    private fun punctuation(s: String): String? {
        val out = StringBuilder()
        for (c in s) when {
            c in ".,!?;:" -> out.append(c)
            c.isWhitespace() || c in "-/_()[]{}\"'“”«»•·*—–…|" -> out.append(' ')
            // Emoji and the like are not words.
            Character.isSurrogate(c) || Character.getType(c).toByte() == Character.OTHER_SYMBOL || c == '\uFE0F' || c == '\u200D' -> out.append(' ')
            else -> return null
        }
        return out.toString()
    }

    private fun word(w: String, known: (String) -> String?): String? {
        fun spelled(s: String) = s.lowercase().map { LETTERS[it - 'a'] }.joinToString(" ")
        val latin = w.all { it in 'a'..'z' || it in 'A'..'Z' }
        if (latin && w in SPELLED) return spelled(w)
        val lower = w.lowercase().trim('\'')
        fun base(x: String) = OURS[x] ?: known(x)
        (base(lower) ?: inflected(lower, ::base))?.let { return it }
        // An abbreviation the list does not have, such as "DNS", or its plural "APKs".
        val stem = w.removeSuffix("s")
        return if (latin && stem.length in 1..5 && stem.all { it.isUpperCase() }) spelled(stem) + (if (stem != w) "ᵻz" else "") else null
    }

    private fun inflected(w: String, base: (String) -> String?): String? {
        fun of(vararg stems: String) = stems.firstNotNullOfOrNull { if (it.length > 1) base(it) else null }
        /** "stopped" comes from "stop". */
        fun single(s: String) = if (s.length > 2 && s[s.length - 1] == s[s.length - 2]) s.dropLast(1) else ""
        fun plural(sounds: String) = sounds + when (sounds.last()) { 'p', 't', 'k', 'f', 'θ' -> "s"; 's', 'z', 'ʃ', 'ʒ', 'ʧ', 'ʤ' -> "ᵻz"; else -> "z" }
        fun past(sounds: String) = sounds + when (sounds.last()) { 't', 'd' -> "ᵻd"; 'p', 'k', 'f', 'θ', 'ʃ', 's', 'ʧ' -> "t"; else -> "d" }
        return when {
            w.endsWith("'s") -> of(w.dropLast(2))?.let(::plural)
            w.endsWith("ies") -> of(w.dropLast(3) + "y", w.dropLast(1))?.let(::plural)
            w.endsWith("s") -> (of(w.dropLast(1)) ?: if (w.endsWith("es")) of(w.dropLast(2)) else null)?.let(::plural)
            w.endsWith("ied") -> of(w.dropLast(3) + "y", w.dropLast(1))?.let(::past)
            w.endsWith("ed") -> of(w.dropLast(1), w.dropLast(2), single(w.dropLast(2)))?.let(::past)
            w.endsWith("ing") -> of(w.dropLast(3) + "e", w.dropLast(3), single(w.dropLast(3)))?.let { it + "ɪŋ" }
            else -> null
        }
    }

    private val ONES = "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split(' ')
    private val TENS = "twenty thirty forty fifty sixty seventy eighty ninety".split(' ')

    fun cardinal(n: Long): String = when {
        n < 20 -> ONES[n.toInt()]
        n < 100 -> TENS[(n / 10 - 2).toInt()] + if (n % 10 > 0) " " + ONES[(n % 10).toInt()] else ""
        n < 1_000 -> ONES[(n / 100).toInt()] + " hundred" + if (n % 100 > 0) " " + cardinal(n % 100) else ""
        n < 1_000_000 -> cardinal(n / 1_000) + " thousand" + if (n % 1_000 > 0) " " + cardinal(n % 1_000) else ""
        n < 1_000_000_000 -> cardinal(n / 1_000_000) + " million" + if (n % 1_000_000 > 0) " " + cardinal(n % 1_000_000) else ""
        else -> cardinal(n / 1_000_000_000) + " billion" + if (n % 1_000_000_000 > 0) " " + cardinal(n % 1_000_000_000) else ""
    }

    private fun ordinal(n: Long): String {
        val words = cardinal(n).split(' ')
        val last = words.last()
        val changed = mapOf("one" to "first", "two" to "second", "three" to "third", "five" to "fifth", "eight" to "eighth", "nine" to "ninth", "twelve" to "twelfth")[last]
            ?: if (last.endsWith("y")) last.dropLast(1) + "ieth" else last + "th"
        return (words.dropLast(1) + changed).joinToString(" ")
    }

    private fun year(n: Int) = when {
        n % 1000 < 10 -> cardinal(n.toLong())
        n % 100 == 0 -> cardinal((n / 100).toLong()) + " hundred"
        n % 100 < 10 -> cardinal((n / 100).toLong()) + " oh " + ONES[n % 100]
        else -> cardinal((n / 100).toLong()) + " " + cardinal((n % 100).toLong())
    }

    private fun digits(s: String) = s.map { ONES[it - '0'] }.joinToString(" ")
    private fun whole(s: String): String {
        val d = s.replace(",", "")
        // Long runs and leading zeros are codes, not amounts.
        return if (d.length > 12 || (d.length > 1 && d[0] == '0')) digits(d) else cardinal(d.toLong())
    }
    private const val NUMBER = """\d{1,3}(?:,\d{3})+|\d+"""

    fun numbers(text: String): String {
        var s = Regex("""\$\s?($NUMBER)(?:\.(\d\d))?(?!\d)""").replace(text) { m ->
            val d = m.groupValues[1]; val c = m.groupValues[2]
            " " + whole(d) + (if (d == "1") " dollar" else " dollars") + (if (c.isNotEmpty() && c != "00") " and " + cardinal(c.toLong()) + " cents" else "") + " "
        }
        s = Regex("""(?<!\d)([01]?\d|2[0-3]):([0-5]\d)(?!\d)""").replace(s) { m ->
            val h = m.groupValues[1].toLong(); val min = m.groupValues[2].toInt()
            " " + cardinal(h) + (when { min == 0 -> " o'clock"; min < 10 -> " oh " + ONES[min]; else -> " " + cardinal(min.toLong()) }) + " "
        }
        s = Regex("""(?<!\d)(\d+)(st|nd|rd|th)\b""").replace(s) { " " + ordinal(it.groupValues[1].take(12).toLong()) + " " }
        s = s.replace(Regex("""(\d)\s?%"""), "$1 percent ")
        s = Regex("""(?<![\d.,])(?:19|20)\d\d(?![\d]|[.,]\d)""").replace(s) { " " + year(it.value.toInt()) + " " }
        s = Regex("""($NUMBER)((?:\.\d+)*)""").replace(s) { m ->
            " " + whole(m.groupValues[1]) + m.groupValues[2].split('.').drop(1).joinToString("") { " point " + digits(it) } + " "
        }
        return s
    }
}
