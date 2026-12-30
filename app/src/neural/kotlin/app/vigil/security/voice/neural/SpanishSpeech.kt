package app.vigil.security.voice.neural

/*
 * Spanish to sound symbols, by rule. The engine has no Spanish word list and, since sherpa-onnx 2.0, no eSpeak, so it
 * is handed the sounds. Spanish spelling tells them almost completely; these are the Latin American ones (c and z as s),
 * written the way eSpeak writes them, which is what the voice learned from. Pure, so it is tested.
 */
object SpanishSpeech {
    private const val VOWELS = "aeiouáéíóúü"
    private const val ACCENTED = "áéíóú"
    private val UNSTRESSED = setOf("el", "la", "los", "las", "un", "de", "del", "al", "en", "y", "o", "a", "que", "se", "me", "te",
        "le", "les", "lo", "su", "sus", "mi", "mis", "tu", "tus", "con", "por", "sin", "para", "ni", "si")
    /** Borrowed words Spanish speakers do not read by Spanish rules. */
    private val BORROWED = mapOf("wifi" to "wˈaɪfaɪ", "wi" to "wˈaɪ", "fi" to "fˈaɪ", "bluetooth" to "blˈutuθ", "online" to "ˈonlaɪn",
        "email" to "imˈeɪl", "whatsapp" to "wˈasap", "google" to "ɡˈuɣel", "app" to "ˈap")
    private val SPELLED = setOf("VPN", "SMS", "URL", "APK", "OTP", "QR", "USB", "GPS", "IA", "IP", "ID", "PC")
    private val LETTERS = listOf("a", "be", "se", "de", "e", "efe", "je", "ache", "i", "jota", "ka", "ele", "eme", "ene", "o", "pe",
        "cu", "erre", "ese", "te", "u", "uve", "doble uve", "equis", "ye", "seta")

    /** The sounds of [sentence], or null when it holds something these rules cannot say. */
    fun phonemes(sentence: String): String? {
        val text = numbers(sentence.lowercaseKeepingAbbreviations()).replace("&", " y ")
        val out = StringBuilder()
        /** The last sound since a pause; several Spanish consonants change with it. */
        var before: Char? = null
        for (m in Regex("""\p{L}+|[^\p{L}]""").findAll(text)) {
            val token = m.value
            if (!token[0].isLetter()) {
                val c = token[0]
                when {
                    c in ".,!?;:" -> { while (out.endsWith(" ")) out.setLength(out.length - 1); out.append(c); before = null }
                    c.isWhitespace() || c in "-/_()[]{}\"'“”‘’«»•·*—–…|¿¡" -> if (out.isNotEmpty() && !out.endsWith(" ")) out.append(' ')
                    Character.isSurrogate(c) || Character.getType(c).toByte() == Character.OTHER_SYMBOL || c == '\uFE0F' || c == '\u200D' -> Unit
                    c.isDigit() -> return null
                    else -> return null
                }
                continue
            }
            val words = if (token in SPELLED) token.map { LETTERS[it - 'A'] } else listOf(token.lowercase())
            for ((i, w) in words.withIndex()) {
                if (i > 0) out.append(' ')
                val sounds = BORROWED[w] ?: word(w, before) ?: return null
                out.append(sounds)
                before = sounds.lastOrNull() ?: before
            }
        }
        return out.toString().trim().takeIf { s -> s.any { it.isLetter() } }
    }

    private fun String.lowercaseKeepingAbbreviations() = Regex("""\p{L}+""").replace(this) { if (it.value in SPELLED) it.value else it.value.lowercase() }

    private class Sound(var text: String, val vowel: Char? = null) { var stressed = false }

    private fun word(w: String, previous: Char?): String? {
        if (w == "y") return "i"
        if (!w.all { it in VOWELS || it in "bcdfghjklmnñpqrstvwxyz" }) return null
        val sounds = ArrayList<Sound>()
        var i = 0
        fun last(): Char? = sounds.lastOrNull()?.text?.lastOrNull() ?: previous
        fun next(k: Int = 1) = w.getOrNull(i + k)
        while (i < w.length) {
            val c = w[i]
            var used = 1
            fun add(s: String) { sounds += Sound(s) }
            when (c) {
                in VOWELS -> sounds += Sound(c.toString(), c)
                'b', 'v' -> add(if (last() == null || last() == 'm' || last() == 'n') "b" else "β")
                'd' -> add(if (last() == null || last() == 'n' || last() == 'l') "d" else "ð")
                'c' -> when (next()) {
                    'h' -> { add("ʧ"); used = 2 }
                    'e', 'i', 'é', 'í' -> add("s")
                    else -> add("k")
                }
                'g' -> {
                    if (next()?.let { it in "eiéí" } == true) add("x") else {
                        add(if (last() == null || last() == 'n') "ɡ" else "ɣ")
                        if (next() == 'u' && next(2)?.let { it in "eiéí" } == true) used = 2
                    }
                }
                'q' -> { add("k"); if (next() == 'u') used = 2 }
                'h' -> Unit
                'j' -> add("x")
                'l' -> if (next() == 'l') { add("ʝ"); used = 2 } else add("l")
                'ñ' -> add("ɲ")
                'r' -> if (next() == 'r') { add("r"); used = 2 } else add(if (i == 0 || w[i - 1] in "lns") "r" else "ɾ")
                'x' -> add(if (w.startsWith("méxic") || w.startsWith("mexic")) "x" else "ks")
                'z' -> add("s")
                // "yo" has the consonant; "hay", "muy" end in the vowel.
                'y' -> if (next()?.let { it in VOWELS } == true) add("ʝ") else sounds += Sound("i", 'i')
                'w' -> add("w")
                else -> add(c.toString())
            }
            i += used
        }
        // A weak vowel beside another vowel slides into it: "bue-no", "ai-re". An accent keeps it apart: "dí-a".
        fun weak(s: Sound?) = s?.vowel != null && s.vowel in "iuü"
        fun plain(c: Char) = when (c) { 'á' -> 'a'; 'é' -> 'e'; 'í' -> 'i'; 'ó' -> 'o'; 'ú', 'ü' -> 'u'; else -> c }
        val glide = BooleanArray(sounds.size)
        for (k in sounds.indices) {
            val s = sounds[k]
            if (s.vowel == null) continue
            s.text = plain(s.vowel).toString()
            if (!weak(s)) continue
            val after = sounds.getOrNull(k + 1)
            val behind = sounds.getOrNull(k - 1)
            if (after?.vowel != null) { glide[k] = true; s.text = if (s.text == "i") "j" else "w" }
            else if (behind?.vowel != null && !glide[k - 1]) { glide[k] = true; s.text = if (s.text == "i") "ɪ" else "ʊ" }
        }
        val nuclei = sounds.indices.filter { sounds[it].vowel != null && !glide[it] }
        if (nuclei.isNotEmpty() && w !in UNSTRESSED) {
            val marked = nuclei.firstOrNull { sounds[it].vowel!! in ACCENTED }
            val last = w.last()
            val stressed = marked ?: if (nuclei.size > 1 && (last in VOWELS || last == 'n' || last == 's')) nuclei[nuclei.size - 2] else nuclei.last()
            sounds[stressed].stressed = true
        }
        return sounds.joinToString("") { (if (it.stressed) "ˈ" else "") + it.text }
    }

    private val SMALL = ("cero uno dos tres cuatro cinco seis siete ocho nueve diez once doce trece catorce quince dieciséis " +
        "diecisiete dieciocho diecinueve veinte veintiuno veintidós veintitrés veinticuatro veinticinco veintiséis veintisiete veintiocho veintinueve").split(' ')
    private val TENS = "treinta cuarenta cincuenta sesenta setenta ochenta noventa".split(' ')
    private val HUNDREDS = "ciento doscientos trescientos cuatrocientos quinientos seiscientos setecientos ochocientos novecientos".split(' ')

    fun cardinal(n: Long): String {
        fun short(s: String) = if (s.endsWith("veintiuno")) s.dropLast(3) + "ún" else if (s.endsWith("uno")) s.dropLast(1) else s
        return when {
            n < 30 -> SMALL[n.toInt()]
            n < 100 -> TENS[(n / 10 - 3).toInt()] + if (n % 10 > 0) " y " + SMALL[(n % 10).toInt()] else ""
            n == 100L -> "cien"
            n < 1_000 -> HUNDREDS[(n / 100 - 1).toInt()] + if (n % 100 > 0) " " + cardinal(n % 100) else ""
            n < 1_000_000 -> (if (n < 2_000) "mil" else short(cardinal(n / 1_000)) + " mil") + if (n % 1_000 > 0) " " + cardinal(n % 1_000) else ""
            else -> (if (n < 2_000_000) "un millón" else short(cardinal(n / 1_000_000)) + " millones") + if (n % 1_000_000 > 0) " " + cardinal(n % 1_000_000) else ""
        }
    }

    private fun digits(s: String) = s.map { SMALL[it - '0'] }.joinToString(" ")
    private fun whole(s: String) = if (s.length > 12 || (s.length > 1 && s[0] == '0')) digits(s) else cardinal(s.toLong())

    fun numbers(text: String): String {
        var s = Regex("""(?<!\d)([01]?\d|2[0-3]):([0-5]\d)(?!\d)""").replace(text) { m ->
            val min = m.groupValues[2].toInt()
            " " + cardinal(m.groupValues[1].toLong()) + (if (min == 0) "" else " y " + cardinal(min.toLong())) + " "
        }
        // Thousands are written 1,500 or 1.500 depending on the country.
        s = s.replace(Regex("""(?<=\d)[.,](?=\d{3}(?!\d))"""), "")
        s = s.replace(Regex("""\$\s?(\d+)"""), "$1 dólares")
        s = s.replace(Regex("""(\d)\s?%"""), "$1 por ciento")
        // "1 aviso" is "un aviso", "21 alertas" is "veintiuna alertas".
        s = Regex("""(?<![\d.,])(\d{0,9}1)(?= +(\p{L}+))""").replace(s) { m ->
            val n = m.groupValues[1].toLong()
            val word = m.groupValues[2]
            if (n % 100 == 11L || word in UNSTRESSED) m.value else {
                val spoken = cardinal(n)
                val feminine = word.removeSuffix("s").endsWith("a")
                spoken.dropLast(if (spoken.endsWith("veintiuno")) 3 else 1) + (if (feminine) { if (spoken.endsWith("veintiuno")) "una" else "a" } else if (spoken.endsWith("veintiuno")) "ún" else "")
            }
        }
        return Regex("""(\d+)((?:[.,]\d+)*)""").replace(s) { m ->
            " " + whole(m.groupValues[1]) + Regex("""[.,](\d+)""").findAll(m.groupValues[2]).joinToString("") { " punto " + digits(it.groupValues[1]) } + " "
        }
    }
}
