package app.vigil.security.ml

import java.util.Locale
import kotlin.math.sqrt

/** MIRROR of ml/features.py::text_features_hashed. Keep in sync. */
object TextFeaturizer {
    const val N_HASH = 1 shl 16

    fun fnv1a32(s: String): Int {
        var h = 0x811C9DC5.toInt()
        for (b in s.toByteArray(Charsets.UTF_8)) { h = h xor (b.toInt() and 0xFF); h *= 0x01000193 }
        return h
    }
    private fun idx(f: String) = ((fnv1a32(f).toLong() and 0xFFFFFFFFL) % N_HASH).toInt()

    private val TOKEN = Regex("[\\p{L}\\p{N}_]+")
    val URL = Regex("(https?://|www\\.)\\S+|\\b[a-z0-9-]+\\.(com|net|org|xyz|top|ru|cn|info|link|click|site|online|shop|app|io|co|me|ly|gl|tk|ml|ga|cf|gq|buzz|club|icu|live|vip|work|cam|rest|zip|mov)(/\\S*)?", RegexOption.IGNORE_CASE)
    val SHORT = Regex("\\b(bit\\.ly|tinyurl\\.com|t\\.co|goo\\.gl|is\\.gd|cutt\\.ly|rb\\.gy|shorturl\\.at|tiny\\.cc|ow\\.ly|buff\\.ly|rebrand\\.ly|s\\.id|v\\.gd|t\\.ly|wa\\.me)\\b", RegexOption.IGNORE_CASE)
    val PHONE = Regex("(\\+?\\d[\\d\\s().-]{7,}\\d)")
    val MONEY = Regex("([$€£¥₹₦₱₩₪₫฿]\\s?\\d|\\d\\s?(usd|eur|gbp|inr|ngn|php|idr|brl|mxn|zar|kes|ghs|aud|cad|dollars|euros|pounds|rupees|naira|pesos|reais|btc|eth|usdt))", RegexOption.IGNORE_CASE)
    val OTP = Regex("\\b\\d{4,8}\\b")
    private val WS = Regex("\\s+")

    fun tokens(text: String): List<String> = TOKEN.findAll(text.lowercase(Locale.ROOT)).map { it.value }.toList()

    fun features(raw: String): Map<Int, Float> {
        val feats = HashSet<String>()
        val text = TextNormalizer.normalize(raw)
        val low = text.lowercase(Locale.ROOT)
        val toks = tokens(text)
        for (t in toks) feats.add("w:$t")
        for (i in 0 until toks.size - 1) feats.add("b:${toks[i]}_${toks[i + 1]}")
        val collapsed = low.replace(WS, " ").trim()
        for (i in 0 until collapsed.length - 3) {
            val g = collapsed.substring(i, i + 4)
            if (g.count { it == ' ' } > 1) continue
            feats.add("c:$g")
        }
        if (URL.containsMatchIn(low)) feats.add("__URL__")
        if (SHORT.containsMatchIn(low)) feats.add("__SHORTURL__")
        if (PHONE.containsMatchIn(text)) feats.add("__PHONE__")
        if (MONEY.containsMatchIn(text)) feats.add("__MONEY__")
        if (OTP.containsMatchIn(text)) feats.add("__CODE__")
        val letters = text.filter { it.isLetter() }
        if (letters.length > 20 && letters.count { it.isUpperCase() }.toFloat() / letters.length > 0.3f) feats.add("__CAPS__")
        if (text.count { it == '!' } >= 2) feats.add("__EXCL__")
        if (text.length > 300) feats.add("__LONG__")
        if (toks.size < 4) feats.add("__TINY__")
        val v = (1.0 / sqrt(maxOf(1, feats.size).toDouble())).toFloat()
        val out = HashMap<Int, Float>()
        for (f in feats) { val i = idx(f); out[i] = (out[i] ?: 0f) + v }
        return out
    }
}
