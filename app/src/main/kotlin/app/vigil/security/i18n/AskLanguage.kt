package app.vigil.security.i18n

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.text.Normalizer
import java.util.Locale

/**
 * Lets the on-phone assistant answer questions asked in another language. Its rules and its search are English, so a
 * question is first put into the English words those rules know, from a phrase list in `assets/i18n/ask-<code>.json`.
 * This is a word-for-word key, not a translation: "me hackearon la cuenta" becomes "my account was hacked".
 *
 * A question with too few known words is passed on unchanged, so the assistant says that it does not know instead of
 * answering something else. The text of a pasted message is never touched: only the words in front of it are.
 */
class AskLanguage private constructor(
    private val phrases: Map<String, String>,
    private val ignore: Set<String>,
    /** Openers of a pasted message ("revisar mensaje") with the English one the assistant looks for. */
    private val openers: Map<String, String>,
) {
    private val longest = phrases.keys.maxOfOrNull { it.count { c -> c == ' ' } + 1 } ?: 1
    @Volatile private var last: Pair<String, String>? = null

    fun toEnglish(question: String): String {
        val colon = question.indexOf(':')
        if (colon in 1..60) openers[clean(question.substring(0, colon))]?.let { opener ->
            return (opener + ": " + question.substring(colon + 1).trimStart()).also { last = it to question }
        }
        if (question.length > 600) return question
        // A web address stays exactly as it was typed: its letters matter, and "https" in it is not a question about https.
        val addresses = ArrayList<String>()
        val words = clean(ADDRESS.replace(question) { addresses += it.value; " ${addresses.size - 1}$KEPT " }).split(' ').filter { it.isNotEmpty() }
        if (words.isEmpty()) return question
        val out = ArrayList<String>()
        var known = 0
        var unknown = 0
        var i = 0
        while (i < words.size) {
            var step = 0
            for (n in minOf(longest, words.size - i) downTo 1) {
                val english = phrases[words.subList(i, i + n).joinToString(" ")] ?: continue
                if (english.isNotEmpty()) out += english
                known += n; step = n
                break
            }
            if (step == 0) {
                step = 1
                if (words[i].endsWith(KEPT)) out += addresses.getOrNull(words[i].removeSuffix(KEPT).toIntOrNull() ?: -1) ?: words[i]
                else if (words[i] !in ignore) { out += words[i]; if (words[i].none { it.isDigit() }) unknown++ }
            }
            i += step
        }
        if (known == 0 || unknown > known) return question
        return (out.joinToString(" ") + if ('?' in question) "?" else "").also { last = it to question }
    }

    fun original(english: String): String = last?.takeIf { it.first == english }?.second ?: english

    companion object {
        private val MARKS = Regex("\\p{Mn}+")
        private val ADDRESS = Regex("\\S*://\\S+|\\bwww\\.\\S+", RegexOption.IGNORE_CASE)
        private const val KEPT = "@kept"
        private val SPACES = Regex("\\s+")

        /** Lower case, no accents, no punctuation except what belongs to addresses and numbers. People often type without accents. */
        internal fun clean(s: String): String = Normalizer.normalize(s.lowercase(Locale.ROOT), Normalizer.Form.NFD).replace(MARKS, "")
            .map { if (it.isLetterOrDigit() || it in "@+$/-_") it else if (it == '.') '.' else ' ' }.joinToString("")
            .replace(Regex("\\.(?=\\s|$)"), " ").replace(SPACES, " ").trim()

        fun parse(json: String): AskLanguage {
            val root = Json.parseToJsonElement(json) as JsonObject
            fun map(name: String): Map<String, String> = HashMap<String, String>().apply {
                // "phrase | another way to say it": "english"
                for ((k, v) in root[name]?.jsonObject.orEmpty()) for (p in k.split('|')) put(clean(p), v.jsonPrimitive.contentOrNull.orEmpty())
            }
            return AskLanguage(map("phrases"), root["ignore"]?.jsonArray.orEmpty().mapNotNull { it.jsonPrimitive.contentOrNull }.flatMap { it.split(' ') }.map { clean(it) }.toSet(), map("openers"))
        }
    }
}
