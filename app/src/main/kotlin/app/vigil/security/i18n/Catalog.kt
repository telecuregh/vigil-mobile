package app.vigil.security.i18n

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/**
 * One language, read from `assets/i18n/<code>.json`. Adding a language means adding such a file and a line in
 * [Languages]; no other code changes.
 *
 * The English text itself is the key. A key with `{0}`, `{1}` stands for a sentence built in code, such as
 * "{0} calls blocked", and matches every sentence of that shape. A value is either the translation or, for languages
 * where the wording depends on a number, an object: `{"by": 0, "one": "…", "few": "…", "other": "…"}`.
 */
class Catalog internal constructor(
    val code: String,
    internal val exact: Map<String, String>,
    /**
     * Short words and phrases that may also be translated inside a sentence ("Call screening", "a scam message{0}").
     * Anything else inside a sentence is left as it is.
     */
    internal val terms: Set<String>,
    internal val phrases: TemplateIndex,
    internal val templates: TemplateIndex,
    /** Small spelling rules of the language, applied to finished sentences ("y" before an i-sound becomes "e"). */
    internal val fixes: List<Pair<Regex, String>>,
) {
    /** The same short words in lower case, for labels that code shows in another case. */
    internal val folded: Map<String, String> = HashMap<String, String>().apply {
        for ((k, v) in exact) if (k.length <= 40 && k.count { it == ' ' } < 4) putIfAbsent(k.lowercase(), v)
    }
    val size: Int get() = exact.size + templates.size

    internal class Plural(val by: Int, val forms: Map<String, String>)

    companion object {
        private val HOLE = Regex("\\{(\\d+)\\}")

        fun parse(json: String): Catalog {
            val root = Json.parseToJsonElement(json) as JsonObject
            val code = (root["language"] as? JsonPrimitive)?.contentOrNull ?: error("language missing")
            val exact = HashMap<String, String>(10_000)
            val templates = ArrayList<Template>()
            for ((key, value) in root["text"] as? JsonObject ?: JsonObject(emptyMap())) {
                val forms = forms(value) ?: continue
                val text = forms["other"] ?: continue
                val number = ((value as? JsonObject)?.get("by") as? JsonPrimitive)?.contentOrNull?.toIntOrNull() ?: 0
                if (HOLE.containsMatchIn(key)) templates += Template.of(key, text, if (forms.size > 1) Plural(number, forms) else null)
                else exact[key] = text
            }
            val terms = (root["terms"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.toHashSet()
            val fixes = (root["fixes"] as? JsonArray).orEmpty().mapNotNull { rule ->
                val pair = (rule as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                if (pair?.size == 2) Regex(pair[0]) to pair[1] else null
            }
            return Catalog(code, exact, terms, TemplateIndex(templates.filter { it.key in terms }), TemplateIndex(templates), fixes)
        }

        private fun forms(value: JsonElement): Map<String, String>? = when (value) {
            is JsonPrimitive -> value.contentOrNull?.takeIf { it.isNotBlank() }?.let { mapOf("other" to it) }
            is JsonObject -> value.filterKeys { it != "by" }.mapValues { (it.value as? JsonPrimitive)?.contentOrNull.orEmpty() }
            else -> null
        }
    }
}

/** A sentence with holes, split into the fixed text around them. */
internal class Template(
    val key: String,
    /** Fixed text before, between and after the holes: one more than there are holes. */
    val fixed: Array<String>,
    /** Which placeholder each hole is, in the order they appear in English. */
    val holes: IntArray,
    /** True where English puts the value in quotation marks: always somebody's own words or a name, so never translated. */
    val quoted: BooleanArray,
    val text: String,
    val plural: Catalog.Plural?,
    val letters: Int,
) {
    /** True where nothing separates the value from the word before it ("Verified by Vigil{0}"): such a value may be empty. */
    val glued = BooleanArray(holes.size) { i -> fixed[i].lastOrNull()?.let { it.isLetterOrDigit() || it == ')' || it == '.' } == true }
    val words: Set<String> = fixed.flatMapTo(HashSet()) { wordsOf(it, whole = true) }

    /** The values in the holes, or null when [s] is not this sentence. The shortest value is tried first. */
    fun match(s: String): Array<String>? {
        if (!s.startsWith(fixed[0]) || !s.endsWith(fixed.last())) return null
        val out = Array(holes.size) { "" }
        return if (fill(s, 0, fixed[0].length, out)) out else null
    }

    private fun fill(s: String, hole: Int, from: Int, out: Array<String>): Boolean {
        val next = fixed[hole + 1]
        if (hole == holes.size - 1) {
            val end = s.length - next.length
            if (end < from) return false
            out[hole] = s.substring(from, end)
            return true
        }
        var at = s.indexOf(next, from)
        var tries = 0
        while (at >= 0 && tries++ < MAX_TRIES) {
            out[hole] = s.substring(from, at)
            if (fill(s, hole + 1, at + next.length, out)) return true
            at = s.indexOf(next, at + 1)
        }
        return false
    }

    companion object {
        private const val MAX_TRIES = 40
        private val HOLE = Regex("\\{(\\d+)\\}")

        fun of(key: String, text: String, plural: Catalog.Plural? = null): Template {
            val fixed = ArrayList<String>()
            val holes = ArrayList<Int>()
            var last = 0
            for (m in HOLE.findAll(key)) { fixed += key.substring(last, m.range.first); holes += m.groupValues[1].toInt(); last = m.range.last + 1 }
            fixed += key.substring(last)
            val quoted = BooleanArray(holes.size) { i ->
                val before = fixed[i].lastOrNull(); val after = fixed[i + 1].firstOrNull()
                (before == '"' || before == '“' || before == '\'' || before == '`') && (after == '"' || after == '”' || after == '\'' || after == '`')
            }
            return Template(key, fixed.toTypedArray(), holes.toIntArray(), quoted, text, plural, fixed.sumOf { f -> f.count { it.isLetter() } })
        }
    }
}

/**
 * Finds the templates that could match a sentence without trying them all. Each template is filed under its rarest
 * word, so a sentence is only compared with the few templates whose rarest word it contains.
 */
internal class TemplateIndex(all: List<Template>) {
    val size = all.size
    private val byWord = HashMap<String, MutableList<Template>>()
    private val wordless = ArrayList<Template>()

    init {
        val count = HashMap<String, Int>()
        for (t in all) for (w in t.words) count.merge(w, 1, Int::plus)
        for (t in all) {
            val key = t.words.minByOrNull { count[it] ?: 0 }
            if (key == null) wordless += t else byWord.getOrPut(key) { ArrayList(2) } += t
        }
    }

    /** Candidates for [s], the most specific first. */
    fun candidates(s: String): List<Template> {
        var out: ArrayList<Template>? = null
        for (w in wordsOf(s, whole = false).toHashSet()) byWord[w]?.let { out = (out ?: ArrayList()).apply { addAll(it) } }
        if (wordless.isNotEmpty() && s.length < 60) out = (out ?: ArrayList()).apply { addAll(wordless) }
        return out?.sortedWith(compareBy({ -it.letters }, { it.holes.size })) ?: emptyList()
    }
}

/**
 * The words of a text. With [whole], a word that touches a hole is left out: in "{0}s ago" the "s" is only part of a
 * word in the finished sentence, so it cannot be used to look the sentence up.
 */
internal fun wordsOf(s: String, whole: Boolean): List<String> {
    val out = ArrayList<String>()
    var i = 0
    while (i < s.length) {
        if (!s[i].isLetterOrDigit()) { i++; continue }
        val start = i
        while (i < s.length && s[i].isLetterOrDigit()) i++
        if (whole && (start == 0 || i == s.length)) continue
        out += s.substring(start, i)
    }
    return out
}
