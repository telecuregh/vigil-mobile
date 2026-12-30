package app.vigil.security.knowledge

import java.text.Normalizer
import java.util.Locale

/** The one text normalization that pack phrases and screened messages both go through, so they compare like with like. */
object PackText {
    /**
     * Unicode NFKC (so full-width and styled letters become plain ones), lower case, invisible formatting characters
     * removed (zero-width spaces and joiners, soft hyphens, direction marks: the tricks used to split a word so a filter
     * misses it), and every run of whitespace turned into one space.
     */
    fun normalize(text: String): String {
        val folded = Normalizer.normalize(text, Normalizer.Form.NFKC).lowercase(Locale.ROOT)
        val out = StringBuilder(folded.length)
        var pendingSpace = false
        for (c in folded) {
            when {
                c.isWhitespace() -> pendingSpace = out.isNotEmpty()
                Character.getType(c) == Character.FORMAT.toInt() -> Unit
                else -> {
                    if (pendingSpace) { out.append(' '); pendingSpace = false }
                    out.append(c)
                }
            }
        }
        return out.toString()
    }

    /** Letters, digits and the marks that attach to them (accents, vowel signs) make up a word. */
    internal fun wordChar(c: Char): Boolean {
        if (c.isLetterOrDigit()) return true
        val type = Character.getType(c)
        return type == Character.NON_SPACING_MARK.toInt() || type == Character.COMBINING_SPACING_MARK.toInt() || type == Character.ENCLOSING_MARK.toInt()
    }

    /**
     * Chinese, Japanese, Thai, Lao, Khmer and Burmese are written without spaces between words, so "whole word" has no
     * meaning there: each character counts as its own word and a phrase may match anywhere in a run of them.
     */
    internal fun unspaced(c: Char): Boolean {
        if (c.code < 0x0E00) return false
        return when (Character.UnicodeScript.of(c.code)) {
            Character.UnicodeScript.HAN, Character.UnicodeScript.HIRAGANA, Character.UnicodeScript.KATAKANA,
            Character.UnicodeScript.THAI, Character.UnicodeScript.LAO, Character.UnicodeScript.KHMER,
            Character.UnicodeScript.MYANMAR -> true
            else -> false
        }
    }

    /** True when a word could continue from [a] straight into [b], which means a match may not be cut between them. */
    internal fun joined(a: Char, b: Char): Boolean = wordChar(a) && wordChar(b) && !unspaced(a) && !unspaced(b)
}

/** One pack pattern that matched a message. [phrases] are the pack's own phrases that were found, for the explanation. */
data class PatternHit(
    val id: String,
    val label: String,
    val category: String,
    /** "check" or "alert", exactly as the pack says. How it joins the verdict is decided by [PackVerdict]. */
    val severity: String,
    val phrases: List<String>,
)

/** What the pack patterns found in one message. Quiet patterns are only counted, never shown. */
data class PatternMatch(val hits: List<PatternHit>, val quietIds: List<String>) {
    val isEmpty: Boolean get() = hits.isEmpty() && quietIds.isEmpty()
    /** Event tags for the shown hits, in the form the rest of the app agreed on. */
    fun tags(): List<String> = if (hits.isEmpty()) emptyList() else listOf("pack") + hits.map { "pack:${it.id}" }

    companion object { val NONE = PatternMatch(emptyList(), emptyList()) }
}

/**
 * How a pack hit joins the verdict the built-in rules already reached. A pack can raise attention, never lower it:
 * on its own a pattern only lists the message to check, and it takes an "alert" pattern together with proof from
 * elsewhere (MessageScreener.provenWithoutPack) to sound an alert. That way one new phrase in a pack can never buzz the phone by itself, and
 * a mistake in a pack costs at most a quiet "check this" entry.
 */
object PackVerdict {
    enum class Level { NONE, CHECK, ALERT }

    /** [otherSignal]: proof that has nothing to do with the pack. A finding the rules themselves call "not proof" is not one. */
    fun level(match: PatternMatch, otherSignal: Boolean): Level = when {
        match.hits.isEmpty() -> Level.NONE
        otherSignal && match.hits.any { it.severity == "alert" } -> Level.ALERT
        else -> Level.CHECK
    }
}

/**
 * The compiled form of a pack's wording patterns.
 *
 * A pattern is groups of plain phrases, never a regular expression, so matching cannot hang. Every phrase goes into one
 * lookup table. A message is read once: at each word start, only the phrases that begin with that word are tried, by
 * length, with a single table lookup each. The work therefore grows with the length of the message and not with the
 * number of patterns, which matters because this runs on every screened message.
 *
 * A phrase matches as a whole-word substring of the normalized text: "gift card" is found in "buy a gift card now" but
 * not in "gift cards" or "swiftcard".
 */
class PackPatterns private constructor(
    private val patterns: List<Compiled>,
    private val phraseRefs: HashMap<String, IntArray>,
    private val lengthsByFirstWord: HashMap<String, IntArray>,
    private val firstWordHashes: IntArray,
    /** Patterns left out because the pack went over this app's limits. Shown in the knowledge status. */
    val skipped: Int,
) {
    private class Compiled(val source: PackPattern, val fullMask: Int)

    val size: Int get() = patterns.size
    val quietCount: Int get() = patterns.count { it.source.quiet }

    fun match(text: String): PatternMatch {
        if (patterns.isEmpty() || text.isBlank()) return PatternMatch.NONE
        val t = PackText.normalize(if (text.length > MAX_TEXT_CHARS) text.substring(0, MAX_TEXT_CHARS) else text)
        val n = t.length
        if (n == 0) return PatternMatch.NONE

        var masks: IntArray? = null
        var blocked: BooleanArray? = null
        var found: HashMap<Int, LinkedHashSet<String>>? = null

        var i = 0
        while (i < n) {
            val c = t[i]
            if (c == ' ') { i++; continue }
            // A word (or, for symbols and unspaced scripts, a single character) starts here.
            var end = i + 1
            if (PackText.wordChar(c) && !PackText.unspaced(c)) {
                while (end < n && PackText.joined(t[end - 1], t[end])) end++
            }
            if (present(hash(t, i, end))) {
                val lengths = lengthsByFirstWord[t.substring(i, end)]
                if (lengths != null) {
                    for (len in lengths) {
                        val stop = i + len
                        if (stop > n) break
                        if (stop < n && PackText.joined(t[stop - 1], t[stop])) continue
                        val phrase = t.substring(i, stop)
                        val refs = phraseRefs[phrase] ?: continue
                        val m = masks ?: IntArray(patterns.size).also { masks = it }
                        val f = found ?: HashMap<Int, LinkedHashSet<String>>().also { found = it }
                        for (ref in refs) {
                            val p = ref ushr 3
                            val slot = ref and 7
                            if (slot == NONE_SLOT) (blocked ?: BooleanArray(patterns.size).also { blocked = it })[p] = true
                            else {
                                m[p] = m[p] or (1 shl slot)
                                f.getOrPut(p) { LinkedHashSet() }.add(phrase)
                            }
                        }
                    }
                }
            }
            i = end
        }

        val touched = found ?: return PatternMatch.NONE
        val m = masks ?: return PatternMatch.NONE
        val hits = ArrayList<PatternHit>()
        val quiet = ArrayList<String>()
        for (p in touched.keys.sorted()) {
            val compiled = patterns[p]
            if (m[p] != compiled.fullMask || blocked?.get(p) == true) continue
            val src = compiled.source
            if (src.quiet) quiet += src.id
            else hits += PatternHit(src.id, src.label.ifBlank { src.id }, src.category, src.severity, touched.getValue(p).toList())
        }
        if (hits.isEmpty() && quiet.isEmpty()) return PatternMatch.NONE
        return PatternMatch(hits.sortedByDescending { it.severity == "alert" }, quiet)
    }

    private fun present(h: Int): Boolean {
        val table = firstWordHashes
        if (table.isEmpty()) return false
        val key = if (h == 0) 1 else h
        var slot = (key * -0x61c88647).ushr(1) % table.size
        while (true) {
            val v = table[slot]
            if (v == 0) return false
            if (v == key) return true
            slot = if (slot + 1 == table.size) 0 else slot + 1
        }
    }

    companion object {
        /** Longer text is cut here before matching. The assistant's own paste limit is the same size. */
        const val MAX_TEXT_CHARS = 20_000
        /**
         * Memory ceiling for one pack's phrases (about a megabyte of text). The format alone would allow far more, so
         * patterns past this point are left out and counted in [skipped] instead of risking the phone's memory.
         */
        const val MAX_TOTAL_PHRASE_CHARS = 1_000_000
        private const val NONE_SLOT = 7

        val EMPTY = PackPatterns(emptyList(), HashMap(), HashMap(), IntArray(0), 0)

        private fun hash(t: String, from: Int, to: Int): Int {
            var h = 0
            for (k in from until to) h = 31 * h + t[k].code
            return h
        }

        /** Where the first word of an already normalized phrase ends. */
        private fun firstWordEnd(phrase: String): Int {
            var end = 1
            if (PackText.wordChar(phrase[0]) && !PackText.unspaced(phrase[0])) {
                while (end < phrase.length && PackText.joined(phrase[end - 1], phrase[end])) end++
            }
            return end
        }

        /**
         * Builds the lookup tables. A pattern that breaks a limit (too many groups or phrases, an unknown severity, a
         * phrase that is empty or too long after normalization) is skipped, never guessed at.
         */
        fun compile(source: List<PackPattern>): PackPatterns {
            val compiled = ArrayList<Compiled>()
            val refs = HashMap<String, MutableList<Int>>()
            var skipped = 0
            var chars = 0L
            val seenIds = HashSet<String>()

            for (pattern in source) {
                val groups = normalizeGroups(pattern)
                val none = pattern.none.map { PackText.normalize(it) }.distinct()
                val usable = compiled.size < PackLimits.MAX_PATTERNS && groups != null && pattern.id !in seenIds &&
                    pattern.severity in PackRules.SEVERITIES && none.size <= PackRules.MAX_NONE_PHRASES && none.all(::usablePhrase)
                val cost = if (groups == null) 0 else groups.sumOf { g -> g.sumOf { it.length } } + none.sumOf { it.length }
                if (!usable || groups == null || chars + cost > MAX_TOTAL_PHRASE_CHARS) { skipped++; continue }
                chars += cost
                seenIds += pattern.id
                val index = compiled.size
                groups.forEachIndexed { slot, group ->
                    for (phrase in group) refs.getOrPut(phrase) { ArrayList(1) }.add((index shl 3) or slot)
                }
                for (phrase in none) refs.getOrPut(phrase) { ArrayList(1) }.add((index shl 3) or NONE_SLOT)
                compiled += Compiled(pattern, (1 shl groups.size) - 1)
            }
            if (compiled.isEmpty()) return PackPatterns(emptyList(), HashMap(), HashMap(), IntArray(0), skipped)

            val phraseRefs = HashMap<String, IntArray>(refs.size * 2)
            val lengths = HashMap<String, MutableSet<Int>>()
            for ((phrase, list) in refs) {
                phraseRefs[phrase] = list.toIntArray()
                lengths.getOrPut(phrase.substring(0, firstWordEnd(phrase))) { HashSet() }.add(phrase.length)
            }
            val lengthsByFirstWord = HashMap<String, IntArray>(lengths.size * 2)
            var tableSize = 16
            while (tableSize < lengths.size * 3) tableSize = tableSize shl 1
            val table = IntArray(tableSize)
            for ((word, set) in lengths) {
                lengthsByFirstWord[word] = set.sorted().toIntArray()
                val h = hash(word, 0, word.length)
                val key = if (h == 0) 1 else h
                var slot = (key * -0x61c88647).ushr(1) % tableSize
                while (table[slot] != 0 && table[slot] != key) slot = if (slot + 1 == tableSize) 0 else slot + 1
                table[slot] = key
            }
            return PackPatterns(compiled, phraseRefs, lengthsByFirstWord, table, skipped)
        }

        private fun usablePhrase(p: String) = p.length in 2..PackLimits.MAX_PHRASE_CHARS && p.any { it.isLetterOrDigit() }

        private fun normalizeGroups(pattern: PackPattern): List<List<String>>? {
            if (pattern.all.isEmpty() || pattern.all.size > PackLimits.MAX_GROUPS) return null
            val out = ArrayList<List<String>>(pattern.all.size)
            for (group in pattern.all) {
                if (group.isEmpty() || group.size > PackLimits.MAX_PHRASES_PER_GROUP) return null
                val phrases = group.map { PackText.normalize(it) }
                if (!phrases.all(::usablePhrase)) return null
                out += phrases.distinct()
            }
            return out
        }
    }
}
