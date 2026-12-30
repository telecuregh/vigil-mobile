package app.vigil.security.proof

import app.vigil.security.ml.ScamAnalyzer

/**
 * Finds the words a check was based on, by taking words away: what can go without changing the answer was not the reason. What
 * is left is what the check really used, so the highlight can never point at something the check did not look at.
 */
internal object Locate {
    private const val MAX_TRIES = 220
    private const val MAX_NANOS = 900_000_000L
    private val SENTENCE = Regex("[^.!?\\n]+(?:[.!?]+(?=\\s|$)|\\.(?=\\S)[^.!?\\n]*)*[.!?]*\\s*|[.!?\\n]+")

    /** The marks in [text], or nothing when [holds] is not true of the text as a whole. */
    fun find(text: String, now: () -> Long = System::nanoTime, holds: (String) -> Boolean): List<Mark> {
        if (text.isBlank() || !holds(text)) return emptyList()
        val end = now() + MAX_NANOS; var tries = 0
        fun ask(t: String) = tries++ < MAX_TRIES && now() < end && runCatching { holds(t) }.getOrDefault(false)
        val sentences = SENTENCE.findAll(text).map { Mark(it.range.first, it.range.last + 1) }.filter { it.end > it.start }.toList()
        val few = shrink(sentences) { ask(join(text, it)) }
        val words = few.flatMap { words(text, it) }
        val left = shrink(words) { ask(join(text, it)) }
        return tidy(text, left)
    }

    /** Takes away halves, quarters and so on for as long as [ok] still says yes. */
    internal fun shrink(all: List<Mark>, ok: (List<Mark>) -> Boolean): List<Mark> {
        var cur = all; var size = (cur.size + 1) / 2
        while (cur.size > 1 && size >= 1) {
            var i = 0; var cut = false
            while (i < cur.size) {
                val rest = cur.subList(0, i) + cur.subList(minOf(cur.size, i + size), cur.size)
                if (rest.isNotEmpty() && ok(rest)) { cur = rest; cut = true } else i += size
            }
            if (size == 1 && !cut) break
            if (size > 1) size = (size + 1) / 2
        }
        return cur
    }

    private fun join(text: String, m: List<Mark>) = buildString { for ((i, x) in m.withIndex()) { if (i > 0 && isNotEmpty() && !last().isWhitespace()) append(' '); append(text, x.start, x.end) } }

    /** Words, with a web address kept whole. */
    private fun words(text: String, m: Mark): List<Mark> = Regex("\\S+").findAll(text.substring(m.start, m.end)).map { Mark(m.start + it.range.first, m.start + it.range.last + 1) }.toList()

    /** Joins neighbors, so that a phrase is one mark and not five. Marks end at letters, not at commas. */
    internal fun tidy(text: String, m: List<Mark>): List<Mark> {
        val out = ArrayList<Mark>()
        for (x in m.sortedBy { it.start }) {
            var a = x.start; var b = minOf(x.end, text.length)
            while (a < b && text[a] in "\"'“”‘’([{<,;:.") a++
            while (b > a && text[b - 1] in "\"'“”‘’)]}>,;:.!?") b--
            if (a >= b) continue
            val last = out.lastOrNull()
            // Up to two short words between two marks belong to the same phrase.
            if (last != null && a <= last.end + 12 && text.substring(minOf(last.end, a), a).none { it in "\n.!?" }) out[out.size - 1] = Mark(last.start, maxOf(last.end, b)) else out += Mark(a, b)
        }
        return out
    }

    /** The sentences that make a model's score what it is: without them it drops the most. */
    fun weigh(text: String, score: (String) -> Float?): List<Mark> {
        val whole = score(text) ?: return emptyList()
        val all = SENTENCE.findAll(text).map { Mark(it.range.first, it.range.last + 1) }.filter { m -> text.substring(m.start, m.end).count { it.isLetter() } >= 6 }.toList()
        if (all.size < 2) return tidy(text, all)
        // A long message in pieces of a few sentences: each piece costs one reading by the model.
        val step = (all.size + 23) / 24
        val parts = all.chunked(step).map { Mark(it.first().start, it.last().end) }
        val alone = parts.map { p -> p to (score(text.substring(p.start, p.end)) ?: 0f) }
        val drop = parts.map { p -> whole - (score(text.removeRange(p.start, p.end)) ?: 0f) }
        val rank = alone.mapIndexed { i, (p, s) -> Triple(p, s, drop[i]) }.filter { it.second >= 0.7f || it.third >= 0.08f }.sortedByDescending { it.third + it.second / 2 }
        return tidy(text, rank.take(if (all.size > 6) 3 else 2).map { it.first }.ifEmpty { alone.sortedByDescending { it.second }.take(1).map { it.first } })
    }

    /** Where the quoted [words] stand in [text], whatever the spacing, case or punctuation. */
    fun quote(text: String, words: String): List<Mark> {
        val w = Regex("[\\p{L}\\p{N}$€£@]+").findAll(words).map { it.value }.toList()
        if (w.isEmpty() || w.sumOf { it.length } < 3 || w.size > 60) return emptyList()
        val rx = Regex(w.joinToString("[^\\p{L}\\p{N}]{0,6}") { Regex.escape(it) }, RegexOption.IGNORE_CASE)
        return rx.find(text)?.let { listOf(Mark(it.range.first, it.range.last + 1)) }.orEmpty()
    }

    /** Every place where a site is named in [text]. */
    fun site(text: String, host: String): List<Mark> {
        if (host.length < 4) return emptyList()
        val out = ArrayList<Mark>()
        for (u in ScamAnalyzer.extractUrls(text).distinct()) {
            if (!u.contains(host, ignoreCase = true)) continue
            var i = text.indexOf(u); while (i >= 0 && out.size < 5) { out += Mark(i, i + u.length); i = text.indexOf(u, i + u.length) }
        }
        return out.ifEmpty { text.indexOf(host, ignoreCase = true).let { if (it >= 0) listOf(Mark(it, it + host.length)) else emptyList() } }
    }
}
