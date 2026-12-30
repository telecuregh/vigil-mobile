package app.vigil.security.proof

/**
 * The message the way it was written, with its lines and paragraphs. The checks read it as one long line, so what they marked has
 * to be found again in the written one.
 */
internal object Layout {
    /** [marks] of [flat], moved to [written]. A mark whose words are not there is left out. */
    fun move(flat: String, written: String, marks: List<Mark>): List<Mark> {
        if (marks.isEmpty() || flat == written) return marks
        val at = places(flat, written)
        return marks.mapNotNull { m ->
            if (m.start < 0 || m.end > flat.length || m.start >= m.end) return@mapNotNull null
            if (at != null) {
                val a = (m.start until m.end).firstOrNull { at[it] >= 0 } ?: return@mapNotNull null
                val b = (m.end - 1 downTo m.start).first { at[it] >= 0 }
                Mark(at[a], at[b] + 1)
            } else find(written, flat.substring(m.start, m.end))
        }.distinct()
    }

    /** Where each letter of [flat] stands in [written], or null when more than spaces, line breaks and the stop after a subject differ. */
    private fun places(flat: String, written: String): IntArray? {
        val out = IntArray(flat.length) { -1 }; var j = 0
        for (i in flat.indices) {
            if (flat[i].isWhitespace()) continue
            while (j < written.length && written[j].isWhitespace()) j++
            if (j >= written.length || written[j] != flat[i]) {
                if (flat[i] == '.') continue   // the full stop the checks put after an email's subject
                return null
            }
            out[i] = j++
        }
        return out
    }

    private fun find(text: String, words: String): Mark? {
        val parts = words.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }.take(60)
        if (parts.isEmpty()) return null
        return Regex(parts.joinToString("\\s+") { Regex.escape(it) }).find(text)?.let { Mark(it.range.first, it.range.last + 1) }
    }

    fun move(c: CaseFile, written: String): CaseFile {
        if (written.isBlank() || written == c.text) return c
        fun k(l: List<Clue>) = l.map { it.copy(marks = move(c.text, written, it.marks)) }
        return c.copy(text = written, clues = k(c.clues), tactics = k(c.tactics), steps = c.steps.map { it.copy(marks = move(c.text, written, it.marks)) })
    }
}
