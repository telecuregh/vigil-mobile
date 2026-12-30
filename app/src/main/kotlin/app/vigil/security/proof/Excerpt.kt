package app.vigil.security.proof

/** The parts of a long message worth showing: what is marked, with some words around it. */
internal object Excerpt {
    class Part(val start: Int, val end: Int, val gap: Boolean = false)
    private const val SHORT = 900
    private const val AROUND = 140

    fun cut(text: String, marks: List<Mark>) = text.length > SHORT && of(text, marks, false).any { it.gap }

    fun of(text: String, marks: List<Mark>, all: Boolean): List<Part> {
        if (all || text.length <= SHORT || marks.isEmpty()) return listOf(Part(0, text.length))
        val keep = ArrayList<Mark>()
        for (m in marks.filter { it.start >= 0 && it.end <= text.length }.sortedBy { it.start }) {
            var a = maxOf(0, m.start - AROUND); var b = minOf(text.length, m.end + AROUND)
            // Whole words.
            while (a > 0 && !text[a - 1].isWhitespace() && m.start - a < AROUND + 30) a--
            while (b < text.length && !text[b].isWhitespace() && b - m.end < AROUND + 30) b++
            val last = keep.lastOrNull()
            if (last != null && a <= last.end + 40) keep[keep.size - 1] = Mark(last.start, maxOf(last.end, b)) else keep += Mark(a, b)
        }
        val out = ArrayList<Part>()
        for (m in keep) { if (out.isNotEmpty() || m.start > 0) out += Part(0, 0, true); out += Part(m.start, m.end) }
        if (keep.isNotEmpty() && keep.last().end < text.length) out += Part(0, 0, true)
        return out
    }
}
