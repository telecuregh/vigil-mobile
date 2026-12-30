package app.vigil.security.safeshare

/** One thing on a page that is or can be covered. [areas] are parts of the page. */
data class Mark(val id: Int, val kind: PrivateKind, val text: String, val areas: List<Area>, val sure: Boolean, val on: Boolean) {
    val byPerson get() = kind == PrivateKind.BY_HAND || kind == PrivateKind.LINE
}

/** Decides whether a finished copy may be offered. Pure Kotlin. */
object SafeCheck {
    fun marks(found: List<Finding>, w: Int, h: Int, firstId: Int): List<Mark> =
        found.mapIndexed { i, f -> Mark(firstId + i, f.kind, f.text, f.areas.map { SafeAreas.toParts(it, w, h) }, f.sure, f.on) }

    /**
     * What must not be readable anywhere in the copy, with its kind. A drawn box covers a place, not a text, and is checked by its color.
     * A chosen line that is one short word ("Total") says nothing about a person and stands on many pages.
     */
    fun secrets(pages: List<List<Mark>>): Map<String, PrivateKind> = pages.flatten().filter { it.on && it.kind != PrivateKind.BY_HAND && it.kind != PrivateKind.CODE && it.kind != PrivateKind.LAST_DIGITS }
        .filter { it.kind != PrivateKind.LINE || SafeRules.fold(it.text).length >= 6 || it.text.any(Char::isDigit) }
        // On a license the name stands after its field number, elsewhere it does not.
        .associate { (if (it.kind == PrivateKind.NAME) it.text.replace(Regex("^[12] ?(?=\\p{L})"), "") else it.text) to it.kind }

    /**
     * Things in the finished copy that still should not be there. [words] and [codes] were read from the copy, in pixels of [w] x [h].
     * What the person left visible on purpose (a mark that is off) is their choice and is not reported.
     */
    fun left(words: List<SafeWord>, codes: List<CodeSpot>, marks: List<Mark>, secrets: Map<String, PrivateKind>, w: Int, h: Int): List<Finding> {
        val open = marks.filter { !it.on }.flatMap { it.areas }; val shut = marks.filter { it.on }.flatMap { it.areas }
        fun parts(a: Area) = Area(a.left / w, a.top / h, a.right / w, a.bottom / h)
        fun chosen(f: List<Area>) = f.all { SafeAreas.covered(parts(it), open) }
        // The reader can see a letter in a black box. The box itself is checked by its color.
        val seen = words.filter { !SafeAreas.covered(parts(it.area), shut) }
        val out = SafeRules.stillThere(seen, secrets.keys).filter { !chosen(it.second) }
            .map { (text, areas) -> Finding(secrets.getValue(text), text, areas, true) }.toMutableList()
        val line = (seen.maxOfOrNull { it.line } ?: 0) + 1
        val holes = shut.mapIndexed { i, a -> SafeWord(SafeRules.COVERED, Area(a.left * w, a.top * h, a.right * w, a.bottom * h), line + i) }
        val again = SafeRules.find(seen + holes, codes).filter { f -> !chosen(f.areas) && (f.on && f.sure || f.kind == PrivateKind.CODE && f.areas.any { a -> shut.any { it.shared(parts(a)) > 0 } }) }
        out += again.filter { f -> out.none { o -> f.areas.all { a -> o.areas.any { it.has(a.midX, a.midY) } } } }
        return out
    }

    /** True when every pixel is as good as black. A picture saved as JPEG is never exactly black next to a bright edge. */
    fun dark(px: IntArray): Boolean = px.all { c -> (299 * (c shr 16 and 255) + 587 * (c shr 8 and 255) + 114 * (c and 255)) / 1000 < 90 }
}
