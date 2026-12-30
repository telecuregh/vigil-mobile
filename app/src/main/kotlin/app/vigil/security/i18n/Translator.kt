package app.vigil.security.i18n

import java.util.Locale

/**
 * Turns Vigil's English into the catalog's language, at the moment the text is shown. Everything inside the app
 * (records, comparisons, messages between parts) stays English.
 *
 * What it does with a text, in order:
 * 1. The exact text, then a sentence with holes ("{0} calls blocked").
 * 2. Line by line, then part by part (" · "), then sentence by sentence. A piece that is not in the catalog stays English.
 *
 * What it never does: change a value inside a sentence, unless that value is one of Vigil's own words ("High", "Home"),
 * a date Vigil wrote in English, or a full Vigil sentence. Text marked with [raw] is left exactly as it is.
 */
class Translator(val catalog: Catalog, private val locale: Locale, private val pluralRule: (Double) -> String = { if (it == 1.0) "one" else "other" }) {
    /**
     * Texts with nothing to translate, remembered as fingerprints only. No text is ever cached: it could be a private
     * message, and an exact phrase or a sentence with holes is found fast enough without one.
     */
    private val misses = object : LinkedHashMap<Long, Unit>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Long, Unit>) = size > 2_000
    }

    fun tr(text: String): String {
        if (text.none { it.isLetter() }) return Raw.strip(text)
        exact(text)?.let { return it }
        if (Raw.OPEN in text) return Raw.around(text) { translate(it) ?: it }
        val print = fingerprint(text)
        synchronized(misses) { if (misses.containsKey(print)) return text }
        val out = translate(text)
        if (out == null || out == text) { synchronized(misses) { misses[print] = Unit }; return text }
        return out
    }

    /** Only when the whole text is one of Vigil's own phrases. For places that may show either a label or typed words. */
    fun trWhole(text: String): String = exact(text) ?: text

    private fun translate(text: String): String? {
        if ('\n' !in text) return line(text)
        whole(text.trim(), 0)?.let { return edge(text, it) }
        var changed = false
        val out = text.split('\n').joinToString("\n") { l -> line(l)?.also { changed = true } ?: l }
        return if (changed) out else null
    }

    private fun line(l: String): String? {
        val start = LEAD.find(l)?.value?.length ?: 0
        val body = l.substring(start).trimEnd()
        if (body.isEmpty() || body.length > MAX_LINE) return null
        val done = whole(body, 0) ?: parts(body) ?: (if (start > 0) whole(l.trim(), 0)?.let { return edge(l, it) } else null) ?: return null
        return l.substring(0, start) + done + l.substring(start + body.length)
    }

    private fun parts(body: String): String? {
        for (sep in SEPARATORS) if (sep in body) {
            var changed = false
            val out = body.split(sep).joinToString(sep) { p -> (whole(p, 0) ?: sentences(p))?.also { changed = true } ?: p }
            if (changed) return out
        }
        return sentences(body)
    }

    private fun sentences(body: String): String? {
        val cuts = ArrayList<Int>().apply { add(0); BREAK.findAll(body).forEach { add(it.range.last + 1) }; add(body.length) }
        val n = cuts.size - 1
        if (n < 2 || n > 60) return null
        val out = StringBuilder()
        var i = 0
        var changed = false
        while (i < n) {
            var done = false
            // Several sentences may be one entry, so the longest run is tried first.
            for (j in minOf(n, i + 6) downTo i + 1) {
                val piece = body.substring(cuts[i], cuts[j])
                val t = whole(piece.trimEnd(), 0) ?: continue
                out.append(t).append(piece.substring(piece.trimEnd().length))
                i = j; done = true; changed = true
                break
            }
            if (!done) out.append(body, cuts[i], cuts[++i])
        }
        return if (changed) out.toString() else null
    }

    private fun edge(original: String, translated: String): String {
        val a = original.indexOfFirst { !it.isWhitespace() }.coerceAtLeast(0)
        val b = original.indexOfLast { !it.isWhitespace() } + 1
        return original.substring(0, a) + translated + original.substring(b)
    }

    private fun exact(t: String): String? {
        catalog.exact[t]?.let { return it }
        if (t.length > 40) return null
        val v = catalog.folded[t.lowercase()] ?: return null
        return when {
            t.length > 1 && t == t.uppercase() -> v.uppercase(locale)
            t[0].isUpperCase() -> v.replaceFirstChar { it.uppercase(locale) }
            else -> v.replaceFirstChar { if (v.length > 1 && v[1].isUpperCase()) it.toString() else it.lowercase(locale) }
        }
    }

    private fun whole(t: String, depth: Int): String? {
        exact(t)?.let { return it }
        for (c in catalog.templates.candidates(t)) {
            val values = c.match(t) ?: continue
            if (!plausible(c, values)) continue
            return fill(c, values, depth)
        }
        return EnglishDates.localize(t, locale)
    }

    /**
     * Guards against a sentence that only happens to have the shape of a template. Short templates ("{0} min",
     * "from {0}") only match numbers, dates and Vigil's own words.
     */
    private fun plausible(c: Template, values: Array<String>): Boolean {
        if (values.withIndex().any { (i, v) -> v.isBlank() && !(v.isEmpty() && c.glued[i]) || v.length > MAX_VALUE }) return false
        // A value must not swallow whole sentences unless it is the last thing in the text or stands in quotation marks.
        for (i in values.indices) if (!c.quoted[i] && c.fixed[i + 1].isNotEmpty() && i < values.size && SENTENCE_INSIDE.containsMatchIn(values[i]) && whole(values[i], 1) == null) return false
        return c.letters >= MIN_LETTERS || values.withIndex().all { (i, v) -> c.quoted[i] || v.isEmpty() || simple(v) }
    }

    private fun simple(v: String) = v.length <= 40 && (v.none { it.isLetter() } || v in catalog.terms || v[0] == Raw.TOKEN ||
        UNIT.matches(v) || EnglishDates.localize(v, locale) != null || v.split(LIST).all { it in catalog.terms } ||
        catalog.phrases.candidates(v.trim()).any { it.match(v.trim()) != null })

    private fun fill(c: Template, values: Array<String>, depth: Int): String {
        val text = c.plural?.let { p ->
            val number = values.getOrNull(c.holes.indexOf(p.by))?.replace(",", "")?.toDoubleOrNull()
            number?.let { p.forms[pluralRule(it)] }
        } ?: c.text
        val out = HOLE.replace(text) { m ->
            val at = c.holes.indexOf(m.groupValues[1].toInt())
            if (at < 0) return@replace m.value
            if (c.quoted[at]) return@replace values[at]
            val shown = value(values[at], depth)
            // A sentence that began with a capital in English still does when one of Vigil's own words now comes first.
            if (m.range.first == 0 && shown != values[at] && c.fixed[0].firstOrNull()?.isUpperCase() == true) shown.replaceFirstChar { it.uppercase(locale) } else shown
        }
        return catalog.fixes.fold(out) { s, (find, put) -> find.replace(s, put) }
    }

    /** A value inside a sentence. Names, numbers, addresses and messages come back unchanged. */
    private fun value(v: String, depth: Int): String {
        if (v.none { it.isLetter() } || v[0] == Raw.TOKEN) return v
        val lead = v.length - v.trimStart().length
        val core = v.trim()
        if (core in catalog.terms || core.replaceFirstChar { it.lowercase(Locale.ROOT) } in catalog.terms || core.lowercase() in catalog.terms) exact(core)?.let { return v.substring(0, lead) + it + v.substring(lead + core.length) }
        EnglishDates.localize(core, locale)?.let { return it }
        if (depth < 3) for (form in listOf(core, core.replaceFirstChar { it.lowercase(Locale.ROOT) }).distinct()) for (c in catalog.phrases.candidates(form)) {
            val inner = c.match(form) ?: continue
            val done = fill(c, inner, depth + 1)
            return v.substring(0, lead) + (if (form != core) done.replaceFirstChar { it.uppercase(locale) } else done) + v.substring(lead + core.length)
        }
        // A list made only of Vigil's own words ("Calls, texts and links").
        if (LIST.containsMatchIn(core)) {
            val items = core.split(LIST)
            if (items.size <= 20 && items.all { it in catalog.terms }) {
                var i = 0
                val seps = LIST.findAll(core).map { it.value }.toList()
                return items.joinToString("") { item -> (exact(item) ?: item) + (seps.getOrNull(i++)?.let { exactJoin(it) } ?: "") }
            }
        }
        if (depth >= 2) return v
        // A full Vigil sentence inside another one: at least four words, so a name or a label can never be one.
        if (core.count { it == ' ' } >= 3) {
            catalog.exact[core]?.let { return v.substring(0, lead) + it + v.substring(lead + core.length) }
            for (c in catalog.templates.candidates(core)) {
                if (c.letters < MIN_INNER_LETTERS) break
                val inner = c.match(core) ?: continue
                if (plausible(c, inner)) return v.substring(0, lead) + fill(c, inner, depth + 1) + v.substring(lead + core.length)
            }
            sentences(core)?.let { return it }
        }
        return v
    }

    private fun exactJoin(sep: String): String = when (sep.trim(',', ' ')) { "and" -> catalog.exact["and"]; "or" -> catalog.exact["or"]; else -> null }?.let { " $it " } ?: sep

    private fun fingerprint(s: String): Long { var h = 1125899906842597L; for (c in s) h = 31 * h + c.code; return h }

    private companion object {
        const val MIN_LETTERS = 8
        const val MIN_INNER_LETTERS = 14
        const val MAX_VALUE = 600
        const val MAX_LINE = 4_000
        val HOLE = Regex("\\{(\\d+)\\}")
        /** What may stand before a line without being part of it: a bullet, a number, a symbol. tools/i18n-extract.py cuts the same. */
        val LEAD = Regex("^\\s*(?:[•·*–-]\\s+|\\d+\\.\\s+|[^\\p{L}\\p{N}_\\s{\"“'(\\[$+#@&%/…<\\uE000-\\uEFFF]+\\s*)*")
        val BREAK = Regex("(?<=[.!?…:])\\s+(?=[A-Z0-9\"“{¿¡(\\uE000-\\uEFFF])")
        val SENTENCE_INSIDE = Regex("[.!?]\\s+[A-Z]")
        val SEPARATORS = listOf(" · ", " • ", " | ", " — ")
        val LIST = Regex(", and |, or | and | or |, ")
        val UNIT = Regex("[\\d.,+−-]+ ?(?:%|s|ms|min|h|km|m|mi|ft|mph|km/h|KB|MB|GB|B|dBm|µT|°C)")
    }
}

/**
 * Marks somebody's own words (a message, a contact, a vault entry, a file name) so that no part of them is ever
 * translated, even when they are the same as one of Vigil's phrases. The marks are the Unicode isolate characters:
 * invisible, made for foreign text inside a sentence, and harmless if a text is copied before it is shown.
 */
object Raw {
    const val OPEN = '\u2068'
    const val CLOSE = '\u2069'
    /** Stands in for a marked part while the sentence around it is looked up. */
    internal const val TOKEN = '\uE000'

    fun mark(s: String): String = if (s.isEmpty()) s else OPEN + strip(s) + CLOSE
    fun strip(s: String): String = if (OPEN !in s && CLOSE !in s) s else s.filter { it != OPEN && it != CLOSE }

    internal fun around(text: String, translate: (String) -> String): String {
        val kept = ArrayList<String>()
        val sb = StringBuilder()
        var i = 0
        while (i < text.length) {
            val c = text[i]
            if (c == OPEN) {
                val end = text.indexOf(CLOSE, i).let { if (it < 0) text.length else it }
                sb.append(TOKEN).append((TOKEN + 1 + kept.size))
                kept += text.substring(i + 1, end)
                i = end + 1
                if (kept.size > 200) return strip(text)
            } else { if (c != CLOSE && c !in TOKEN..'\uEFFF') sb.append(c); i++ }
        }
        if (sb.none { it.isLetter() }) return strip(text)
        val done = translate(sb.toString())
        val out = StringBuilder()
        i = 0
        while (i < done.length) {
            if (done[i] == TOKEN && i + 1 < done.length) { out.append(kept.getOrElse(done[i + 1] - TOKEN - 1) { "" }); i += 2 } else out.append(done[i++])
        }
        return out.toString()
    }
}
