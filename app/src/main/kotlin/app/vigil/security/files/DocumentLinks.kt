package app.vigil.security.files

import android.content.Context
import app.vigil.security.core.Severity
import app.vigil.security.files.FileScanner.Finding
import app.vigil.security.ml.UrlAnalyzer
import org.jsoup.parser.Parser

/** One bounded set of offline link checks per file, including nested Office documents.
 * Never fetch a relationship target or put a path, token or query in a finding. */
internal class DocumentLinks(private val ctx: Context?, private val findings: MutableList<Finding>) {
    private val seen = HashSet<String>()
    private var partial = false

    private fun limited() {
        if (!partial) findings += Finding("Some document links could not be checked.", Severity.LOW, supporting = true)
        partial = true
    }

    private fun check(target: String) {
        val url = target.trim()
        if (!url.startsWith("https://", true) && !url.startsWith("http://", true)) return
        if (url.length > MAX_URL || seen.size >= MAX_LINKS && url !in seen) return limited()
        if (!seen.add(url)) return
        val verdict = UrlAnalyzer.analyze(ctx, url)
        val finding = when {
            verdict.severity >= Severity.HIGH -> Finding("A document link points to a high-risk site.", Severity.HIGH)
            !verdict.safe -> Finding("Check the destination before opening a document link.", Severity.MEDIUM)
            else -> return
        }
        if (finding !in findings) findings += finding
    }

    fun office(rel: String) {
        if (!rel.contains("External", true)) return
        // jsoup parses in memory and does not resolve external XML entities.
        val doc = runCatching { Parser.xmlParser().parseInput(rel, "") }.getOrNull() ?: return limited()
        for (element in doc.getAllElements()) {
            if (element.tagName().substringAfterLast(':') != "Relationship" ||
                !element.attr("TargetMode").equals("External", true)) continue
            val target = element.attr("Target").trim()
            if (target.isEmpty()) continue
            // Type and target must be attributes of the same relationship.
            when (element.attr("Type").substringAfterLast('/')) {
                "attachedTemplate", "oleObject", "frame" -> {
                    val finding = Finding("This document refers to an external template or embedded object.", Severity.CRITICAL)
                    if (finding !in findings) findings += finding
                }
                "hyperlink" -> check(target)
            }
        }
    }

    fun pdf(text: String) {
        var count = 0
        for (match in uri.findAll(text)) {
            if (++count > 512) return limited()
            val start = match.range.last + 1
            val value = if (match.value.last() == '(') literal(text, start) else hex(text, start)
            if (value == null) limited() else check(value)
        }
    }

    private fun literal(text: String, start: Int): String? {
        var depth = 1
        var i = start
        val out = StringBuilder()
        while (i < text.length && i - start <= MAX_URL * 4 && out.length <= MAX_URL) {
            when (val c = text[i++]) {
                '(' -> { depth++; out.append(c) }
                ')' -> if (--depth == 0) return out.toString() else out.append(c)
                '\\' -> when (val next = text.getOrNull(i++) ?: return null) {
                    '\r' -> if (text.getOrNull(i) == '\n') i++
                    '\n' -> Unit
                    in '0'..'7' -> {
                        val begin = i - 1
                        while (i < text.length && i - begin < 3 && text[i] in '0'..'7') i++
                        out.append((text.substring(begin, i).toInt(8) and 255).toChar())
                    }
                    else -> out.append(next)
                }
                else -> out.append(c)
            }
        }
        return null
    }

    private fun hex(text: String, start: Int): String? {
        val out = StringBuilder()
        var high = -1
        for (i in start until minOf(text.length, start + MAX_URL * 3)) {
            val c = text[i]
            if (c == '>') return if (high < 0) out.toString() else out.append((high * 16).toChar()).toString()
            if (c.isWhitespace()) continue
            val nibble = c.digitToIntOrNull(16) ?: return null
            if (high < 0) high = nibble else {
                out.append((high * 16 + nibble).toChar())
                high = -1
            }
        }
        return null
    }

    private companion object {
        const val MAX_URL = 8192
        const val MAX_LINKS = 48
        val uri = Regex("""/URI[\x00\t\n\f\r ]*(?:\(|<(?!<))""")
    }
}
