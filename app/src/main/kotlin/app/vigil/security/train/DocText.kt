package app.vigil.security.train

import org.xml.sax.Attributes
import org.xml.sax.InputSource
import org.xml.sax.helpers.DefaultHandler
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.Charset
import java.nio.charset.CodingErrorAction
import java.util.Properties
import java.util.zip.ZipInputStream
import javax.mail.Multipart
import javax.mail.Part
import javax.mail.Session
import javax.mail.internet.MimeMessage
import javax.xml.parsers.SAXParserFactory

/** A file Vigil cannot learn from. The message is for the screen. */
open class Unreadable(message: String) : Exception(message)

/**
 * The words inside a file, whatever program made it. Nothing from Android, nothing from the network, and nothing in a file is
 * ever run: macros, scripts and links are not looked at.
 */
internal object DocText {
    enum class Kind { TEXT, TABLE, JSON, HTML, RTF, EMAIL, MAILBOX, OFFICE, PDF, PICTURE, OLD_OFFICE, UNKNOWN }

    /** [rows]: a table, first row first. [messages]: separate emails. */
    class Read(val text: String, val rows: List<List<String>> = emptyList(), val messages: List<String> = emptyList(), val cut: Boolean = false)

    private const val MAX_UNPACKED = 80 * 1024 * 1024
    const val MAX_ROWS = 20_000
    private const val MAX_MAILS = 5_000

    private fun starts(b: ByteArray, vararg sig: Int, at: Int = 0) = b.size >= at + sig.size && sig.indices.all { b[at + it] == sig[it].toByte() }

    /** What a file is, by its first bytes, and by its name only where those do not tell. */
    fun kind(name: String, mime: String, head: ByteArray): Kind {
        val ext = name.substringAfterLast('.', "").lowercase()
        val top = String(head, 0, minOf(head.size, 1024), Charsets.ISO_8859_1)
        val box = if (starts(head, 0x66, 0x74, 0x79, 0x70, at = 4)) top.drop(8).take(4).lowercase() else ""
        return when {
            "%PDF-" in top -> Kind.PDF
            starts(head, 0x50, 0x4B, 3, 4) -> Kind.OFFICE
            starts(head, 0xD0, 0xCF, 0x11, 0xE0) -> Kind.OLD_OFFICE
            top.startsWith("{\\rtf") -> Kind.RTF
            starts(head, 0xFF, 0xD8, 0xFF) || starts(head, 0x89, 0x50, 0x4E, 0x47) || top.startsWith("GIF8") || (top.startsWith("RIFF") && top.drop(8).startsWith("WEBP")) ||
                box in setOf("heic", "heix", "mif1", "msf1", "avif", "hevc") || (top.startsWith("BM") && (ext == "bmp" || mime.startsWith("image/"))) -> Kind.PICTURE
            ext == "mbox" || (top.startsWith("From ") && Regex("(?m)^(From|To|Subject|Date|Received):").containsMatchIn(top)) -> Kind.MAILBOX
            ext == "eml" || mime == "message/rfc822" -> Kind.EMAIL
            ext in setOf("html", "htm", "xhtml") || mime == "text/html" || Regex("(?i)^\\W{0,5}(<!doctype html|<html)").containsMatchIn(top) -> Kind.HTML
            ext in setOf("json", "jsonl", "ndjson") || mime == "application/json" -> Kind.JSON
            ext in setOf("csv", "tsv", "tab") || mime == "text/csv" || mime == "text/comma-separated-values" || mime == "text/tab-separated-values" -> Kind.TABLE
            readable(head) -> Kind.TEXT
            else -> Kind.UNKNOWN
        }
    }

    /** Text has almost no control characters; programs, sound and pictures are full of them. */
    private fun readable(b: ByteArray): Boolean {
        if (b.isEmpty()) return false
        if (starts(b, 0xFF, 0xFE) || starts(b, 0xFE, 0xFF)) return true
        return b.count { it in 0..8 || it in 14..26 || it in 28..31 || it.toInt() == 127 } * 100 <= b.size
    }

    fun read(kind: Kind, bytes: ByteArray): Read = when (kind) {
        Kind.TEXT -> Read(plain(bytes))
        Kind.HTML -> Read(told(html(plain(bytes))))
        Kind.RTF -> Read(told(rtf(String(bytes, Charsets.ISO_8859_1))))
        Kind.JSON -> Read(plain(bytes))
        Kind.TABLE -> table(plain(bytes)).let { Read("", rows = it, cut = it.size >= MAX_ROWS) }
        Kind.EMAIL -> mail(bytes)?.let { Read(it.first, messages = listOf(it.second)) } ?: throw Unreadable("I could not read this email file.")
        Kind.MAILBOX -> mailbox(bytes)
        Kind.OFFICE -> office(bytes)
        Kind.OLD_OFFICE -> throw Unreadable("This is an old Office file (.doc, .xls or .ppt). Save it as .docx, .xlsx, .pptx or PDF and choose it again.")
        Kind.UNKNOWN -> throw Unreadable("I can't read this kind of file. Use a PDF, Word, Excel, PowerPoint, text, CSV, JSON, web page or email file, or a photo of the page.")
        Kind.PDF, Kind.PICTURE -> error("read on the phone")
    }

    // ── Plain text ───────────────────────────────────────────────────

    fun plain(b: ByteArray): String {
        fun strict(cs: Charset, from: Int = 0) = runCatching {
            cs.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(b, from, b.size - from)).toString()
        }.getOrNull()
        val t = when {
            starts(b, 0xEF, 0xBB, 0xBF) -> String(b, 3, b.size - 3, Charsets.UTF_8)
            starts(b, 0xFF, 0xFE) -> String(b, 2, b.size - 2, Charsets.UTF_16LE)
            starts(b, 0xFE, 0xFF) -> String(b, 2, b.size - 2, Charsets.UTF_16BE)
            else -> strict(Charsets.UTF_8) ?: String(b, Charset.forName("windows-1252"))
        }
        return t.replace("\r\n", "\n").replace('\r', '\n').replace("\u0000", "")
    }

    private val NAMED = mapOf("amp" to "&", "lt" to "<", "gt" to ">", "quot" to "\"", "apos" to "'", "nbsp" to " ", "ndash" to "–", "mdash" to "—", "lsquo" to "‘", "rsquo" to "’",
        "ldquo" to "“", "rdquo" to "”", "hellip" to "…", "copy" to "©", "reg" to "®", "euro" to "€", "pound" to "£", "cent" to "¢", "deg" to "°", "bull" to "•", "middot" to "·",
        "aacute" to "á", "eacute" to "é", "iacute" to "í", "oacute" to "ó", "uacute" to "ú", "ntilde" to "ñ", "iquest" to "¿", "iexcl" to "¡", "zwnj" to "", "zwj" to "", "shy" to "")
    private val ENTITY = Regex("&(#\\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z]{2,8});")

    fun html(s: String): String {
        val t = s.replace(Regex("(?s)<!--.*?-->"), " ").replace(Regex("(?is)<(script|style|head|noscript|template|svg)\\b.*?(</\\1\\s*>|$)"), " ")
            .replace(Regex("\\s+"), " ")
            // A cell stays on one line, whatever paragraphs are in it.
            .replace(Regex("(?i)(<t[dh]\\b[^>]*>)(.*?)(</t[dh]\\s*>)")) { m -> m.groupValues[1] + m.groupValues[2].replace(Regex("(?i)<br\\s*/?>|</?(?:p|div|h[1-6])\\b[^>]*>"), " ") + m.groupValues[3] }
            .replace(Regex("(?i)<li\\b[^>]*>"), "\n• ").replace(Regex("(?i)</t[dh]\\s*>"), " | ")
            .replace(Regex("(?i)<br\\s*/?>|</?(p|div|tr|table|ul|ol|h[1-6]|section|article|blockquote|header|footer|pre)\\b[^>]*>")) { m ->
                val tag = m.groupValues[1].lowercase(); if (tag == "tr") (if (m.value.startsWith("</")) "\n" else "") else if (tag.isEmpty()) "\n" else "\n\n" }
            .replace(Regex("<[a-zA-Z/!?][^>]*>"), "")
        val words = ENTITY.replace(t) { m ->
            val e = m.groupValues[1]
            val code = when { e.startsWith("#x", true) -> e.drop(2).toIntOrNull(16); e.startsWith("#") -> e.drop(1).toIntOrNull(); else -> null }
            if (code != null) { if (Character.isValidCodePoint(code) && code >= 32) String(Character.toChars(code)) else " " } else NAMED[e] ?: NAMED[e.lowercase()] ?: m.value
        }
        return tidy(words)
    }

    fun tidy(s: String): String = s.replace('\u00A0', ' ').replace(Regex("[ \\t]+"), " ").replace(Regex(" ?\\n ?"), "\n").replace(Regex("\\n{3,}"), "\n\n").trim()

    /**
     * A table inside a document, said in words: "Lot: A; Who: Staff; Hours: all day". Two columns become "A: Staff", which is
     * right for a list of names and values as well.
     */
    fun told(s: String): String {
        val out = ArrayList<String>(); val block = ArrayList<List<String>>()
        fun end() {
            val same = block.size > 1 && block.all { it.size == block[0].size }
            if (same && block[0].size > 2 && block[0].all { it.length in 1..40 }) block.drop(1).forEach { r -> out += r.mapIndexedNotNull { i, c -> c.takeIf { it.isNotEmpty() }?.let { block[0][i] + ": " + it } }.joinToString("; ") }
            // "A" and "B" under "Lot" mean nothing alone: "Lot A: Staff".
            else if (same && block[0].size == 2 && block[0][0].length in 2..20 && block.drop(1).all { it[0].length in 1..3 }) block.drop(1).forEach { r -> out += block[0][0] + " " + r[0] + ": " + r[1] }
            else block.forEach { r -> out += if (r.size == 2) r[0].trimEnd(':') + ": " + r[1] else r.filter { it.isNotEmpty() }.joinToString("; ") }
            if (block.isNotEmpty()) out += ""
            block.clear()
        }
        for (l in s.lines()) if (l.endsWith("|")) block += l.dropLast(1).split(" | ", "| ").map { it.trim() } else { end(); out += l }
        end()
        return out.joinToString("\n").replace(Regex("\n{3,}"), "\n\n").trim()
    }

    /** Rich text: the letters, the paragraphs, and none of the tables of fonts and pictures. */
    fun rtf(s: String): String {
        val out = StringBuilder(); val cp = Charset.forName("windows-1252")
        val skipping = ArrayDeque<Boolean>(); var skip = false; var after = 1; var i = 0; var swallow = 0
        fun put(c: String) { if (swallow > 0) swallow-- else if (!skip) out.append(c) }
        while (i < s.length) {
            val c = s[i]
            when {
                c == '{' -> { skipping.addLast(skip); i++ }
                c == '}' -> { skip = skipping.removeLastOrNull() ?: false; i++ }
                c == '\\' && i + 1 < s.length -> {
                    val n = s[i + 1]
                    if (n.isLetter()) {
                        var j = i + 1; while (j < s.length && s[j].isLetter()) j++
                        val word = s.substring(i + 1, j); val from = j
                        if (j < s.length && s[j] == '-') j++
                        while (j < s.length && s[j].isDigit()) j++
                        val num = s.substring(from, j).toIntOrNull()
                        if (j < s.length && s[j] == ' ') j++
                        i = j
                        when (word) {
                            "par", "line", "row", "sect", "page" -> put("\n")
                            "tab" -> put("\t"); "cell" -> put(" | ")
                            "emdash" -> put("—"); "endash" -> put("–"); "bullet" -> put("•")
                            "rquote" -> put("’"); "lquote" -> put("‘"); "rdblquote" -> put("”"); "ldblquote" -> put("“")
                            "uc" -> after = num ?: 1
                            "u" -> { swallow = 0; if (num != null && !skip) out.append((if (num < 0) num + 65536 else num).toChar()); swallow = after }
                            "fonttbl", "colortbl", "stylesheet", "info", "pict", "object", "header", "footer", "listtable", "listoverridetable", "themedata", "datastore" -> skip = true
                        }
                    } else if (n == '\'' && i + 3 < s.length) {
                        s.substring(i + 2, i + 4).toIntOrNull(16)?.let { put(String(byteArrayOf(it.toByte()), cp)) }; i += 4
                    } else { when (n) { '*' -> skip = true; '~' -> put(" "); '\\', '{', '}' -> put(n.toString()); '\n', '\r' -> put("\n") }; i += 2 }
                }
                c == '\n' || c == '\r' -> i++
                else -> { put(c.toString()); i++ }
            }
        }
        return tidy(out.toString())
    }

    // ── Tables ───────────────────────────────────────────────────────

    /** Comma, semicolon, tab or bar separated, with quotes that may hold line breaks. */
    fun table(s: String): List<List<String>> {
        val first = s.lineSequence().filter { it.isNotBlank() }.take(20).toList()
        val sep = charArrayOf('\t', ',', ';', '|').maxByOrNull { d -> first.count { d in it } * 1000 + (if (d == '\t') 500 else 0) + minOf(400, first.sumOf { l -> l.count { it == d } }) } ?: ','
        val rows = ArrayList<List<String>>(); var row = ArrayList<String>(); val cell = StringBuilder(); var quoted = false; var i = 0
        fun endCell() { row.add(cell.toString().trim()); cell.setLength(0) }
        fun endRow() { endCell(); if (row.any { it.isNotEmpty() }) rows += row; row = ArrayList() }
        while (i < s.length && rows.size < MAX_ROWS) {
            val c = s[i]
            if (quoted) { if (c == '"') { if (i + 1 < s.length && s[i + 1] == '"') { cell.append('"'); i++ } else quoted = false } else cell.append(c) }
            else when (c) {
                '"' -> if (cell.isBlank()) { cell.setLength(0); quoted = true } else cell.append(c)
                sep -> endCell()
                '\n' -> endRow()
                else -> cell.append(c)
            }
            i++
        }
        if (rows.size < MAX_ROWS && (cell.isNotEmpty() || row.isNotEmpty())) endRow()
        return rows
    }

    // ── Email files ──────────────────────────────────────────────────

    /** The email to read (with who and when) and the bare message (as Vigil's scam check sees one). */
    private fun mail(bytes: ByteArray): Pair<String, String>? = runCatching {
        val m = MimeMessage(Session.getInstance(Properties()), ByteArrayInputStream(bytes))
        val body = body(m).trim()
        val subject = runCatching { m.subject }.getOrNull().orEmpty()
        if (body.isEmpty() && subject.isEmpty()) return null
        val from = runCatching { m.from?.joinToString { it.toString() } }.getOrNull().orEmpty()
        val date = runCatching { m.sentDate }.getOrNull()?.toString().orEmpty()
        listOf("From: $from", "Date: $date", "Subject: $subject").filterNot { it.endsWith(": ") }.joinToString("\n") + "\n\n" + body to (if (subject.isBlank()) body else "$subject. $body")
    }.getOrNull()

    private fun body(p: Part, depth: Int = 0): String {
        if (depth > 8 || Part.ATTACHMENT.equals(runCatching { p.disposition }.getOrNull(), true)) return ""
        val c = runCatching { p.content }.getOrNull()
        return when {
            c is Multipart -> {
                val parts = (0 until minOf(c.count, 40)).map { c.getBodyPart(it) }
                if (p.isMimeType("multipart/alternative")) (parts.firstOrNull { it.isMimeType("text/plain") } ?: parts.lastOrNull())?.let { body(it, depth + 1) }.orEmpty()
                else parts.map { body(it, depth + 1) }.filter { it.isNotBlank() }.joinToString("\n\n")
            }
            c is Part -> body(c, depth + 1)
            p.isMimeType("text/html") -> html(words(c))
            p.isMimeType("text/*") -> tidy(words(c))
            else -> ""
        }
    }
    private fun words(c: Any?) = when (c) { is String -> c; is java.io.InputStream -> plain(c.use { it.readBytes() }); else -> "" }

    private fun mailbox(bytes: ByteArray): Read {
        val s = String(bytes, Charsets.ISO_8859_1)
        val cuts = Regex("(?m)^From [^\\n]*\\n(?=[A-Za-z][A-Za-z0-9-]*:)").findAll(s).map { it.range }.toList()
        if (cuts.isEmpty()) return mail(bytes)?.let { Read(it.first, messages = listOf(it.second)) } ?: throw Unreadable("I could not read this email file.")
        val mails = cuts.take(MAX_MAILS).mapIndexedNotNull { i, r -> mail(s.substring(r.last + 1, cuts.getOrNull(i + 1)?.first ?: s.length).toByteArray(Charsets.ISO_8859_1)) }
        return Read(mails.joinToString("\n\n\n") { it.first }, messages = mails.map { it.second }, cut = cuts.size > MAX_MAILS)
    }

    // ── Office files (zipped XML) and e-books ────────────────────────

    private fun office(bytes: ByteArray): Read {
        val files = LinkedHashMap<String, ByteArray>(); var total = 0
        runCatching {
            ZipInputStream(ByteArrayInputStream(bytes)).use { z ->
                while (true) {
                    val e = z.nextEntry ?: break
                    val n = e.name
                    val wanted = n == "word/document.xml" || n == "word/footnotes.xml" || n == "xl/sharedStrings.xml" || n == "content.xml" || n == "mimetype" ||
                        Regex("(ppt/slides/slide|xl/worksheets/sheet)\\d+\\.xml").matches(n) || Regex("(?i).*\\.x?html?").matches(n)
                    if (!wanted) continue
                    val out = ByteArrayOutputStream(); val buf = ByteArray(32 * 1024)
                    while (true) { val k = z.read(buf); if (k < 0) break; total += k; if (total > MAX_UNPACKED) throw Unreadable("This file is too large for me to read."); out.write(buf, 0, k) }
                    files[n] = out.toByteArray()
                }
            }
        }.onFailure { if (it is Unreadable) throw it; throw Unreadable("This file is damaged or protected with a password, so I can't read it.") }
        fun number(n: String) = Regex("(\\d+)\\D*$").find(n)?.groupValues?.get(1)?.toIntOrNull() ?: 0
        files["word/document.xml"]?.let { d -> return Read(told(tidy(words(d) + "\n\n" + (files["word/footnotes.xml"]?.let(::words) ?: "")))) }
        files.keys.filter { it.startsWith("ppt/slides/") }.sortedBy(::number).takeIf { it.isNotEmpty() }?.let { s -> return Read(told(tidy(s.joinToString("\n\n") { words(files.getValue(it)) }))) }
        files.keys.filter { it.startsWith("xl/worksheets/") }.sortedBy(::number).takeIf { it.isNotEmpty() }?.let { sheets ->
            val shared = files["xl/sharedStrings.xml"]?.let(::sharedStrings).orEmpty()
            val rows = ArrayList<List<String>>()
            for (n in sheets) { sheet(files.getValue(n), shared, rows); if (rows.size >= MAX_ROWS) break }
            return Read("", rows = rows, cut = rows.size >= MAX_ROWS)
        }
        files["content.xml"]?.let { c -> return if (String(files["mimetype"] ?: ByteArray(0)).contains("spreadsheet")) Read("", rows = openTable(c)) else Read(told(tidy(words(c)))) }
        if (String(files["mimetype"] ?: ByteArray(0)).contains("epub"))
            return Read(tidy(files.filterKeys { it.endsWith("html", true) || it.endsWith("htm", true) }.entries.sortedWith(compareBy({ number(it.key.substringAfterLast('/')) }, { it.key })).joinToString("\n\n") { told(html(plain(it.value))) }))
        throw Unreadable("This is a zip file. Unpack it first, then choose the documents inside.")
    }

    private fun parse(xml: ByteArray, h: DefaultHandler) {
        // An office file has no document type and declares no entities. One that does was made to attack the reader.
        val s = String(xml, Charsets.ISO_8859_1)
        if (starts(xml, 0xFE, 0xFF) || starts(xml, 0xFF, 0xFE) || "<!DOCTYPE" in s || "<!ENTITY" in s) throw Unreadable("This file is damaged or protected with a password, so I can't read it.")
        try { SAXParserFactory.newInstance().newSAXParser().parse(ByteArrayInputStream(xml), h) }
        catch (e: Unreadable) { throw e } catch (e: Enough) { return } catch (_: Exception) { throw Unreadable("This file is damaged or protected with a password, so I can't read it.") }
    }
    private class Enough : RuntimeException()
    private abstract class Walk : DefaultHandler() {
        override fun resolveEntity(publicId: String?, systemId: String?): InputSource = InputSource(ByteArrayInputStream(ByteArray(0)))
        override fun startElement(uri: String?, local: String?, q: String, a: Attributes) = open(q.substringAfter(':'), a)
        override fun endElement(uri: String?, local: String?, q: String) = close(q.substringAfter(':'))
        abstract fun open(n: String, a: Attributes)
        abstract fun close(n: String)
    }

    /** Word, PowerPoint and OpenDocument text: letters, paragraphs, and table cells kept on one line. */
    private fun words(xml: ByteArray): String {
        val out = StringBuilder()
        parse(xml, object : Walk() {
            var text = 0; var skip = 0; var cell = 0; var run = 0; var open = false
            override fun open(n: String, a: Attributes) {
                when (n) {
                    "Fallback", "annotation", "tracked-changes" -> skip++
                    "t" -> text++
                    "h" -> { text++; open = true }
                    "r" -> run++
                    "p" -> if (a.getValue("text:style-name") != null || open) { text++; open = true }
                    "text", "spreadsheet", "presentation" -> open = true          // OpenDocument keeps its letters straight in the paragraph
                    "tc", "table-cell" -> cell++
                    "tab" -> if (run > 0 || open) put("\t")
                    "br", "cr", "line-break" -> put("\n")
                    "s" -> if (open) put(" ")
                }
            }
            override fun close(n: String) {
                when (n) {
                    "Fallback", "annotation", "tracked-changes" -> skip--
                    "t" -> text--
                    "r" -> run--
                    "p", "h" -> { if (open && text > 0) text--; put(if (cell > 0) " " else "\n\n") }
                    "tc", "table-cell" -> { cell--; put(" | ") }
                    "tr", "table-row" -> put("\n")
                }
            }
            fun put(s: String) { if (skip == 0) out.append(s) }
            override fun characters(ch: CharArray, start: Int, length: Int) { if (text > 0 && skip == 0) out.append(ch, start, length) }
        })
        return out.toString()
    }

    private fun sharedStrings(xml: ByteArray): List<String> {
        val all = ArrayList<String>(); val one = StringBuilder()
        parse(xml, object : Walk() {
            var on = false; var skip = 0
            override fun open(n: String, a: Attributes) { if (n == "si") one.setLength(0) else if (n == "rPh") skip++ else if (n == "t") on = true }
            override fun close(n: String) { if (n == "si") all += one.toString() else if (n == "rPh") skip-- else if (n == "t") on = false }
            override fun characters(ch: CharArray, start: Int, length: Int) { if (on && skip == 0) one.append(ch, start, length) }
        })
        return all
    }

    private fun sheet(xml: ByteArray, shared: List<String>, rows: MutableList<List<String>>) {
        parse(xml, object : Walk() {
            var row = ArrayList<String>(); var type = ""; var col = 0; var on = false; val v = StringBuilder()
            override fun open(n: String, a: Attributes) {
                when (n) {
                    "row" -> row = ArrayList()
                    "c" -> { type = a.getValue("t").orEmpty(); v.setLength(0)
                        col = a.getValue("r")?.takeWhile { it.isLetter() }?.fold(0) { x, c -> x * 26 + (c.uppercaseChar() - 'A' + 1) }?.minus(1)?.takeIf { it >= 0 } ?: row.size }
                    "v", "t" -> on = true
                }
            }
            override fun close(n: String) {
                when (n) {
                    "v", "t" -> on = false
                    "c" -> if (col < 200) { while (row.size < col) row.add(""); val s = v.toString()
                        row.add(when (type) { "s" -> shared.getOrNull(s.trim().toIntOrNull() ?: -1).orEmpty(); "b" -> if (s == "1") "TRUE" else "FALSE"; else -> s }.trim()) }
                    "row" -> { if (row.any { it.isNotEmpty() }) rows += row; if (rows.size >= MAX_ROWS) throw Enough() }
                }
            }
            override fun characters(ch: CharArray, start: Int, length: Int) { if (on) v.append(ch, start, length) }
        })
    }

    private fun openTable(xml: ByteArray): List<List<String>> {
        val rows = ArrayList<List<String>>()
        parse(xml, object : Walk() {
            var row = ArrayList<String>(); val v = StringBuilder(); var inCell = false; var again = 1
            override fun open(n: String, a: Attributes) {
                if (n == "table-row") row = ArrayList()
                if (n == "table-cell" || n == "covered-table-cell") { inCell = true; v.setLength(0); again = a.getValue("table:number-columns-repeated")?.toIntOrNull() ?: 1 }
            }
            override fun close(n: String) {
                if (n == "p" && inCell) v.append(' ')
                if (n == "table-cell" || n == "covered-table-cell") { inCell = false; repeat(minOf(again, 200 - row.size).coerceAtLeast(0)) { row.add(v.toString().trim()) } }
                if (n == "table-row") { while (row.lastOrNull()?.isEmpty() == true) row.removeAt(row.lastIndex); if (row.isNotEmpty()) rows += row; if (rows.size >= MAX_ROWS) throw Enough() }
            }
            override fun characters(ch: CharArray, start: Int, length: Int) { if (inCell) v.append(ch, start, length) }
        })
        return rows
    }
}
