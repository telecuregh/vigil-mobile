package app.vigil.security.train

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/** A message with what it is. */
@Serializable data class Example(val scam: Boolean, val text: String)
/** What to answer to what. */
@Serializable data class Reply(val ask: String, val answer: String)

/**
 * What a file holds, worked out from the file itself: messages already marked scam or real, questions with their answers, or
 * something to know. [messages] are the separate messages in it, for when the person says "these are all scams".
 */
internal class Found(
    val name: String, val text: String, val examples: List<Example>, val replies: List<Reply>, val messages: List<String>,
    /** Rows with no usable mark, and why the file was not read to its end. */
    val unmarked: Int = 0, val partial: String = "",
) {
    val letters: Int get() = text.count(Char::isLetter)
    /** The file is a list of questions with their answers, not a document that happens to hold a few. */
    val mostlyReplies: Boolean get() = replies.isNotEmpty() && (messages.isEmpty() || replies.sumOf { it.ask.length + it.answer.length } * 2 >= text.length)
}

internal object Findings {
    const val MAX_EXAMPLES = 5_000
    const val MAX_REPLIES = 500
    const val MAX_CHARS = 1_500_000
    private const val EXAMPLE = 2_000
    private val json = Json { isLenient = true; ignoreUnknownKeys = true }

    private val SCAM = setOf("scam", "spam", "phishing", "phish", "fraud", "fraudulent", "smishing", "smish", "vishing", "malicious", "fake", "unsafe", "suspicious", "junk", "estafa", "fraude", "phishing email", "scam message", "falso")
    private val REAL = setOf("ham", "real", "legit", "legitimate", "safe", "normal", "benign", "genuine", "not spam", "not scam", "not a scam", "no scam", "not phishing", "non-spam", "non-scam", "notspam", "nonspam", "safe email", "legítimo", "legitimo", "seguro", "verdadero")
    private val YES = setOf("1", "1.0", "true", "yes", "y", "si", "sí")
    private val NO = setOf("0", "0.0", "false", "no", "n")

    /** Column names that hold the mark. A yes under the second kind means the message is real. */
    private val MARK = setOf("label", "labels", "class", "category", "type", "target", "verdict", "mark", "result", "status", "tag", "email type", "message type", "etiqueta", "tipo", "v1", "scam", "is_scam", "isscam", "spam", "is_spam", "isspam", "phishing", "is_phishing", "fraud", "is_fraud", "estafa")
    /** Columns where yes and no, or 1 and 0, are about scams. A "status" of yes can mean anything. */
    private val SAYS = setOf("label", "labels", "class", "target", "v1", "etiqueta", "scam", "is_scam", "isscam", "spam", "is_spam", "isspam", "phishing", "is_phishing", "fraud", "is_fraud", "estafa")
    private val MARK_REAL = setOf("real", "is_real", "legit", "is_legit", "legitimate", "safe", "is_safe", "genuine", "ham", "is_ham")
    private val TEXT = listOf("text", "message", "messages", "body", "content", "sms", "email", "email text", "message_text", "text_", "mail", "msg", "v2", "texto", "mensaje", "correo")
    private val ASK = setOf("question", "questions", "q", "ask", "prompt", "instruction", "input", "user", "when i say", "i say", "human", "pregunta", "cuando digo")
    private val ANSWER = setOf("answer", "answers", "a", "reply", "response", "completion", "output", "vigil says", "you say", "assistant", "gpt", "respuesta", "vigil dice")

    private fun norm(s: String) = s.trim().trim('"', '\'', '*', ':').lowercase().replace(Regex("\\s+"), " ")
    /** true = scam. A bare 1 or 0 counts only in a column that says what it is. */
    private fun mark(cell: String, named: Boolean, flipped: Boolean): Boolean? {
        val c = norm(cell)
        return when {
            c in SCAM -> true
            c in REAL -> false
            named && c in YES -> !flipped
            named && c in NO -> flipped
            else -> null
        }
    }

    fun of(name: String, read: DocText.Read, kind: DocText.Kind, partial: String = ""): Found {
        var rows = read.rows; var text = read.text; var cut = partial
        if (kind == DocText.Kind.JSON) {
            val j = jsonRows(text)
            if (j != null) { if (j.second.isNotEmpty()) return found(name, readable(j.second), emptyList(), j.second, emptyList(), cut); rows = j.first; text = "" }
        }
        // "ham<tab>See you at five": a list of marked messages kept as plain text.
        if (kind == DocText.Kind.TEXT && rows.isEmpty()) markedLines(text)?.let { return found(name, "", it.first, emptyList(), emptyList(), cut, it.second) }
        if (read.cut && cut.isEmpty()) cut = "Only the first ${DocText.MAX_ROWS} rows were read."
        if (rows.isEmpty()) {
            val replies = asked(text)
            return found(name, text, emptyList(), replies, read.messages.ifEmpty { apart(text) }, cut)
        }
        val head = rows.first().map(::norm)
        val titled = rows.size > 1 && head.all { it.length <= 40 } && head.count { it.isNotEmpty() } >= 1 && head.none { h -> h.toDoubleOrNull() != null } && head.filter { it.isNotEmpty() }.let { it.size == it.toSet().size } &&
            // "ham" on top of a column of ham and spam is the first message, not a name.
            head.withIndex().none { (i, h) -> (h in SCAM || h in REAL) && rows.asSequence().drop(1).take(50).map { norm(it.getOrElse(i) { "" }) }.filter { it.isNotEmpty() }.toList().let { v -> v.count { it in SCAM || it in REAL } * 2 >= v.size } }
        val body = if (titled) rows.drop(1) else rows
        val width = body.maxOfOrNull { it.size } ?: 0
        fun col(i: Int) = body.asSequence().map { it.getOrElse(i) { "" } }

        if (titled) {
            val q = head.indexOfFirst { it in ASK }; val a = head.indexOfFirst { it in ANSWER }
            if (q >= 0 && a >= 0) {
                val replies = body.map { Reply(it.getOrElse(q) { "" }.trim(), it.getOrElse(a) { "" }.trim()) }.filter { it.ask.isNotEmpty() && it.answer.isNotEmpty() }
                if (replies.isNotEmpty()) return found(name, readable(replies), emptyList(), replies, emptyList(), cut)
            }
        }
        val sample = minOf(body.size, 500)
        val markAt = (0 until width).filter { i ->
            val named = titled && head.getOrElse(i) { "" }.let { it in SAYS || it in MARK_REAL }
            val filled = col(i).take(sample).filter { it.isNotBlank() }.toList()
            filled.isNotEmpty() && filled.count { mark(it, named, false) != null } >= filled.size * 0.9
        }.maxByOrNull { i -> if (titled && head.getOrElse(i) { "" }.let { it in MARK || it in MARK_REAL }) 1 else 0 }
        val textAt = (if (titled) TEXT.firstNotNullOfOrNull { t -> head.indexOf(t).takeIf { it >= 0 && it != markAt } } else null)
            ?: (0 until width).filter { it != markAt }.maxByOrNull { i -> col(i).take(sample).sumOf { it.length } }
        val wordy = textAt != null && col(textAt).take(sample).map { it.length }.toList().let { it.isNotEmpty() && it.average() >= 20 }
        val subject = if (titled) head.indexOf("subject").takeIf { it >= 0 && it != textAt } else null
        fun message(r: List<String>) = listOfNotNull(subject?.let { r.getOrElse(it) { "" } }?.takeIf { it.isNotBlank() }?.let { "$it." }, // "spam,You won, call now": commas in a message that nobody put quotes around.
            if (markAt == 0 && textAt == 1 && head.size <= 2) r.drop(1).filter { it.isNotEmpty() }.joinToString(", ") else r.getOrElse(textAt!!) { "" }).joinToString(" ").trim()

        if (markAt != null && wordy) {
            val name0 = if (titled) head[markAt] else ""
            val named = name0 in SAYS || name0 in MARK_REAL
            var bare = 0
            val examples = body.mapNotNull { r ->
                val m = mark(r.getOrElse(markAt) { "" }, named, name0 in MARK_REAL); val t = message(r)
                if (m == null || t.count(Char::isLetter) < 10) { bare++; null } else Example(m, t.take(EXAMPLE))
            }
            if (examples.isNotEmpty()) return found(name, "", examples, emptyList(), emptyList(), cut, bare)
        }
        // A plain table. Every row carries the names of its columns, so that one row can be understood alone.
        val lines = if (titled) body.map { r -> r.mapIndexedNotNull { i, c -> c.takeIf { it.isNotBlank() }?.let { v -> rows.first().getOrNull(i)?.trim()?.takeIf { it.isNotEmpty() }?.let { "$it: $v" } ?: v } }.joinToString("; ") }
            else body.map { r -> r.filter { it.isNotBlank() }.joinToString("; ") }
        val named = titled && textAt != null && head[textAt] in TEXT
        return found(name, lines.joinToString("\n"), emptyList(), emptyList(), if (wordy && (named || width == 1)) body.map(::message).filter { it.length >= 15 } else emptyList(), cut)
    }

    private fun found(name: String, text: String, examples: List<Example>, replies: List<Reply>, messages: List<String>, partial: String, unmarked: Int = 0): Found {
        val ex = examples.distinctBy { it.text }
        // Both kinds are kept when there are too many: a list that starts with thousands of real messages has scams after them.
        val kept = if (ex.size <= MAX_EXAMPLES) ex else ex.partition { it.scam }.let { (s, r) -> val s1 = s.take(maxOf(MAX_EXAMPLES / 2, MAX_EXAMPLES - r.size)); s1 + r.take(MAX_EXAMPLES - s1.size) }
        val notes = listOfNotNull(partial.ifEmpty { null },
            if (text.length > MAX_CHARS) "It is very long, so only the first part was read." else null,
            if (kept.size < ex.size) "It has ${ex.size} messages. I took $MAX_EXAMPLES of them." else null,
            if (replies.size > MAX_REPLIES) "It has ${replies.size} questions. I took the first $MAX_REPLIES as fixed answers and can look up the rest." else null)
        return Found(name, text.take(MAX_CHARS), kept, replies.take(MAX_REPLIES).map { Reply(it.ask.take(300), it.answer.take(2_000)) }, messages.map { it.take(EXAMPLE) }.distinct().take(MAX_EXAMPLES), unmarked, notes.joinToString(" "))
    }

    private fun readable(r: List<Reply>) = r.joinToString("\n\n") { "Question: ${it.ask}\nAnswer: ${it.answer}" }

    /** "Q: ... A: ..." in ordinary text. */
    private val Q = Regex("(?i)^\\s*(?:\\d{1,3}[.)]\\s*)?(?:q|question|pregunta|when i say|cuando digo)\\s*\\d{0,3}\\s*[:.)-]\\s*(.+)$")
    private val A = Regex("(?i)^\\s*(?:a|answer|respuesta|vigil says|say|vigil dice)\\s*\\d{0,3}\\s*[:.)-]\\s*(.*)$")
    fun asked(text: String): List<Reply> {
        val out = ArrayList<Reply>(); var ask = ""; var answer: StringBuilder? = null
        fun end() { val a = answer; if (ask.isNotEmpty() && a != null && a.isNotBlank()) out += Reply(ask, a.toString().trim()); ask = ""; answer = null }
        for (line in text.lineSequence()) {
            val q = Q.matchEntire(line)
            if (q != null) { end(); ask = q.groupValues[1].trim(); continue }
            val a = if (ask.isNotEmpty() && answer == null) A.matchEntire(line) else null
            if (a != null) { answer = StringBuilder(a.groupValues[1]); continue }
            val now = answer
            if (now != null) { if (line.isBlank() && now.isNotBlank()) end() else now.append('\n').append(line) } else if (ask.isNotEmpty() && line.isNotBlank()) ask += " " + line.trim()
        }
        end()
        return out
    }

    /** Lines that each start with scam or real. Null when it is not such a list. */
    private val MARKED = Regex("^\\s*[\"\\[(]?([\\p{L} -]{2,16}?)[\"\\])]?\\s*(?:\\t|[:|,;]|\\s-\\s)\\s*(.{10,})$")
    private fun markedLines(text: String): Pair<List<Example>, Int>? {
        val lines = text.lineSequence().filter { it.isNotBlank() }.toList()
        if (lines.size < 2) return null
        val got = lines.map { l -> MARKED.matchEntire(l)?.let { m -> mark(m.groupValues[1], false, false)?.let { Example(it, m.groupValues[2].trim().trim('"').take(EXAMPLE)) } } }
        val good = got.filterNotNull()
        return if (good.size >= 2 && good.size >= lines.size * 0.8) good to lines.size - good.size else null
    }

    /** The separate messages in plain text: blocks with a blank line between them, or else lines. */
    fun apart(text: String): List<String> {
        val blocks = text.split(Regex("\\n\\s*\\n+")).map { it.trim() }.filter { it.count(Char::isLetter) >= 10 }
        if (blocks.size >= 2) return blocks
        val lines = text.lines().map { it.trim().trimStart('•', '-', '*').trim() }.filter { it.isNotEmpty() }
        return if (lines.size >= 2 && lines.count { it.length >= 25 } >= lines.size * 0.8) lines.filter { it.count(Char::isLetter) >= 10 } else listOfNotNull(text.trim().takeIf { it.count(Char::isLetter) >= 10 })
    }

    // ── JSON ─────────────────────────────────────────────────────────

    /** Rows with their column names on top, or conversations written for training a model. Null when it is neither. */
    private fun jsonRows(text: String): Pair<List<List<String>>, List<Reply>>? {
        val whole = runCatching { json.parseToJsonElement(text) }.getOrNull()
        val items: List<JsonElement> = when (whole) {
            is JsonArray -> whole
            is JsonObject -> whole.values.filterIsInstance<JsonArray>().maxByOrNull { it.size }?.takeIf { a -> a.any { it is JsonObject } } ?: listOf(whole)
            else -> text.lineSequence().filter { it.isNotBlank() }.map { l -> runCatching { json.parseToJsonElement(l) }.getOrNull() }.toList().let { l -> if (l.isNotEmpty() && l.count { it is JsonObject } >= l.size * 0.9) l.filterIsInstance<JsonObject>() else return null }
        }
        if (items.isEmpty()) return null
        if (items.all { it is JsonPrimitive }) return listOf(listOf("text")) + items.map { listOf((it as JsonPrimitive).contentOrNull.orEmpty()) } to emptyList()
        val objects = items.filterIsInstance<JsonObject>().take(DocText.MAX_ROWS)
        if (objects.isEmpty()) return null
        val talks = objects.mapNotNull { o -> (o["messages"] ?: o["conversations"]) as? JsonArray }
        if (talks.size >= objects.size * 0.9) return emptyList<List<String>>() to talks.flatMap { t ->
            val said = t.filterIsInstance<JsonObject>().map { m -> cell(m["role"] ?: m["from"]).lowercase() to cell(m["content"] ?: m["value"]) }
            said.zipWithNext().filter { (a, b) -> a.first in ASK && b.first in ANSWER && a.second.isNotBlank() && b.second.isNotBlank() }.map { (a, b) -> Reply(a.second, b.second) }
        }
        val keys = LinkedHashSet<String>(); objects.take(200).forEach { keys += it.keys }
        return listOf(keys.toList()) + objects.map { o -> keys.map { cell(o[it]) } } to emptyList()
    }
    private fun cell(e: JsonElement?): String = when (e) { null -> ""; is JsonPrimitive -> e.contentOrNull.orEmpty(); else -> e.toString() }
}
