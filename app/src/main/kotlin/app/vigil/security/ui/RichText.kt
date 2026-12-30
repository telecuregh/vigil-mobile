package app.vigil.security.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp

/** The little formatting a model writes: headings, lists, bold, italics, quotes and code. Links are never made: an address stays plain text. */
internal object Rich {
    enum class Kind { TEXT, HEADING, ITEM, QUOTE, CODE }
    data class Block(val kind: Kind, val text: String, val mark: String = "", val depth: Int = 0)

    private val HEAD = Regex("^#{1,6}\\s+(.+?)\\s*#*$")
    private val BULLET = Regex("^(\\s*)[-*•+]\\s+(.+)$")
    private val NUMBER = Regex("^(\\s*)(\\d{1,3})[.)]\\s+(.+)$")
    private val RULE = Regex("^\\s*(?:-{3,}|\\*{3,}|_{3,})\\s*$")

    /** Safe on text that is still being written. */
    fun blocks(text: String): List<Block> {
        val out = ArrayList<Block>(); val para = ArrayList<String>(); var code: ArrayList<String>? = null
        fun flush() { if (para.isNotEmpty()) { out += Block(Kind.TEXT, para.joinToString("\n")); para.clear() } }
        for (line in text.split('\n')) {
            if (line.trimStart().startsWith("```")) { val open = code; if (open == null) { flush(); code = ArrayList() } else { out += Block(Kind.CODE, open.joinToString("\n")); code = null }; continue }
            val within = code; if (within != null) { within += line; continue }
            val head = HEAD.find(line); val item = BULLET.find(line); val number = NUMBER.find(line)
            when {
                line.isBlank() || RULE.matches(line) -> flush()
                head != null -> { flush(); out += Block(Kind.HEADING, head.groupValues[1].replace("**", "")) }
                item != null -> { flush(); out += Block(Kind.ITEM, item.groupValues[2], "•", item.groupValues[1].length / 2) }
                number != null -> { flush(); out += Block(Kind.ITEM, number.groupValues[3], number.groupValues[2] + ".", number.groupValues[1].length / 2) }
                line.startsWith(">") -> { flush(); val q = line.removePrefix(">").trim(); val last = out.lastOrNull()
                    if (last?.kind == Kind.QUOTE) out[out.lastIndex] = last.copy(text = last.text + "\n" + q) else out += Block(Kind.QUOTE, q) }
                else -> para += line
            }
        }
        flush(); code?.let { out += Block(Kind.CODE, it.joinToString("\n")) }
        return out
    }

    private val SPAN = Regex("`([^`\\n]+)`|\\*\\*(?=\\S)(.+?)(?<=\\S)\\*\\*|(?<![\\w*])\\*(?=\\S)([^*\\n]+?)(?<=\\S)\\*(?![\\w*])")

    fun inline(text: String): AnnotatedString = buildAnnotatedString {
        var at = 0
        for (m in SPAN.findAll(text)) {
            append(text.substring(at, m.range.first))
            when {
                m.groups[1] != null -> withStyle(SpanStyle(fontFamily = FontFamily.Monospace)) { append(m.groupValues[1]) }
                m.groups[2] != null -> withStyle(SpanStyle(fontWeight = FontWeight.SemiBold)) { append(m.groupValues[2]) }
                else -> withStyle(SpanStyle(fontStyle = FontStyle.Italic)) { append(m.groupValues[3]) }
            }
            at = m.range.last + 1
        }
        // The first half of a bold mark that is still being written.
        append(text.substring(at).let { rest -> if (rest.split("**").size == 2) rest.replace("**", "") else rest })
    }

    /** Without the marks, for reading aloud, copying to a message or a report. */
    fun plain(text: String): String = blocks(text).joinToString("\n") { (if (it.kind == Kind.ITEM) it.mark + " " else "") + inline(it.text).text }
}

/** An answer written by the model. */
@Composable
fun RichText(text: String, modifier: Modifier = Modifier) {
    val blocks = remember(text) { Rich.blocks(text) }
    Column(modifier, verticalArrangement = Arrangement.spacedBy(8.dp)) {
        blocks.forEach { b ->
            when (b.kind) {
                Rich.Kind.HEADING -> Text(b.text, Modifier.padding(top = 4.dp).semantics { heading() }, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                Rich.Kind.ITEM -> Row(Modifier.padding(start = (b.depth.coerceAtMost(3) * 14).dp)) {
                    Text(b.mark, Modifier.widthIn(min = 20.dp).padding(end = 6.dp), style = MaterialTheme.typography.bodyMedium)
                    Text(Rich.inline(b.text), style = MaterialTheme.typography.bodyMedium)
                }
                Rich.Kind.QUOTE -> Text(Rich.inline(b.text), Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(10.dp)).padding(12.dp),
                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Rich.Kind.CODE -> Text(b.text, Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(10.dp)).padding(12.dp),
                    style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Rich.Kind.TEXT -> Text(Rich.inline(b.text), style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}
