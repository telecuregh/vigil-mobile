package app.vigil.security.ai

import android.content.Context

/** What Vigil did and thought before it answered. [steps] come from the app itself, [text] is the model's own thinking. In memory only. */
data class Thinking(val steps: List<String> = emptyList(), val text: String = "") { val empty get() = steps.isEmpty() && text.isBlank() }

/**
 * Thinking before a written answer. The strong models write their thoughts apart from the answer, so they can be shown while
 * the person waits and folded away afterwards. In a spoken talk there is none: the wait would feel like not being heard.
 */
object Thoughts {
    /** Tokens of thinking: about six seconds on a recent phone. */
    const val BUDGET = 320
    private fun p(ctx: Context) = ctx.getSharedPreferences("personal_ai", Context.MODE_PRIVATE)
    fun on(ctx: Context) = p(ctx).getBoolean("thinking", true)
    fun setOn(ctx: Context, on: Boolean) = p(ctx).edit().putBoolean("thinking", on).apply()

    private val LIGHT = Regex("(?i)^(?:hi|hey|hello|yo|good (?:morning|afternoon|evening|night)|thanks?|thank you|ok(?:ay)?|cool|nice|great|bye|goodbye|lol|yes|no|sure|how are you|what'?s up|who (?:made|created|are) you)\\b.{0,24}$")
    /** Greetings and thanks get an answer at once. */
    fun worth(question: String): Boolean = question.trim().let { it.length >= 12 && !LIGHT.matches(it) }

    // The model also goes over how it was told to write. That says nothing about the question.
    private val ABOUT_ITSELF = Regex("(?i)\\bpersona\\b|\\bconstraints?\\b|\\binstructions?\\b|\\bguidelines?\\b|system prompt|final (?:output|polish|check|answer)|self-correction|\\breview against\\b|\\bi am vigil\\b|vigil'?s? (?:rules|approach|persona)|\\((?:check|yes)\\.?\\)|\\? ?(?:yes|check|n/a)\\b|\\bstart with the answer\\b|\\beveryday words\\b|\\bfinished piece\\b|\\bdraft(?:ing)? (?:the )?(?:response|answer|content)\\b|\\bstructure the (?:response|answer)\\b|\\boutput generation\\b|\\bno (?:greeting|praise|comment)\\b|\\bi (?:must|need to|should) (?:write|start|use|give|answer|avoid|adopt|sound)\\b|internal monologue|^tone\\b|\\bsamuel amoah danquah\\b")
    private val MARK = Regex("^\\s*(?:\\d{1,2}[.)]|[*•-])\\s+")
    private val LABEL = Regex("(?i)^(?:thinking process|analy[sz]e the (?:request|question|user'?s? (?:request|question|input))|understand the request|the request)\\s*:?\\s*")

    /** The model's thoughts as short plain lines, without its notes about its own instructions. Safe on text that is still being written. */
    fun tidy(raw: String): String {
        val out = ArrayList<String>()
        for (line in ChatPrompt.lines(raw).split('\n')) {
            var t = line.replace(MARK, "").replace("**", "").replace(Regex("(?<![\\w*])\\*([^*\\n]+)\\*(?![\\w*])"), "$1").trim().trim('*', '`').trim()
            t = t.replace(LABEL, "").trim()
            if (t.length < 3 || ABOUT_ITSELF.containsMatchIn(t)) continue
            // A heading whose points were all left out says nothing either.
            if (t.endsWith(':') && out.lastOrNull()?.endsWith(':') == true) out.removeAt(out.lastIndex)
            if (t != out.lastOrNull()) out += t.replaceFirstChar { it.uppercase() }
        }
        return out.joinToString("\n")
    }
    /** For thoughts that are complete: a last line cut off in the middle, or a heading with nothing under it, is dropped. */
    fun finished(raw: String): String = tidy(raw).split('\n').let { if (it.size > 1 && it.last().last() !in ".!?:)\"”") it.dropLast(1) else it }.dropLastWhile { it.endsWith(':') || it.isBlank() }.joinToString("\n")
}
