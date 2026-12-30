package app.vigil.security.ai

import android.content.Context
import app.vigil.security.agent.Facts
import app.vigil.security.gateway.InjectionScreen

/** Explicit personal facts only. Keep the value out of routing keys and planner history. */
internal object QuickLearning {
    enum class Op { SAVE, READ, FORGET, CORRECT }
    data class Request(val op: Op, val slot: String, val value: String = "") {
        val ask get() = "What is $slot?"
    }
    private const val item = "color|food|drink|sport|book|movie|song|animal|hobby"
    private const val slotPattern = "my favorite (?:$item)|(?:my|our) (?:project name|team name|meeting day)"
    private val save = Regex("remember (?:that )?($slotPattern) is (.+)",RegexOption.IGNORE_CASE)
    private val read = Regex("(?:(?:what's|what is|tell me|remind me of) ($slotPattern)|remind me what ($slotPattern) is)")
    private val forget = Regex("forget ($slotPattern)")
    private val like = Regex("(?:what|which) ($item) do i like (?:best|most)")
    private val name = Regex("what (?:do (?:we|i) call|is) (my|our) (project|team)(?: called)?")
    private val correct = Regex("(?:(?:actually|no)[, ]+it(?:'s| is)|change that to) (.+)",RegexOption.IGNORE_CASE)
    private val valuePattern = Regex("""[\p{L}][\p{L}'-]*(?: [\p{L}][\p{L}'-]*){0,4}""")
    private fun canonical(s:String) = s.lowercase().replace("favourite","favorite").replace("colour","color").replace("preferred","favorite")
    fun parse(input:String, prior:String?): Request? {
        if (input.length > 320 || '\n' in input || '\r' in input) return null
        val raw = input.trim().replace('’','\'').trimEnd('.','!','?')
        val q = canonical(raw)
        read.matchEntire(q)?.let { return Request(Op.READ,it.groupValues.drop(1).first(String::isNotEmpty)) }
        like.matchEntire(q)?.let { return Request(Op.READ,"my favorite "+it.groupValues[1]) }
        name.matchEntire(q)?.let { return Request(Op.READ,it.groupValues[1]+" "+it.groupValues[2]+" name") }
        forget.matchEntire(q)?.let { return Request(Op.FORGET,it.groupValues[1]) }
        // Normalize only the label. Preserve spelling and case in the actual answer.
        save.matchEntire(q)?.let {
            return Request(Op.SAVE,it.groupValues[1],raw.substringAfterDelimiterIs())
        }
        if (prior?.startsWith("fact/")==true && Regex(slotPattern).matches(prior.removePrefix("fact/"))) {
            correct.matchEntire(raw)?.let { return Request(Op.CORRECT,prior.removePrefix("fact/"),it.groupValues[1]) }
        }
        return null
    }

    private fun String.substringAfterDelimiterIs() = substring(Regex(" is ",RegexOption.IGNORE_CASE).find(this)!!.range.last+1)

    fun safe(value:String) = value.length <= 48 && valuePattern.matches(value) &&
        !MemoryRules.sensitive(value) && !Facts.secret(value) && !InjectionScreen.hit(value)

    fun answer(ctx: Context, request: Request): Answer {
        val (op,slot,value) = request
        fun say(text:String, remember:Boolean=false) = Answer(Companion.MEMORY,text,verbatim=true,
            spoken=text,guideKey=if (remember) "fact/$slot" else null)
        if (!ConversationMemory.enabled(ctx)) return say("Conversation memory is off.")
        val old = ConversationMemory.all(ctx).lastOrNull { it.ask == request.ask }
        val label = slot.replaceFirst(Regex("^(my|our) "), "your ")
        if (op != Op.SAVE && old == null) return say("I don’t have $label saved.")
        return when (op) {
            Op.READ -> say("Your ${label.removePrefix("your ")} is ${old!!.text}.",true)
            Op.FORGET -> if (ConversationMemory.delete(ctx,listOf(old!!))) say("I’ve forgotten $label.")
                         else say("I couldn’t remove that.")
            Op.SAVE, Op.CORRECT -> when {
                !safe(value) -> say("I didn’t save that. Use a short name or preference without private details.")
                !ConversationMemory.teach(ctx,request.ask,value) -> say("I couldn’t save that.")
                op == Op.CORRECT -> say("Got it. $value it is.",true)
                else -> say("I’ll remember that $label is $value.",true)
            }
        }
    }
}
