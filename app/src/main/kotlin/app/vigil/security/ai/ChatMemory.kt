package app.vigil.security.ai

/**
 * Decides whether the model can go on from what it already holds in memory. Reading the instructions, the guides and the
 * earlier turns again is the slowest part of a follow-up, so an open conversation is kept and only the new question is read.
 * It is opened again when the instructions differ, when the chat on the screen is no longer the one the model remembers, or
 * when it is nearly full.
 */
object ChatMemory {
    /** What an open conversation holds. [asked] are the person's questions in it, oldest first. */
    data class Open(val key: String, val asked: List<String>, val tokens: Int)
    sealed class Plan {
        object Continue : Plan()
        /** Start again with these earlier turns, oldest first. */
        data class Start(val turns: List<Pair<Boolean, String>>) : Plan()
    }

    /** Room kept for an answer. */
    const val ANSWER_TOKENS = 420

    /** A rough count that errs on the high side: English runs near four characters a token, Spanish and lists near three. */
    fun roughTokens(text: String): Int = if (text.isEmpty()) 0 else {
        val wide = text.count { it.code > 0x2E7F }
        wide + (text.length - wide) / 3 + 4
    }

    /** [turns] is the chat on the screen as (fromUser, text), oldest first; [next] is what will be sent. */
    fun plan(open: Open?, key: String, turns: List<Pair<Boolean, String>>, next: String, context: Int, system: String, answer: Int = ANSWER_TOKENS): Plan {
        val asked = turns.filter { it.first }.map { it.second }
        val need = roughTokens(next) + answer
        if (open != null && open.key == key && open.tokens + need <= context && asked.isNotEmpty() == open.asked.isNotEmpty() &&
            open.asked.size >= asked.size && open.asked.takeLast(asked.size) == asked) return Plan.Continue
        return Plan.Start(fit(turns, context - need - roughTokens(system)))
    }

    /** The newest whole question-and-answer pairs that fit in [room] tokens. A long old answer is cut, never the question. */
    fun fit(turns: List<Pair<Boolean, String>>, room: Int): List<Pair<Boolean, String>> {
        val pairs = turns.chunked(2).filter { it.size == 2 && it[0].first && !it[1].first }
        val out = ArrayDeque<Pair<Boolean, String>>()
        var left = minOf(room, HISTORY_TOKENS)
        for (pair in pairs.asReversed().take(MAX_PAIRS)) {
            val question = pair[0].second.take(MAX_OLD_QUESTION)
            val answer = pair[1].second.let { if (it.length <= MAX_OLD_ANSWER) it else it.take(MAX_OLD_ANSWER).substringBeforeLast(' ') + "…" }
            val cost = roughTokens(question) + roughTokens(answer)
            if (cost > left) break
            left -= cost
            out.addFirst(false to answer)
            out.addFirst(true to question)
        }
        return out.toList()
    }

    private const val HISTORY_TOKENS = 1200
    private const val MAX_PAIRS = 6
    private const val MAX_OLD_QUESTION = 600
    private const val MAX_OLD_ANSWER = 900
}
