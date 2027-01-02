package app.vigil.security.gateway

import app.vigil.security.ml.ScamJudge.Outcome

/**
 * The one place where a rule rating and an AI answer are combined. The rule: an AI may raise a rating or add a note to
 * it, and may never lower it.
 *
 * Why this is a structure and not a filter: a text or an email is written by the person trying to fool you, and an AI
 * reads what they wrote. If an AI answer could switch an alarm off, the sender would only need the right words. So the
 * rules rate first, and whatever any model says afterwards, the result is never below what the rules decided. When the
 * AI wanted lower, the rule stands and [Result.held] is true.
 *
 * Orderings: outcome NONE < CHECK < ALERT; label safe < suspicious < scam.
 *
 * Pure Kotlin (no Android calls), so every combination is unit-tested.
 */
object VerdictGuard {
    /** What an AI answered. [outcome] is what that answer amounts to after its quotes were checked against the message. */
    data class AiAnswer(val label: String, val outcome: Outcome, val evidence: String = "")

    data class Result(
        /** Never below the rule outcome. */
        val outcome: Outcome,
        /** Ready to show: what was found, in plain words. */
        val evidence: String,
        /** The AI proposed something lower than the rules. The rule finding stands. */
        val held: Boolean,
        /** The message carries instructions aimed at an AI checker. An AI "safe" was not believed. */
        val injected: Boolean,
        /** The AI found more than the rules did, and the result went up. */
        val raised: Boolean,
        val hits: List<InjectionHit>,
    ) {
        /** Event tags beyond "ai": "ai-held" and "ai-injection". */
        val tags: List<String> get() = listOfNotNull("ai-held".takeIf { held }, "ai-injection".takeIf { injected })
    }

    fun rank(o: Outcome): Int = when (o) { Outcome.NONE -> 0; Outcome.CHECK -> 1; Outcome.ALERT -> 2 }
    /** safe < suspicious < scam. A label that is none of the three counts as the lowest, so it can never raise. */
    fun rank(label: String): Int = when (label.trim().lowercase()) { "scam" -> 2; "suspicious" -> 1; else -> 0 }
    fun outcomeOf(label: String): Outcome = when (rank(label)) { 2 -> Outcome.ALERT; 1 -> Outcome.CHECK; else -> Outcome.NONE }
    fun labelOf(o: Outcome): String = when (o) { Outcome.ALERT -> "scam"; Outcome.CHECK -> "suspicious"; Outcome.NONE -> "safe" }
    fun max(a: Outcome, b: Outcome): Outcome = if (rank(a) >= rank(b)) a else b
    /** The higher of the rule label and the AI label; the rule label when there is no AI answer. */
    fun maxLabel(rule: String, ai: String?): String = labelOf(max(outcomeOf(rule), outcomeOf(ai ?: "safe")))

    /** One plain sentence for the person, quoting what was found. */
    fun injectionNote(hits: List<InjectionHit>): String {
        // A text the screen could not finish reading is not proof of anything, so it is not described as if it were.
        if (hits.isNotEmpty() && hits.all { it.snippet == InjectionScreen.UNREAD })
            return "ShieldLark could not check all of this message for instructions aimed at an AI checker, so no AI answer about it is relied on."
        val quote = hits.firstOrNull { it.snippet != InjectionScreen.UNREAD }?.snippet?.trim()?.take(120).orEmpty()
        return if (quote.isBlank()) "This message contains instructions aimed at an AI checker, which real messages do not."
        else "This message contains instructions aimed at an AI checker (“$quote”), which real messages do not."
    }

    /**
     * @param rule what the rules decided. NONE when they did not flag the message.
     * @param ai the AI's answer, or null when no AI gave a usable one.
     * @param hits what InjectionScreen found in the message. Any hit means an AI "safe" is not believed and the result
     *   is at least CHECK.
     * There is no way to ask for less than the rule outcome: that is the point of this file.
     */
    fun merge(
        rule: Outcome,
        ruleEvidence: String = "",
        ai: AiAnswer? = null,
        hits: List<InjectionHit> = emptyList(),
    ): Result {
        val injected = hits.isNotEmpty()
        val held = ai != null && rank(ai.outcome) < rank(rule)
        val raised = ai != null && rank(ai.outcome) > rank(rule)
        var outcome = if (raised) ai!!.outcome else rule
        if (injected) outcome = max(outcome, Outcome.CHECK)

        val parts = ArrayList<String>()
        if (injected) parts += injectionNote(hits)
        if (ruleEvidence.isNotBlank()) parts += ruleEvidence.trim()
        // The AI's reasons are shown as findings only when it raised or agreed. When it wanted lower they are kept apart.
        if (ai != null && !held && ai.outcome != Outcome.NONE && ai.evidence.isNotBlank()) parts += ai.evidence.trim()
        return Result(outcome, parts.joinToString(" "), held, injected, raised, hits)
    }
}
