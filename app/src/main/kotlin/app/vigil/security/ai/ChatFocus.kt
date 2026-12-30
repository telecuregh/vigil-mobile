package app.vigil.security.ai

/** Fixed instructions for open-ended requests. Never interpolate a source or change tool access. */
internal object ChatFocus {
    fun forQuestion(question: String): String {
        val q = question.trim().lowercase(java.util.Locale.ROOT).removePrefix("please ")
        return when {
            q.startsWith("brainstorm ") || q.startsWith("give me ideas ") ->
                "Offer distinct ideas that fit the stated constraints. For each, include a concrete example or a first step. Respect the requested count."
            q.startsWith("compare ") || q.startsWith("help me choose ") ->
                "Compare the options against the same criteria. State the main trade-off and what would change your recommendation. Flag missing facts."
            q.startsWith("help me plan ") || q.startsWith("make a plan ") ->
                "Work backwards from the goal and constraints. Give ordered steps, dependencies and a way to measure progress."
            q.startsWith("design ") || q.startsWith("architect ") || q.startsWith("review the architecture ") ->
                "For software systems, identify assumptions, components, data flows and trust boundaries. Explain one design trade-off and how to verify the safeguards. Do not claim to have inspected a system."
            else -> ""
        }
    }
}
