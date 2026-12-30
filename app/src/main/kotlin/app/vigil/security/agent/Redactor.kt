package app.vigil.security.agent

/**
 * Takes personal details out before anything goes to the server. In the person's own words they become numbered marks that
 * are put back on this phone, so "text 555 010 1234" still works. Details read from a screen are removed and never put back.
 */
class Redactor {
    private val kept = LinkedHashMap<String, String>()

    fun goal(text: String): String = replace(withoutPasswords(text)) { kind, found ->
        kept.entries.firstOrNull { it.value == found }?.key ?: "[$kind${kept.size + 1}]".also { kept[it] = found }
    }

    fun screen(state: ScreenState?): ScreenState? = state?.let { s ->
        if (AgentSafety.sensitive(s)) s.copy(nodes = emptyList(), sensitive = true)
        else {
            // A code often sits alone, with the words that say what it is somewhere else on the screen.
            val codes = s.nodes.any { CODE_CONTEXT.containsMatchIn(it.text) }
            s.copy(nodes = s.nodes.map { it.copy(text = if (codes && LONE_CODE.matches(it.text.trim())) HIDDEN else scrub(it.text)) })
        }
    }

    /** Marks turned back into the person's own details. */
    fun back(s: String) = kept.entries.fold(s) { acc, (mark, value) -> acc.replace(mark, value) }

    fun restore(step: AgentStep): AgentStep = when (step) {
        is AgentStep.Type -> step.copy(text = back(step.text))
        is AgentStep.OpenUrl -> step.copy(url = back(step.url))
        is AgentStep.Ask -> step.copy(question = back(step.question))
        is AgentStep.Done -> step.copy(summary = back(step.summary))
        else -> step
    }

    companion object {
        private val SECRET_LINE = Regex("(?i)\\b(password|passcode|otp|verification code|security code|one[- ]time|cvv|cvc|pin)\\b")
        private val EMAIL = Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")
        private val PHONE = Regex("\\+?\\d[\\d ().-]{6,}\\d")
        private val NUMBER = Regex("\\b\\d{5,}\\b")

        private const val HIDDEN = "[hidden]"
        private val CODE_CONTEXT = Regex("(?i)\\b(code|otp|pin|passcode|password|código|clave|contraseña)\\b")
        private val LONE_CODE = Regex("[A-Z]{0,3}-?\\d[\\d -]{2,9}\\d")
        private const val SECRET_NAME = "(password|passcode|pass ?phrase|pwd|contrase[ñn]a|clave|pin|seed phrase|recovery phrase)"
        /** "Password: hunter2" and "the password is hunter2": the value has no digits for the rule above to see. */
        private val SECRET_GIVEN = Regex("(?i)\\b$SECRET_NAME\\b\\s*(:|=|\\bis\\b|\\bes\\b)\\s*\\S+")
        /** In the person's own request only the value goes: "log in with password Tr0ub4dor". */
        private val SECRET_SAID = Regex("(?i)\\b$SECRET_NAME\\b(\\s*(?::|=)\\s*|\\s+(?:(?:is|es|of)\\s+)?)(\\S*[\\d!@#$%^&*]\\S*)")
        /** Long keys and tokens: letters and digits mixed, no spaces. */
        private val KEY = Regex("\\b(?=[A-Za-z0-9_-]*\\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{28,}\\b")

        private fun withoutPasswords(text: String): String =
            KEY.replace(SECRET_SAID.replace(text) { it.groupValues[1] + it.groupValues[2] + HIDDEN }, HIDDEN)

        private fun replace(text: String, mark: (String, String) -> String): String {
            var s = EMAIL.replace(text) { mark("email", it.value) }
            s = PHONE.replace(s) { mark("phone", it.value) }
            return NUMBER.replace(s) { mark("number", it.value) }
        }

        fun scrub(text: String): String = if (SECRET_LINE.containsMatchIn(text) && text.any { it.isDigit() } || SECRET_GIVEN.containsMatchIn(text)) HIDDEN
            else replace(KEY.replace(SensitiveRules.redact(text), HIDDEN)) { kind, _ -> "[$kind]" }
    }
}
