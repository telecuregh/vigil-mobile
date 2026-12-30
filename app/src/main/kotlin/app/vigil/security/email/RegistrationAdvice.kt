package app.vigil.security.email

/** An optional cleanup instruction is addressed only to someone who did not sign up. */
internal object RegistrationAdvice {
    const val STAGE = "conditional-registration"
    const val ACTION = "The deletion instruction only applies if you did not sign up. If you registered, you can ignore that instruction."
    private val signup = Regex("""(?i)\b(?:registration|registered|registering|signed up|signing up|sign[ -]?up|partner (?:application|program(?:me)?|account)|affiliate (?:application|program(?:me)?|account)|account (?:created|creation)|created (?:an |your )?account)\b""")
    private val conditional = Regex("""(?i)\bif (?:you (?:did(?: not|n['’]t) (?:register|sign up|request|create|apply|authori[sz]e|recognize)|are (?:unaware|not aware)|do(?: not|n['’]t) recogni[sz]e)|this (?:was(?: not|n['’]t)|is(?: not|n['’]t)) you)[^.!?;]{0,100}?\b(?:delete|remove|close|cancel) (?:your |the |this )?(?:partner |affiliate )?account\b""")
    private val other = Regex("""(?i)\b(?:password|passcode|pin|otp|code|credentials|wallet|verify|confirm|login|sign in|log in|transfer|wire|bank|card|pay|payment|fee|refund|download|install|call|reply|send|upload|urgent(?:ly)?|immediately|asap|within|suspended|blocked|locked|will be deleted|or else|today only)\b""")
    fun matches(raw: String): Boolean {
        if (raw.length > 5000) return false
        val text = raw.replace(Regex("""\s+"""), " ")
        return signup.containsMatchIn(text) && conditional.containsMatchIn(text) && !other.containsMatchIn(text)
    }
}
