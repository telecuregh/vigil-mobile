package app.vigil.security.edition

/** What the Google Play edition does where another edition would share something about a person. Pure rules, no Android. */
object EditionRules {
    /** The page that says what this edition leaves out. Registered only in the Google Play edition. */
    const val ROUTE = "edition"

    /** Screens that are not built into the Google Play edition, and where an old link or notification to them goes instead. */
    private val LEFT_OUT = mapOf("family_location" to ROUTE, "caregiver" to ROUTE, "org" to ROUTE,
        "outbox" to "more",   // ShieldLark sends no texts for the person here
        "updates" to "more")   // updates come from Google Play
    val leftOutRoutes: Set<String> get() = LEFT_OUT.keys

    /** The screen to open for [route] in this edition. Never a screen that isn't there. */
    fun destination(route: String, full: Boolean): String = if (full) route else LEFT_OUT[route] ?: route

    /**
     * Whether a wake-up of this kind means anything here. "live" asks for a live position and "sync" fetches commands
     * from a console: both do nothing in the Google Play edition, whatever a server sends.
     */
    fun acceptsPush(type: String?, full: Boolean): Boolean = when (type) {
        "poll", "remote", "lessons" -> true
        "sync", "live" -> full
        else -> false
    }

    /** Where a vigil:// link leads. An organization's enrollment code is not kept in the Google Play edition. */
    fun keepsEnrollCode(full: Boolean): Boolean = full

    /** Remote help that starts without the person allowing it (pre-approved access) is never opened from this edition. */
    fun mayConnect(unattended: Boolean, full: Boolean): Boolean = full || !unattended

    const val TITLE = "About this edition"
    const val INTRO = "This is ShieldLark from Google Play. It protects the phone it is on. It does not send what happens on one person's phone to another person."

    /** Plain statements for the edition page and the assistant. None of them points to another way to get these. */
    val NOT_INCLUDED = listOf(
        "Family map: this phone's location is not shared with your family, and you can't see where they are.",
        "Scam alerts to family: your family is not told about scam calls or messages on this phone, and you don't get theirs.",
        "Reports to a parent: parental limits work on the phone they are set on, but nothing about them is sent to a parent's phone.",
        "Locked Android settings: parental controls can't stop someone from switching ShieldLark off in Android's settings.",
        "Drive reports to family: trips are kept on this phone only.",
        "Texts when a stranger uses this phone: Behavior lock still locks the vault, but nobody is texted.",
        "Company control: an organization can't enroll, locate, lock or erase this phone through ShieldLark.",
        "Remote access without asking: nobody can open this phone's screen unless you allow it each time.",
    )
    val INCLUDED = listOf(
        "SOS: when you tap it, your own emergency contacts get a text with your message and, if you allow it, your location.",
        "Crash SOS: if you turn on drive detection and don't answer after a crash, the same contacts get that text.",
        "Remote help: you can let a family member look at your screen after you tap Allow. A notice with a Stop button stays up.",
        "Family plan: up to five phones on one plan. Members see the names of the phones on the plan.",
    )
    const val MIXED_FAMILY = "If someone in your family uses a different edition of ShieldLark, their app may offer these. They will not get alerts, places or reports from this phone, and this phone can't show theirs. Don't rely on ShieldLark here to tell you that they are safe. Call them."
}
