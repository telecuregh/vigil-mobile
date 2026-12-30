package app.vigil.security.sos

/** The words of an SOS text when there is no position to add. Pure. */
object SosText {
    private val POINTS_BELOW = Regex("""\s*[—–,;-]?\s*see my location below\.?""", RegexOption.IGNORE_CASE)

    /** The person's message without a promise of a location that is not there. */
    fun withoutLocation(message: String): String {
        if (!POINTS_BELOW.containsMatchIn(message)) return message
        val kept = message.replace(POINTS_BELOW, "").trim()
        return if (kept.isEmpty() || kept.last() in ".!?") kept else "$kept."
    }
}
