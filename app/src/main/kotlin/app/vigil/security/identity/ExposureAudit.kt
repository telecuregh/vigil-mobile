package app.vigil.security.identity

/** Voluntary, in-memory review. No account queries or collection of other people's profiles. */
internal object ExposureAudit {
    enum class Clue(val question: String, val action: String) {
        CONTACT("Public phone or email", "Use a separate public address and hide personal contact details."),
        HANDLE("Same username on several sites", "Separate public and private usernames. Check who can find you by email or phone."),
        FAMILY("Family names or relationships", "Limit who can see family tags. Agree on an independent way to verify emergencies."),
        RECOVERY("Birth date, pet, school or recovery answers", "Remove recovery hints and replace predictable security answers with unique saved ones."),
        WORK("Employer, role or supplier names", "Confirm requests involving money through a known company directory."),
        TRAVEL("Location, travel plans or daily routine", "Delay travel posts and remove location tags from public photos."),
        MEDIA("Public voice recordings or clear face videos", "Restrict recordings. Never rely on a familiar voice alone to approve a payment.")
    }

    private val patterns = mapOf(
        Clue.CONTACT to Regex("""(?i)\b[\w.+-]{1,64}@[\w.-]{1,100}\.[a-z]{2,20}\b|(?:\+?\d[ ().-]{0,3}){8,15}"""),
        Clue.FAMILY to Regex("""(?i)\b(?:my|our) (?:wife|husband|son|daughter|sister|brother|parents?|children|partner|mom|dad)\b"""),
        Clue.RECOVERY to Regex("""(?i)\b(?:birthday|born on|date of birth|maiden name|first pet|my dog|my cat|graduated from|high school)\b"""),
        Clue.WORK to Regex("""(?i)\b(?:work(?:ing)? (?:at|for)|employed by|founder of|manager at|ceo of|head of|director at)\b"""),
        Clue.TRAVEL to Regex("""(?i)\b(?:on vacation|flying to|away until|travelling to|traveling to|checking in at|currently in)\b""")
    )
    fun detect(text: String): Set<Clue> {
        val sample = text.take(4000)
        return patterns.filterValues { it.containsMatchIn(sample) }.keys
    }

    fun priorities(clues: Set<Clue>) = buildList {
        if (Clue.FAMILY in clues && (Clue.MEDIA in clues || Clue.TRAVEL in clues))
            add("Family emergency risk. Call back on a saved number before acting on an urgent request.")
        if (Clue.WORK in clues && Clue.CONTACT in clues)
            add("Invoice impersonation risk. Verify new payment details with a contact you already trust.")
        if (Clue.RECOVERY in clues && (Clue.HANDLE in clues || Clue.CONTACT in clues))
            add("Account recovery risk. Review reset methods and use a passkey or authenticator where available.")
    }
}
