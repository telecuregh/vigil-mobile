package app.vigil.security.enterprise

/**
 * Whether an organization may control this phone (lock it, erase it or its vault, locate, ring or message it).
 *
 * The phone decides this from its own record, written when the person types an organization's enrollment code on the
 * Organization screen, and never from anything the server says. Earlier versions went by the organization's name in the
 * server's replies, so a server that was broken into could have renamed the organization and then erased the vaults of
 * people who only bought a license.
 *
 * No Android code in here, so the rules are unit-tested on a plain JVM.
 */
enum class Enrollment {
    /** The person's own phone: registered with Vigil for its license, a trial or a family. Nobody may control it from the console. */
    PERSONAL,
    /**
     * Registered by a version that kept no record, and the phone's own log does not show how. Treated like a personal phone
     * until the person answers the question on the Organization screen.
     */
    UNCONFIRMED,
    /** The person enrolled this phone with an organization's code, or confirmed that they had. */
    ORGANIZATION;

    /** Why a command of [type] may not run on this phone, as the answer for the console, or null when this rule does not stop it. */
    fun refusal(type: String): String? = when {
        this == ORGANIZATION || type in ALWAYS_OK -> null
        this == PERSONAL -> REFUSED_PERSONAL
        else -> REFUSED_UNCONFIRMED
    }

    companion object {
        /** Commands that do nothing to the person: check in, and look for an app update (which still has to be signed and accepted). */
        val ALWAYS_OK = setOf("SYNC_NOW", "FORCE_UPDATE")
        const val REFUSED_PERSONAL = "refused: personal phones can't be controlled from the console"
        const val REFUSED_UNCONFIRMED = "refused: the person has not confirmed on this phone that an organization manages it (ShieldLark, More, Organization)"

        /** Titles of the entries Vigil writes to the phone's own encrypted log when the person joins or leaves an organization. */
        const val LOG_JOINED = "Enrolled in organization"
        const val LOG_LEFT = "Left organization"
        /** The name of the built-in group for personal phones. Only ever a reason to treat a phone as personal without asking. */
        private const val PERSONAL_GROUP = "Direct customers"

        fun parse(text: String?): Enrollment? = if (text == null) null else entries.firstOrNull { it.name == text } ?: UNCONFIRMED

        /**
         * The first answer for a phone without a record, right after updating.
         * [registered]: it holds a console token. [groupName]: the name stored on the phone. [log]: titles of the phone's own
         * system log entries, newest first.
         */
        fun settle(registered: Boolean, groupName: String, log: List<String>): Enrollment = when {
            !registered -> PERSONAL
            // "Delete my data" in earlier versions left an organization without a log entry, so an old "joined" can be out of
            // date. With the personal group's name beside it the two disagree, and the person is asked.
            log.firstOrNull { it == LOG_JOINED || it == LOG_LEFT } == LOG_JOINED -> if (groupName == PERSONAL_GROUP) UNCONFIRMED else ORGANIZATION
            groupName == PERSONAL_GROUP -> PERSONAL
            else -> UNCONFIRMED
        }
    }
}
