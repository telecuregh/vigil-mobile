package app.vigil.security.core

/**
 * Every fixed notification number in Vigil, in one place. Two notices with one number replace each other: a running service
 * then hides, or keeps alive, a notice that is not its own. A new notice gets a new line here, never a number in the code
 * (NoticeIdsTest checks both). [Notifier] counts up from 100,000, so numbers here stay below that.
 */
object NoticeIds {
    const val NETWORK_GUARD = 43
    const val CALL_AUDIO = 44
    const val CALL_WORDS = 47
    const val DNS_RISK = 48
    const val TRAFFIC = 49
    const val VPN = 50
    const val FAMILY_LOCATION = 51
    const val DRIVE = 61
    const val CRASH = 62
    const val SOS_TEXTS = 63
    const val UPDATE = 77
    const val LISTENING = 7100
    const val NEEDS_SCREEN = 7101
    const val LISTEN_RESUME = 7102
    const val TRACKER_WATCH = 7311
    const val TRACKER_ALARM = 7312
    const val FIND_MY_PHONE = 7313
    const val CELL_GUARD = 7321
    const val PROTECTION_WATCH = 7341
    const val APP_WATCH = 7342
    const val HACKED_COMPANY = 7343
    const val HOME_GUARDIAN = 7344
    const val AD_PRIVACY = 7345
    const val CHANGED_RATINGS = 7346
    const val PARENTAL_WATCH = 7391
    const val SETTINGS_GUARD = 7392
    const val MOTION = 7410
    const val FALL = 7411
    const val FALL_RESULT = 7412
    const val REMOTE_ASK = 7421
    const val REMOTE_CAPTURE = 7422
    const val REMOTE_UNATTENDED = 7423
    const val REMOTE_ENDED = 7424
    /** One number, told apart by a tag per document. */
    const val VAULT_EXPIRY = 7431
    const val BRIEFING = 73491

    /** Notices whose number is made from their words carry a tag, so they can never meet a fixed one. */
    const val FAMILY_TAG = "family"
}
