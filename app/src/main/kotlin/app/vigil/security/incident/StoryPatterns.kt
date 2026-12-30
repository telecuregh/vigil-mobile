package app.vigil.security.incident

import app.vigil.security.incident.SignalType.*

/**
 * The attack chains Vigil knows by name. Each one is a short list of steps that real scams and intrusions follow, with
 * the time they are allowed to take. Plain Kotlin, so every chain has a unit test.
 *
 * Two time limits per chain:
 *  - [Pattern.window]: how far apart steps may be when they are tied together by the same number, website or app.
 *  - [Pattern.gap]: how far apart they may be when nothing but timing ties them. This is kept tight, and is 0 for a
 *    chain that makes no sense without a shared detail (the app that gained access must be the app the scan found).
 */
class Step(val name: String, val proofOnly: Boolean = false, private val test: (Signal) -> Boolean) {
    fun fits(s: Signal): Boolean = !s.type.marker && (!proofOnly || s.proof) && test(s)
}

class Pattern(
    val id: String,
    /** Fits after "Attack in progress: ". */
    val title: String,
    val required: List<Step>,
    val optional: List<Step> = emptyList(),
    val window: Long,
    val gap: Long,
    /** The required steps must happen in the order listed (a call, THEN a change to the phone). */
    val ordered: Boolean,
    /** The timing-only limit for an optional step joining a chain that has already started. */
    val optionalGap: Long = gap,
    /**
     * True when the steps may all come from one message read by two different detectors. Everywhere else a chain
     * needs at least two separate things to have happened.
     */
    val sameMessageOk: Boolean = false,
) {
    fun stepsFor(s: Signal): List<Step> = (required + optional).filter { it.fits(s) }
    fun requiredFor(s: Signal): List<Step> = required.filter { it.fits(s) }
    fun touches(s: Signal): Boolean = required.any { it.fits(s) } || optional.any { it.fits(s) }
}

object StoryPatterns {
    const val MINUTE = 60_000L
    const val HOUR = 60 * MINUTE
    const val DAY = 24 * HOUR

    private val MESSAGES = setOf(SCAM_MESSAGE, SUSPICIOUS_MESSAGE, SCAM_EMAIL, SUSPICIOUS_EMAIL)
    private val STRONG_PAYEE = setOf(PAYEE_NUMBER_CHANGE, PAYEE_NEW_DESTINATION, PAYEE_IMPERSONATION)
    private val NEW_APP = setOf(RISKY_APP_INSTALLED, REMOTE_ACCESS_APP, UNKNOWN_SOURCE_ALLOWED, RISKY_FILE)
    private val SPECIAL_ACCESS = setOf(NEW_DEVICE_ADMIN, NEW_ACCESSIBILITY_SERVICE, NEW_NOTIFICATION_LISTENER)

    private fun of(name: String, vararg types: SignalType, proofOnly: Boolean = false) = Step(name, proofOnly) { it.type in types }

    /**
     * A scam message with a link, that link opened or flagged, then what the link was for: an app, or a request for a
     * code or money. The message and its link are usually seen within seconds of each other; the third step is what
     * shows the scam moving forward.
     */
    val PHISHING = Pattern(
        id = "phishing_chain", title = "A scam link is leading to the next step",
        required = listOf(
            Step("lure") { it.type in MESSAGES && it.has(Facet.LINK) },
            of("link", RISKY_LINK),
            Step("payload") {
                it.type in NEW_APP || it.type in STRONG_PAYEE || it.type == PAYMENT_ASK || it.type == FAKE_RECEIPT ||
                    (it.type in MESSAGES && (it.has(Facet.CODE_ASK) || it.has(Facet.PAYMENT_ASK) || it.has(Facet.REMOTE_ASK)))
            },
        ),
        optional = listOf(of("call", FLAGGED_CALL), of("overlay", OVERLAY)),
        window = DAY, gap = 30 * MINUTE, ordered = false,
    )

    /**
     * The "your bank" or "tech support" call: a flagged call (or a message asking for remote access), then within
     * 30 minutes the phone gains a remote-control app, a new accessibility service, an overlay or a new install source.
     */
    val REMOTE_ACCESS = Pattern(
        id = "remote_access_scam", title = "A scam call was followed by a change to your phone",
        required = listOf(
            Step("contact") { it.type == FLAGGED_CALL || it.type == DEEPFAKE_VOICE || (it.type in MESSAGES && it.has(Facet.REMOTE_ASK)) },
            of("change", NEW_ACCESSIBILITY_SERVICE, REMOTE_ACCESS_APP, OVERLAY, UNKNOWN_SOURCE_ALLOWED, RISKY_APP_INSTALLED),
        ),
        optional = listOf(
            Step("ask") { it.type in STRONG_PAYEE || it.type == PAYMENT_ASK || (it.type in MESSAGES && (it.has(Facet.CODE_ASK) || it.has(Facet.PAYMENT_ASK))) },
            of("more access", NEW_DEVICE_ADMIN, NEW_NOTIFICATION_LISTENER, DEFAULT_SMS_CHANGED),
        ),
        window = 30 * MINUTE, gap = 30 * MINUTE, ordered = true,
    )

    /**
     * Someone posing as family, a boss or a supplier and asking for money: a message, and the payment check finding
     * that the number or account is not the one on record. The two can be one message read by two checks.
     */
    val IMPERSONATION = Pattern(
        id = "impersonation_payment", title = "Someone may be posing as a person you pay",
        required = listOf(
            Step("message") { it.type in MESSAGES },
            Step("payee") { it.type in STRONG_PAYEE },
        ),
        optional = listOf(of("call", FLAGGED_CALL), of("voice", DEEPFAKE_VOICE), of("receipt", FAKE_RECEIPT, PAYMENT_ASK)),
        window = DAY, gap = 30 * MINUTE, ordered = false, sameMessageOk = true,
    )

    /** A call that sounds computer-made, together with another scam sign: the voice-clone "family emergency" setup. */
    val VOICE_CLONE = Pattern(
        id = "voice_clone_call", title = "A call with a computer-made voice came with another scam sign",
        required = listOf(
            of("voice", DEEPFAKE_VOICE),
            Step("other sign") { it.type == FLAGGED_CALL || it.type in MESSAGES || it.type in STRONG_PAYEE || it.type == PAYMENT_ASK },
        ),
        window = 30 * MINUTE, gap = 30 * MINUTE, ordered = false,
    )

    /**
     * A spying app being set up: an app is given device admin, accessibility or notification access, and a scan finds
     * that same app hidden or spying. Timing alone does not tie these: someone tidying up their phone switches a
     * service on and runs a scan in the same hour. A tracker, an unknown person using the phone, or USB debugging
     * within the hour make it stronger.
     */
    val STALKERWARE_SETUP = Pattern(
        id = "stalkerware_install", title = "Signs that a spying app was set up on this phone",
        required = listOf(
            Step("access") { it.type in SPECIAL_ACCESS },
            of("app", STALKERWARE, SUSPICIOUS_APP, RISKY_APP_INSTALLED),
        ),
        optional = listOf(of("tracker", TRACKER_FOLLOWING), of("someone else", UNKNOWN_USER), of("debugging", USB_DEBUGGING_ON), of("texts", DEFAULT_SMS_CHANGED)),
        window = 7 * DAY, gap = 0, ordered = false, optionalGap = HOUR,
    )

    /**
     * Interception: a proven fake cell tower, forced 2G, evil-twin Wi-Fi or tampered secure connection, together with
     * a scam text (fake towers are used to send them), a new certificate, or a VPN or DNS change.
     */
    val INTERCEPTION = Pattern(
        id = "interception", title = "Your calls, texts or internet may be intercepted",
        required = listOf(
            of("network", FAKE_CELL_TOWER, EVIL_TWIN_WIFI, TRAFFIC_TAMPERING, proofOnly = true),
            Step("follow-up") { it.type == SCAM_MESSAGE || it.type == SUSPICIOUS_MESSAGE || it.type == VPN_OR_DNS_CHANGED || it.type == CA_CERT_ADDED },
        ),
        optional = listOf(of("link", RISKY_LINK), of("texts", DEFAULT_SMS_CHANGED)),
        window = HOUR, gap = 30 * MINUTE, ordered = false,
    )

    /**
     * Getting ready to take over an account: your details turn up in a breach, and then a phishing message names that
     * same company. Only the shared company name ties these together, so there is no timing-only link.
     */
    val ACCOUNT_TAKEOVER = Pattern(
        id = "account_takeover_prep", title = "Phishing that follows your data breach",
        required = listOf(
            of("breach", BREACH_HIT),
            Step("phishing") { it.type in MESSAGES || it.type == RISKY_LINK },
        ),
        window = 14 * DAY, gap = 0, ordered = true,
    )

    /** Ransomware at work: decoy data was read by an app or decoy files were scrambled, and a risky app arrived shortly before. */
    val RANSOMWARE = Pattern(
        id = "ransomware", title = "Files are being attacked and a risky app is on this phone",
        required = listOf(
            of("files", HONEYPOT_TOUCHED, RANSOMWARE_ACTIVITY, proofOnly = true),
            of("app", RISKY_APP_INSTALLED, RISKY_FILE, SUSPICIOUS_APP, STALKERWARE, UNKNOWN_SOURCE_ALLOWED, REMOTE_ACCESS_APP),
        ),
        optional = listOf(of("overlay", OVERLAY), of("access", NEW_DEVICE_ADMIN, NEW_ACCESSIBILITY_SERVICE)),
        window = DAY, gap = 2 * HOUR, ordered = false,
    )

    /** Most specific first: when two chains are complete, the earlier one names the story. */
    val REPEATED_SITE = Pattern(
        id = "repeat_site", title = "A risky site appears in both email and messages",
        required = listOf(
            Step("mail") { it.type in RiskLinks.mail && RiskLinks.keys(it).isNotEmpty() },
            Step("message") { it.type in RiskLinks.messages && RiskLinks.keys(it).isNotEmpty() },
        ),
        window = 6 * HOUR, gap = 0, ordered = false,
    )

    val ALL: List<Pattern> = listOf(RANSOMWARE, REMOTE_ACCESS, PHISHING, IMPERSONATION, STALKERWARE_SETUP, INTERCEPTION, VOICE_CLONE, ACCOUNT_TAKEOVER, REPEATED_SITE)

    fun byId(id: String?): Pattern? = ALL.firstOrNull { it.id == id }

    /** The longest time any step of any chain may wait for the next one. Used to decide how long a quiet story stays open. */
    val LONGEST_WINDOW: Long = ALL.maxOf { it.window }
}
