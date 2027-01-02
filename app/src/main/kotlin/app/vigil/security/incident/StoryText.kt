package app.vigil.security.incident

import app.vigil.security.incident.SignalType.*

/**
 * The words of an attack story: its title, the one sentence that says what happened, and what to do, in order.
 * Plain US English, no jargon, and every action is something the person can do right now. Plain Kotlin.
 *
 * An app is written as the token `{app:<package>}`; the screen swaps it for the app's name with [render].
 */
object StoryText {
    class Described(val title: String, val summary: String, val actions: List<StoryAction>)

    private val APP_TOKEN = Regex("\\{app:([^}]+)\\}")
    private val MESSAGES = setOf(SCAM_MESSAGE, SUSPICIOUS_MESSAGE, SCAM_EMAIL, SUSPICIOUS_EMAIL)

    /** Replaces app tokens with names. [label] returns the installed app's name, or null when it is not known. */
    fun render(text: String, label: (String) -> String? = { null }): String = APP_TOKEN.replace(text) { m ->
        val pkg = m.groupValues[1]
        label(pkg)?.takeIf { it.isNotBlank() } ?: SignalMapper.remoteTool(pkg) ?: pkg
    }

    fun duration(ms: Long): String {
        val s = ms / 1000
        return when {
            s < 60 -> "moments"
            s < 3600 -> (s / 60).let { if (it == 1L) "1 minute" else "$it minutes" }
            s < 86_400 -> (s / 3600).let { if (it == 1L) "1 hour" else "$it hours" }
            else -> (s / 86_400).let { if (it == 1L) "1 day" else "$it days" }
        }
    }

    private fun from(s: Signal) = if (s.subject.isBlank()) "" else " from ${s.subject}"
    private fun paren(s: Signal) = if (s.subject.isBlank()) "" else " (${s.subject})"
    private fun forApp(s: Signal) = if (s.subject.isBlank()) "" else " for ${s.subject}"
    private fun by(s: Signal) = if (s.subject.isBlank()) "" else " by ${s.subject}"

    /** The signal as part of a sentence: "a flagged call from +1 202 555 0101". */
    fun phrase(s: Signal): String = when (s.type) {
        SCAM_MESSAGE -> "a scam message" + from(s)
        SUSPICIOUS_MESSAGE -> "a suspicious message" + from(s)
        SCAM_EMAIL -> "a scam email" + from(s)
        SUSPICIOUS_EMAIL -> "a suspicious email" + from(s)
        FLAGGED_CALL -> "a flagged call" + from(s)
        RISKY_LINK -> (if (s.has(Facet.OPENED)) "a risky link with browser activity" else "a dangerous link") + paren(s)
        DEEPFAKE_VOICE -> "a call with a voice that sounds computer-made"
        OVERLAY -> if (s.proof) "a window drawn over another app" + by(s) else "permission to draw over other apps" + forApp(s)
        NEW_ACCESSIBILITY_SERVICE -> "a new accessibility service" + forApp(s)
        NEW_DEVICE_ADMIN -> "a new device admin app" + paren(s)
        NEW_NOTIFICATION_LISTENER -> "new access to your notifications" + forApp(s)
        RISKY_APP_INSTALLED -> "a risky new app" + paren(s)
        REMOTE_ACCESS_APP -> "a remote-control app" + paren(s)
        UNKNOWN_SOURCE_ALLOWED -> "permission to install other apps" + forApp(s)
        RISKY_FILE -> (if (s.has(Facet.APK)) "a dangerous app installer" else "a dangerous file") + paren(s)
        STALKERWARE -> "a spying app found on this phone" + paren(s)
        SUSPICIOUS_APP -> "a hidden or suspicious app" + paren(s)
        DEFAULT_SMS_CHANGED -> "a change of the app that handles your texts" + paren(s)
        DEFAULT_DIALER_CHANGED -> "a change of the app that handles your calls" + paren(s)
        VPN_OR_DNS_CHANGED -> "a VPN or DNS change" + paren(s)
        CA_CERT_ADDED -> "a new security certificate"
        USB_DEBUGGING_ON -> "USB debugging being switched on"
        PAYEE_NUMBER_CHANGE -> "a new phone number for someone you pay"
        PAYEE_NEW_DESTINATION -> "new payment details for someone you pay"
        PAYEE_IMPERSONATION -> "a message posing as someone you pay"
        PAYMENT_ASK -> "a request for money" + from(s)
        FAKE_RECEIPT -> "a fake payment receipt" + from(s)
        FAKE_CELL_TOWER -> "a suspicious cell tower"
        EVIL_TWIN_WIFI -> "a copycat Wi-Fi network"
        TRAFFIC_TAMPERING -> "a secure connection that failed its check"
        HONEYPOT_TOUCHED -> "decoy data being read" + by(s)
        RANSOMWARE_ACTIVITY -> "decoy files being scrambled"
        TRACKER_FOLLOWING -> "a tracker moving with you"
        UNKNOWN_USER -> "someone else using this phone"
        BREACH_HIT -> "your details found in a data breach" + paren(s)
        AI_INJECTION -> "a message written to fool an AI checker"
        PACK_PATTERN -> "a known scam pattern"
        REMOTE_COMMAND -> (if (s.has(Facet.DESTRUCTIVE)) "a remote command to lock or erase this phone" else "a remote command") + paren(s)
        OTHER_ALERT -> if (s.line.isBlank()) "another alert" else "another alert (${s.line.take(60)})"
    }

    fun describe(signals: List<Signal>, match: StoryMatcher.Match?, entities: List<String>): Described {
        val main = signals.filter { !it.type.marker }.ifEmpty { signals }
        val newest = signals.maxOf { it.ts }
        // The signs the sentence is built on: the chain's own steps, or else the three strongest.
        val key = (match?.steps ?: main.groupBy { it.type }.map { (_, same) -> same.maxByOrNull { StoryRules.value(it, newest) }!! }
            .sortedByDescending { StoryRules.value(it, newest) }.take(3)).sortedWith(compareBy({ it.ts }, { it.eventId }))
        val title = when {
            match != null -> title(match)
            main.map { it.type }.distinct().size >= 2 -> genericTitle(main, entities)
            else -> main.first().line.ifBlank { sentenceCase(phrase(main.first())) }
        }
        val actions = (if (match != null) patternActions(match, main) else emptyList()) + main.sortedByDescending { StoryRules.value(it, newest) }.mapNotNull { defaultAction(it) }
        return Described(title.take(120), sentence(key), actions.distinctBy { it.text }.take(5))
    }

    private fun title(m: StoryMatcher.Match): String = when (m.pattern) {
        StoryPatterns.REMOTE_ACCESS -> if (m.steps.first().type in MESSAGES) "A scam message was followed by a change to your phone" else m.pattern.title
        StoryPatterns.INTERCEPTION -> when (m.steps.first().type) {
            FAKE_CELL_TOWER -> if (m.steps.last().type in MESSAGES) "A fake cell tower and a scam text arrived together" else "A fake cell tower and a network change on your phone"
            EVIL_TWIN_WIFI -> "A copycat Wi-Fi network and a change on your phone"
            else -> m.pattern.title
        }
        else -> m.pattern.title
    }

    private fun genericTitle(main: List<Signal>, entities: List<String>): String {
        fun sharedBy(prefix: String) = entities.any { e -> e.startsWith(prefix) && main.count { e in it.entities } >= 2 }
        val types = main.map { it.type }.toSet()
        return when {
            sharedBy(Entities.PHONE) && FLAGGED_CALL in types && types.any { it in MESSAGES } -> "The same number called and texted you"
            sharedBy(Entities.PHONE) -> "The same number set off more than one warning"
            sharedBy(Entities.HOST) -> "The same website showed up in more than one warning"
            sharedBy(Entities.PKG) -> "One app set off more than one warning"
            sharedBy(Entities.SENDER) || sharedBy(Entities.EMAIL) -> "The same sender set off more than one warning"
            else -> "Warning signs that belong together"
        }
    }

    /** "A flagged call from X was followed 6 minutes later by a new accessibility service for Y." */
    fun sentence(key: List<Signal>): String {
        if (key.isEmpty()) return ""
        val sb = StringBuilder(sentenceCase(phrase(key.first())))
        if (key.size == 1) return sb.append(" is the only sign so far.").toString()
        for (i in 1 until key.size) {
            val gap = key[i].ts - key[i - 1].ts
            val together = gap < 60_000
            sb.append(when {
                i == 1 && together -> " arrived together with "
                i == 1 -> " was followed ${duration(gap)} later by "
                together -> ", and at the same time by "
                else -> ", and then ${duration(gap)} later by "
            }).append(phrase(key[i]))
        }
        return sb.append('.').toString()
    }

    private fun sentenceCase(s: String) = s.replaceFirstChar { it.uppercase() }

    private fun patternActions(m: StoryMatcher.Match, main: List<Signal>): List<StoryAction> {
        val out = ArrayList<StoryAction>()
        fun has(vararg t: SignalType) = main.any { it.type in t }
        fun asks(facet: String) = main.any { it.has(facet) }
        fun changes() = main.filter { it.type in setOf(REMOTE_ACCESS_APP, NEW_ACCESSIBILITY_SERVICE, OVERLAY, UNKNOWN_SOURCE_ALLOWED, RISKY_APP_INSTALLED, NEW_DEVICE_ADMIN, NEW_NOTIFICATION_LISTENER, RISKY_FILE) }
            .sortedByDescending { it.type.weight }.take(3).mapNotNull { defaultAction(it) }
        when (m.pattern) {
            StoryPatterns.REMOTE_ACCESS -> {
                out += if (m.steps.first().type in MESSAGES) StoryAction("Do not follow the instructions in that message. A real bank or tech company never asks you to install an app or change phone settings.", "screening")
                    else StoryAction("Hang up. A real bank or tech company never asks you to install an app or change phone settings during a call.")
                out += changes()
                out += StoryAction("Do not share any code, and do not open your banking app until this is removed.")
                out += StoryAction("If you gave card or bank details, call your bank on the number on your card.")
            }
            StoryPatterns.REPEATED_SITE -> {
                out += StoryAction("Leave both links closed. Check the request in the official app you normally use.", "links")
            }
            StoryPatterns.PHISHING -> {
                out += StoryAction("Do not type passwords or codes on the page that link opened.", "links")
                out += changes()
                if (asks(Facet.CODE_ASK)) out += StoryAction("Do not share any code, even with someone who says they are from your bank.")
                if (asks(Facet.PAYMENT_ASK) || has(PAYMENT_ASK, PAYEE_NUMBER_CHANGE, PAYEE_NEW_DESTINATION, PAYEE_IMPERSONATION, FAKE_RECEIPT))
                    out += StoryAction("Do not send money. Check with the company using the number on its real website or on your card.", "payment")
                out += StoryAction("If you entered a password there, change it now, starting with your email and your bank.")
            }
            StoryPatterns.IMPERSONATION -> {
                out += StoryAction("Do not send money or change saved payment details yet.")
                out += StoryAction("Call the person on the number you already have, not the one in the message.", "payment")
                if (has(DEEPFAKE_VOICE)) out += StoryAction("A voice can be copied. Ask something only the real person would know.", "deepfake")
                out += StoryAction("Do not share any code.")
            }
            StoryPatterns.VOICE_CLONE -> {
                out += StoryAction("Hang up and call the person back on a number you already have.", "deepfake")
                out += StoryAction("Do not send money or share codes because of that call.")
                out += StoryAction("Agree on a family code word for real emergencies.")
            }
            StoryPatterns.STALKERWARE_SETUP -> {
                out += StoryAction("Review the app in Threat Radar.", "threat_radar")
                out += StoryAction("Turn off its special access: device admin, accessibility and notification access.", "baseline")
                out += StoryAction("If the person who did this could hurt you, get advice from a safe phone before you remove it.")
                if (has(TRACKER_FOLLOWING)) out += StoryAction("Check your bag and car for a tracker.", "followed")
                out += StoryAction("Change your screen lock and your main passwords from a different device.")
            }
            StoryPatterns.INTERCEPTION -> {
                out += StoryAction("Do not enter passwords or codes until this is over.")
                if (has(FAKE_CELL_TOWER)) out += StoryAction("Move away from where you are, or turn airplane mode on for a minute and reconnect.", "cell_guard")
                if (has(EVIL_TWIN_WIFI, TRAFFIC_TAMPERING)) out += StoryAction("Leave this Wi-Fi network and forget it.", "threat_radar")
                if (has(CA_CERT_ADDED)) out += StoryAction("Remove the certificate you did not add.", "baseline")
                if (has(VPN_OR_DNS_CHANGED)) out += StoryAction("Check the VPN or DNS setting that changed, and remove it if you did not set it.", "baseline")
                if (main.any { it.type in MESSAGES }) out += StoryAction("Do not tap links in texts you received in the last hour.", "screening")
            }
            StoryPatterns.ACCOUNT_TAKEOVER -> {
                // Name the company the phishing message used, when the breach alert listed more than one.
                val names = m.steps.first().subject.split(", ").filter { it.isNotBlank() }
                val brand = names.firstOrNull { n -> Entities.brand(n)?.let { it in m.steps.last().entities } == true } ?: names.firstOrNull() ?: "the breached account"
                out += StoryAction("Do not use the link or number in that message.")
                out += StoryAction("Change the password for $brand by typing the website address yourself.", "breach")
                out += StoryAction("Turn on two-step sign-in for that account.")
            }
            StoryPatterns.RANSOMWARE -> {
                out += StoryAction("Turn off Wi-Fi and mobile data now.")
                out += changes()
                out += StoryAction("Do not pay anyone. Check your backups from another device.", "ransomware")
            }
        }
        return out
    }

    /** The one thing to do about a single sign. Null where there is nothing specific to do. */
    fun defaultAction(s: Signal): StoryAction? = when (s.type) {
        SCAM_MESSAGE, SUSPICIOUS_MESSAGE -> StoryAction("Do not reply to the message or tap its links.", "screening")
        SCAM_EMAIL, SUSPICIOUS_EMAIL -> StoryAction("Do not open links or attachments in the email.", "email")
        FLAGGED_CALL -> StoryAction("Do not call the number back. Block it.", "callerid")
        RISKY_LINK -> StoryAction("Close the page. If you typed a password there, change it now.", "links")
        DEEPFAKE_VOICE -> StoryAction("Hang up and call the person back on a number you already have.", "deepfake")
        OVERLAY -> if (s.subject.isBlank()) StoryAction("Review which apps can draw over other apps.", "privacy")
            else StoryAction("Remove ${s.subject} unless you trust it. It can draw over other apps.", "privacy")
        NEW_ACCESSIBILITY_SERVICE -> StoryAction("Turn off the new accessibility service${forApp(s)} unless you set it up yourself.", "baseline")
        NEW_DEVICE_ADMIN -> StoryAction("Remove device admin access${forApp(s)} unless you set it up yourself.", "baseline")
        NEW_NOTIFICATION_LISTENER -> StoryAction("Turn off notification access${forApp(s)}. It can read your codes.", "baseline")
        RISKY_APP_INSTALLED -> StoryAction(if (s.subject.isBlank()) "Uninstall the new app unless you chose to install it yourself." else "Uninstall ${s.subject} unless you chose to install it yourself.", "baseline")
        REMOTE_ACCESS_APP -> StoryAction(if (s.subject.isBlank()) "Uninstall the remote-control app. It lets someone else see and control this phone." else "Uninstall ${s.subject}. It lets someone else see and control this phone.", "baseline")
        UNKNOWN_SOURCE_ALLOWED -> StoryAction("Turn off \"Install unknown apps\"${forApp(s)}.", "baseline")
        RISKY_FILE -> StoryAction(if (s.subject.isBlank()) "Delete the file. Do not open it." else "Delete ${s.subject}. Do not open it.", "filescan")
        STALKERWARE, SUSPICIOUS_APP -> StoryAction("Review the app in Threat Radar.", "threat_radar")
        DEFAULT_SMS_CHANGED -> StoryAction("Check which app handles your texts, and switch back if you did not change it.", "baseline")
        DEFAULT_DIALER_CHANGED -> StoryAction("Check which app handles your calls, and switch back if you did not change it.", "baseline")
        VPN_OR_DNS_CHANGED -> StoryAction("Check the VPN or DNS setting that changed, and remove it if you did not set it.", "baseline")
        CA_CERT_ADDED -> StoryAction("Remove the certificate you did not add.", "baseline")
        USB_DEBUGGING_ON -> StoryAction("Turn off USB debugging unless you are a developer using it.", "baseline")
        PAYEE_NUMBER_CHANGE, PAYEE_NEW_DESTINATION, PAYEE_IMPERSONATION ->
            StoryAction("Do not pay until you have called the person on the number you already have.", "payment")
        PAYMENT_ASK -> StoryAction("Do not pay until you have checked the request another way.", "payment")
        FAKE_RECEIPT -> StoryAction("Do not hand over goods or money. Check your bank or payment app directly.", "receipt")
        FAKE_CELL_TOWER -> StoryAction("Avoid calls and texts with private details until your phone is back on 4G or 5G.", "cell_guard")
        EVIL_TWIN_WIFI, TRAFFIC_TAMPERING -> StoryAction("Leave this Wi-Fi network and do not sign in to anything on it.", "threat_radar")
        HONEYPOT_TOUCHED -> StoryAction(if (s.subject.isBlank()) "Find out which app read the decoy data." else "Uninstall ${s.subject} unless you trust it. It read decoy data.", "honeypot")
        RANSOMWARE_ACTIVITY -> StoryAction("Turn off Wi-Fi and mobile data, then check your files.", "ransomware")
        TRACKER_FOLLOWING -> StoryAction("Check your bag and car for a tracker.", "followed")
        UNKNOWN_USER -> StoryAction("Change your screen lock if someone else may know it.", "behavioral")
        BREACH_HIT -> StoryAction("Change the breached password, and anywhere else you used it.", "breach")
        AI_INJECTION, PACK_PATTERN, OTHER_ALERT -> null
        REMOTE_COMMAND -> StoryAction("If nobody you trust sent this command, change the password for your ShieldLark console.")
    }

    /** What Vigil is waiting to see, for a story that has started a chain but not finished it. */
    fun watchingFor(patternId: String?): String? = when (StoryPatterns.byId(patternId)) {
        StoryPatterns.REMOTE_ACCESS -> "ShieldLark is watching for a change to your phone in the next 30 minutes."
        StoryPatterns.PHISHING -> "ShieldLark is watching for what the link leads to: a new app, or a request for a code or money."
        StoryPatterns.IMPERSONATION -> "ShieldLark is watching for a request to pay a new number or account."
        StoryPatterns.VOICE_CLONE -> "ShieldLark is watching for a message or payment request that goes with the call."
        StoryPatterns.STALKERWARE_SETUP -> "ShieldLark is watching for a hidden app gaining special access."
        StoryPatterns.INTERCEPTION -> "ShieldLark is watching for scam texts or a network setting change while this lasts."
        StoryPatterns.ACCOUNT_TAKEOVER -> "ShieldLark is watching for messages that name the breached company."
        StoryPatterns.RANSOMWARE -> "ShieldLark is watching for a risky app that could be behind this."
        else -> null
    }
}
