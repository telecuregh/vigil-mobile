package app.vigil.security.core

/** What the detector observed, independent of how urgently the user should respond. */
enum class WarningBasis(val label: String, val guidance: String) {
    AUTH("Sender verification failed", "The mail provider could not verify the sending domain. Check with the sender separately."),
    DOMAIN("Domain on a threat list", "The report concerns a domain. It cannot identify who sent this email. Avoid its links and verify separately."),
    POLICY("Organization policy", "Your organization restricts this destination. The restriction alone cannot establish fraud."),
    LINK_REPORT("Reported link or site", "A report matches the destination. Avoid this link and open the official app directly."),
    LINK("Link pattern warning", "ShieldLark flagged the address format or destination. Check the link separately from the sender."),
    PARTIAL("Incomplete link check", "ShieldLark could not check the entire destination. Open the official app directly."),
    REQUEST("Sensitive request", "Confirm the request through a contact you already know before sharing information or paying."),
    MESSAGE("Message warning", "The warning concerns message content. Verify the request through a separate channel."),
    MAIL("Email warning", "Check the specific findings below. A familiar address alone cannot verify this message."),
    AI("AI assessment", "This is an automated estimate. Check the evidence before acting."),
    FILE("File warning", "A file check found a risk. Keep it closed and verify the source. Infection is unconfirmed."),
    CALL("Call warning", "The displayed number can be spoofed. Call back using a number you already know."),
    MEDIA("Possible manipulation", "Media analysis can be wrong. Confirm the person’s identity another way."),
    OVERLAY("Screen overlay", "An overlay can obscure controls. Check the app before entering sensitive information."),
    DECOY("Decoy alert", "A decoy signal does not identify who triggered it. Review recent access."),
    ACCESS("Permission review", "Permission to access data does not establish misuse. Check which app has access."),
    NETWORK("Network warning", "A network risk does not establish a break-in. Use a trusted connection while you check."),
    EXPOSURE("Identity warning", "Possible exposure does not establish account takeover. Verify the source and check account activity."),
    RADAR("Device or sensor warning", "A nearby signal or capability alone cannot confirm tracking. Check the observation below."),
    CHANGE("Unusual activity", "An unusual pattern can have an ordinary cause. Check whether you recognize this activity."),
    FILES("Possible ransomware", "Unusual file changes can have other causes. Disconnect and check recent apps before restoring files."),
    DEVICE("Security alert", "Check the recorded event before assuming someone gained access."),
    STATUS("Status update", "Review the status and any action recorded below.");

    companion object {
        fun forEvent(kind: EventKind, tags: List<String> = emptyList()): WarningBasis = when (kind) {
            EventKind.EMAIL -> if ("ai" in tags) AI else MAIL
            EventKind.SMS, EventKind.MESSAGE -> if ("ai" in tags) AI else MESSAGE
            EventKind.CALL -> CALL
            EventKind.LINK -> LINK
            EventKind.DEEPFAKE -> MEDIA
            EventKind.OVERLAY -> OVERLAY
            EventKind.HONEYPOT -> DECOY
            EventKind.PERMISSION -> ACCESS
            EventKind.NETWORK -> NETWORK
            EventKind.IDENTITY -> EXPOSURE
            EventKind.RADAR -> RADAR
            EventKind.BEHAVIORAL -> CHANGE
            EventKind.RANSOMWARE -> FILES
            EventKind.SECURITY -> if ("file" in tags) FILE else DEVICE
            EventKind.APPLOCK, EventKind.PARENTAL -> DEVICE
            EventKind.UPDATE, EventKind.SYSTEM, EventKind.VAULT, EventKind.SOS, EventKind.FAMILY -> STATUS
        }
    }
}
