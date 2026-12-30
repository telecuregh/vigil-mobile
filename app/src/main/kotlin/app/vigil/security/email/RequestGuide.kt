package app.vigil.security.email

import app.vigil.security.ml.LinkedRequest

/** Explanation only. A familiar thread must never authorize a request or lower its risk. */
internal object RequestGuide {
    private data class Scenario(val action: String, val why: String, val verify: String)
    private const val BANK = "Pause the transfer. Call the recipient on a number saved before this request and confirm the account details."
    private const val CODE = "Keep the code private. Check sign-in activity in the official app you open yourself."
    private const val APP = "Open the service yourself and check for the same request there."
    private val scenarios = mapOf(
        "reroute" to Scenario("Redirect a payment.", "The sender says the banking instructions have changed.", BANK),
        "safeacct" to Scenario("Move your money to another account.", "The sender presents the transfer as protection against fraud.",
            "Leave the money where it is. Call your bank using the number on your card."),
        "remote" to Scenario("Give someone access to a device or banking screen.", "",
            "Stop sharing your screen and contact support through the official app."),
        "devicecode" to Scenario("Scan a QR code to link a device.", "The message refers to linking a device to WhatsApp.",
            "Check Linked devices in WhatsApp. Only link a device you control."),
        "jobidentity" to Scenario("Provide identity and banking information.", "The sender links the request to employment.",
            "Confirm the hiring process with the employer through its official directory."),
        "task" to Scenario("Deposit money.", "The sender says a deposit will release earnings.",
            "Pause the deposit. Check the payment terms with the employer independently."),
        "jobfee" to Scenario("Pay a recruitment fee by mobile money.", "The sender ties payment to a job opportunity.",
            "Check the vacancy and any fees with the employer using independently sourced contact details."),
        "code" to Scenario("Pass on a private code.", "", CODE)
    )
    private val invoice = Regex("""(?i)\b(?:invoice|balance due|outstanding bill)\b""")
    private val confirm = Regex("""(?i)\b(?:verify|confirm|activate) (?:your |the |my )?(?:email(?: address)?|registration|partner account)\b""")
    private val gift = Regex("""(?i)\bgift cards?\b""")

    fun explain(text: String, reading: MailIntent.Reading): MailIntent.Reading {
        val evidence = LinkedRequest.evidence(text).filter { it.strong }.map { it.id }.toSet()
        val scenario = scenarios.entries.firstOrNull { it.key in evidence }?.value
        val sensitive = SenderVerification.sensitive("",text)
        val changed = sensitive.startsWith("This message mentions")
        val action = reading.action
        val payment = reading.purpose == "Payment request"
        val email = confirm.containsMatchIn(text) && !payment && !action.contains("provide your") &&
            (action.startsWith("No clear") || action.endsWith("follow a link."))
        val verify = when {
            scenario != null -> scenario.verify
            sensitive.startsWith("The message requests") -> CODE
            changed -> BANK
            payment && gift.containsMatchIn(text) -> "Do not send card numbers or photos. Call the person on a number you already know."
            payment -> BANK
            action.contains("provide your") -> "Keep personal details private. Check the request through the official service."
            email || reading.purpose == "Registration notice" -> "Visit the site where you signed up directly and check the account there."
            action.startsWith("No clear") -> ""
            action.contains("screen") || action.contains("software") -> "Keep remote access off and reach support through the official app."
            action.contains("attached file") -> "Confirm the file with the sender using a contact you already know before opening it."
            action.contains("call the number") || action.contains("reply to") -> "Use a contact saved before this message to confirm the request."
            reading.purpose == "Advertisement or promotion" -> "If interested, look up the offer in the store’s own app or website."
            else -> APP
        }
        val reason = when {
            scenario != null && scenario.why.isNotEmpty() -> scenario.why
            changed -> "The message mentions a change to payment details."
            reading.reason.isNotEmpty() -> reading.reason
            payment && invoice.containsMatchIn(text) -> "The sender refers to an invoice or outstanding bill."
            email -> "The sender wants to confirm the email address or registration."
            verify.isNotEmpty() -> "The reason is unclear from the text available."
            else -> ""
        }
        return reading.copy(action = when {
            scenario != null -> "The sender asks you to " + scenario.action.replaceFirstChar { it.lowercaseChar() }
            changed && action.startsWith("No clear") -> "New payment details are mentioned. I found no explicit payment instruction."
            email -> "The sender asks you to confirm your email or registration."
            else -> action
        }, reason = reason, verify = verify)
    }
}
