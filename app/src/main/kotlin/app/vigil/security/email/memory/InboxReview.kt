package app.vigil.security.email.memory

import app.vigil.security.core.NewMessages
import app.vigil.security.core.Severity
import app.vigil.security.email.EmailReport
import app.vigil.security.email.RegistrationAdvice
import app.vigil.security.email.SenderCheck

/** Only short, fixed explanations are stored. Never interpolate text from the message. */
internal object InboxReview {
    fun note(report: EmailReport?): String = when {
        report == null -> "The message could not be checked."
        report.senderCheck == SenderCheck.FORGED.name -> "The sender failed verification."
        report.links.any { it.severity >= Severity.HIGH } -> "A link leads to a high-risk destination."
        report.request.isNotBlank() -> report.request.take(220)
        report.verdictStage == RegistrationAdvice.STAGE -> RegistrationAdvice.ACTION
        report.severity >= Severity.MEDIUM && report.evidence.isNotEmpty() ->
            when {
                report.source?.hard?.isNotEmpty() == true -> "Check the sender, reply address, links and attachments."
                else -> "Review the wording and the action requested before responding."
            }
        report.lookTwice -> "The wording deserves a second look."
        report.summary.startsWith("This email is too long") -> "Some passages exceeded the model's reading limit."
        else -> "No alert from the available content. This does not verify the sender."
    }

    fun select(items: List<MailItem>, accounts: Set<String>, now: Long) = items.asSequence()
        .filter { !it.sent && it.account.lowercase() in accounts &&
            NewMessages.fresh(it.at, NewMessages.since(it.account, now), now) }
        .distinctBy { it.account.lowercase() to it.id }
        .sortedWith(compareByDescending<MailItem> { it.risk }.thenByDescending { it.at })
        .toList()
}
