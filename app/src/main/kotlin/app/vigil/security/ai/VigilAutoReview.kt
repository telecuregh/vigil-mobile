package app.vigil.security.ai

import app.vigil.security.ml.Proof
import app.vigil.security.ml.CredentialLure
import app.vigil.security.payment.ConversationReview
import app.vigil.security.payment.PaymentReview
import app.vigil.security.payment.SmsPriority

/** Local first pass. Content is data only. No tools, network, logging or permissions. */
internal object VigilAutoReview {
    private val quoted = Regex("""(?im)^(?:> |on [^\n]{1,140} wrote:|[- ]*original message[- ]*\r?$)""")

    private fun paymentChecks(current: String) =
        runCatching { PaymentReview.requestTactics(current) }.getOrDefault(emptyList())

    fun paymentSigns(text: String): List<String> {
        val current = text.take(6000).substringBeforeQuote()
        return (ConversationReview.review(current) + paymentChecks(current)).distinct()
    }

    /** Email gets no SMS weights. Require multiple pressure tactics around a payment request. */
    fun mailPressure(text: String): List<String> {
        val current = text.take(6000).substringBeforeQuote()
        val payment = paymentChecks(current)
        return if (payment.size >= 2) payment else emptyList()
    }

    fun mailReview(text: String): List<String> {
        val current = text.take(6000).substringBeforeQuote()
        return mailPressure(current) + listOfNotNull(CredentialLure.review(current), InternationalRequest.review(current))
    }

    fun signals(text: String): List<Proof> {
        val current = text.take(6000).substringBeforeQuote()
        if (current.length < 8) return emptyList()
        return buildList {
            // These are reasons for review. They cannot independently trigger a high-risk alert.
            InternationalRequest.review(current)?.let { add(Proof("accountrequest", it, false)) }
            CredentialLure.review(current)?.let { add(Proof("loginfields", it, false)) }
            SmsPriority.review(current)?.let { add(Proof("smspriority", it, false)) }
            val conversation = ConversationReview.review(current)
            val payment = paymentChecks(current)
            // One deadline or contact change is not enough to flag an ordinary message.
            val paired = payment.size >= 2 || conversation.isNotEmpty()
            val reasons = if (paired) conversation + payment else conversation
            reasons.distinct().forEach { add(Proof("socialrequest", it, false)) }
        }
    }

    private fun String.substringBeforeQuote() = take(quoted.find(this)?.range?.first ?: length)

    fun needsLocalRead(proofs: List<Proof>) =
        proofs.any { it.id == "sitecheck" || it.id == "smspriority" || it.id == "socialrequest" || it.id == "loginfields" || it.id == "accountrequest" }

    fun supplement(text: String, existing: List<Proof>): List<Proof> {
        val extra = signals(text)
        if (extra.isEmpty() || existing.any { it.strong }) return existing
        return existing + extra.filter { p -> existing.none { it.text == p.text } }
    }
}
