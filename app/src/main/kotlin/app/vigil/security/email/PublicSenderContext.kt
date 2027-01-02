package app.vigil.security.email

import app.vigil.security.proof.Row
import java.util.Locale

/** Editorial context only. Never consult this table to score, authenticate, allow or suppress mail. */
internal object PublicSenderContext {
    private data class Entry(val contact: String, val business: String, val review: String,
                             val contactSource: String, val reviewSource: String, val checked: String)

    private val entries = listOf(
        Entry("hi@creativefabrica.com", "Creative Fabrica",
            "Some customers report renewal or cancellation issues. Others report helpful support or refunds.",
            "https://help.creativefabrica.com/hc/en-us/articles/360030002631-How-do-I-create-an-account-with-Creative-Fabrica",
            "https://www.trustpilot.com/review/www.creativefabrica.com", "2027-01-01")
    ).associateBy { it.contact.substringAfter('@') }

    fun rows(from: String): List<Row> {
        // Avoid using display names, quoted addresses, multi-sender headers or partial domain matches.
        if (from.length > 512 || from.count { it == '@' } != 1 || from.any { it in "\r\n;" }) return emptyList()
        val address = EmailScanner.addrOf(from).trim().lowercase(Locale.ROOT)
        if (address.isEmpty() || address.startsWith('@') || address.any { it.isWhitespace() }) return emptyList()
        if (!from.trim().equals(address, true) &&
            !from.trim().endsWith("<" + address + ">", true)) return emptyList()
        val entry = entries[address.substringAfter('@')] ?: return emptyList()
        return buildList {
            if (address == entry.contact) add(Row("Published contact",
                entry.business + " lists this address. This email still needs its own checks."))
            else add(Row("Company domain", "Only the domain matches " + entry.business + ". This address is unverified."))
            add(Row("Customer reviews", entry.review, "These reviews do not establish phishing."))
            add(Row("Review sources", entry.contactSource + "\n" + entry.reviewSource, "Checked " + entry.checked))
        }
    }
}
