package app.vigil.security.email.memory

/** Display only. Never infer the connected mailbox from a To header or email body. */
internal data class MailRow(
    val subject: String, val sender: String, val mailbox: String, val date: String,
    val category: String, val unread: Boolean, val sent: Boolean, val preview: String, val comparison: String = "",
    val request: app.vigil.security.email.MailIntent.Reading? = null, val spokenHistory: String = ""
) {
    companion object {
        private val controls = Regex("""[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+""")
        fun clean(value: String) = controls.replace(value, " ").trim()
        fun create(subject: String, name: String, address: String, mailbox: String, date: String,
                   unread: Boolean, sent: Boolean = false, risk: Int = 0, bulk: Boolean = false, preview: String = "", content: String = preview, comparison: String = ""): MailRow {
            val title = clean(subject).take(160)
            val email = clean(address)
            val display = clean(name).take(80)
            val sender = when {
                sent -> display.ifBlank { "Recipient unavailable" }
                email.isBlank() -> display.ifBlank { "Unknown sender" } + " · Address unavailable"
                display.isBlank() || '@' in display -> email
                else -> "$display <$email>"
            }
            val category = when {
                sent -> "Sent"
                risk > 0 -> "Needs review"
                else -> SenderHistory.category(title,content,bulk)
            }
            return MailRow(title.ifBlank { "(No subject)" },sender,clean(mailbox).ifBlank { "Mailbox unavailable" },
                date,category,unread,sent,clean(preview),clean(comparison))
        }
    }
}

internal data class MailPresentation(val intro: String, val rows: List<MailRow>, val footer: String = "") {
    val groups = rows.groupBy { it.category }
    fun text() = listOf(intro, groups.entries.joinToString("\n\n") { (category, items) ->
        category + "\n" + items.joinToString("\n\n") { row ->
            with(row) {
                listOf("• $subject", if (sent) "To: $sender" else "From: $sender",
                    if (sent) "Sent from: $mailbox" else "Received in: $mailbox",
                    date + if (unread) " · Unread" else "", preview,
                    request?.rows()?.joinToString("\n") { it.label + " · " + it.value }.orEmpty(), if (comparison.isBlank()) "" else "What changed · $comparison").filter(String::isNotBlank).joinToString("\n")
            }
        }
    },footer).filter(String::isNotBlank).joinToString("\n\n")
}
