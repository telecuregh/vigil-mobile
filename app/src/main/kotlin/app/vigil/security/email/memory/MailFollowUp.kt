package app.vigil.security.email.memory

import android.content.Context
import app.vigil.security.email.SenderVerification
import javax.mail.internet.InternetAddress

/** Historical context only. A matching conversation does not validate a request. */
internal object MailFollowUp {
    private const val WINDOW = 30L * 86400000L
    private val signup = Regex("""(?i)\b(?:partner (?:application|program(?:me)?|account)|affiliate (?:application|program(?:me)?|account)|register(?:ed|ing)?|registration|sign[ -]?up|signed up|created? (?:an |your |my )?account|account (?:creation|activation)|activate (?:your |my )?account|verify (?:your |my )?email|confirm (?:your |my )?email)\b""")
    private val action = Regex("""(?i)\b(?:delete|remove|close|please|can you|could you|kindly|verify|activate|complete|click|confirm|reply|respond|send|upload|pay|transfer|approve|review|sign|submit|provide|follow up|following up|reminder|action required)\b""")
    private val reply = Regex("""(?i)^(?:re:\s*)+""")
    private val address = Regex("""[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+""")
    private fun title(m: MailItem) = m.subject.trim().replace(reply, "").trim().lowercase()
    private fun content(m: MailItem) = m.subject + "\n" + SenderVerification.currentText(m.body)
    private fun eligible(m: MailItem): Boolean {
        if (m.sent || m.at <= 0 || m.account.isBlank() || !address.matches(m.address)) return false
        val text = content(m)
        return action.containsMatchIn(text) || signup.containsMatchIn(text)
    }

    fun recipients(m: MailItem): Set<String> {
        if (!m.sent || !m.providerSent || m.to.length >= 200) return emptySet()
        return runCatching { InternetAddress.parseHeader(m.to, true).filterNot { it.isGroup }
            .map { it.address.lowercase() }.toSet() }.getOrDefault(emptySet())
    }

    fun describe(m: MailItem, history: List<MailItem>): String {
        if (!eligible(m)) return ""
        val registration = signup.containsMatchIn(content(m))
        val subject = title(m)
        var received = false
        var sent = false
        for (old in history) {
            if (old.risk != 0 || old.id == m.id || old.at <= 0 || old.at !in (m.at - WINDOW) until m.at ||
                !old.account.equals(m.account, true)) continue
            val related = if (registration) signup.containsMatchIn(content(old))
                else subject.length >= 10 && subject == title(old)
            if (!related) continue
            if (old.sent) {
                if (m.address.lowercase() in recipients(old)) sent = true
            } else if (SenderHistory.same(m, old)) received = true
            if (sent && received) break
        }
        val topic = if (registration) "about registration" else "with this subject"
        val evidence = when {
            sent && received -> "Sent and received mail $topic matches this address."
            sent -> "Your Sent folder has an earlier message to this address $topic."
            received -> "I found an earlier message from this address $topic."
            else -> return if (registration) "I found no matching registration email in the history checked. You may have signed up directly on the website." else ""
        }
        val caution = if (registration) "This does not confirm you signed up or that the link is safe." else "Check the request independently."
        return "Possible follow-up. $evidence $caution"
    }

    fun forAlert(ctx: Context, mailbox: String, sender: String, at: Long, subject: String, body: String): String {
        val m = MailItem("", mailbox, sender, sender, "", subject, body, at)
        if (!eligible(m) || !MailSync.allowed(ctx)) return ""
        return describe(m, MailStore.get(ctx).recentForComparison(mailbox, at - WINDOW, at))
    }
}
