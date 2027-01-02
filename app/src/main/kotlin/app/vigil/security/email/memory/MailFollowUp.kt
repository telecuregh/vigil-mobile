package app.vigil.security.email.memory

import android.content.Context
import app.vigil.security.email.SenderVerification
import javax.mail.internet.InternetAddress

/** Historical context only. A matching conversation does not validate a request. */
internal object MailFollowUp {
    private const val WINDOW = 30L * 86400000L
    private val signup = Regex("""(?i)\b(?:partner (?:application|program(?:me)?|account)|affiliate (?:application|program(?:me)?|account)|register(?:ed|ing)?|registration|sign[ -]?up|signed up|created? (?:an |your |my )?account|account (?:creation|activation)|activate (?:your |my )?account|verify (?:your |my )?email|confirm (?:your |my )?email)\b""")
    private val reference = Regex("""(?i)\b(invoice|order|ticket|booking|case|quote|application)\b[ \t]*(?:(?:number|no\.?|id|ref(?:erence)?)[ \t]*)?[:#-]?[ \t]*([a-z0-9][a-z0-9-]{3,29})\b""")
    private fun refs(text: String) = reference.findAll(text).mapNotNull {
        val id = it.groupValues[2].lowercase()
        if (id.count(Char::isDigit) >= 3) it.groupValues[1].lowercase() to id else null
    }.distinct().take(2).toSet()
    private val decline = Regex("""(?i)\b(?:i|we) (?:did not|didn['’]t|never|have not|haven['’]t|do not|don['’]t) (?:register|sign up|apply|authori[sz]e|order|recognise|recognize|request|approve|create)\b""")
    private val action = Regex("""(?i)\b(?:delete|remove|close|wire|remit|settle|redirect|bank details|please|can you|could you|kindly|verify|activate|complete|click|confirm|reply|respond|send|upload|pay|transfer|approve|review|sign|submit|provide|follow up|following up|reminder|action required)\b""")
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
        val text = content(m)
        val registration = signup.containsMatchIn(text)
        val currentRefs = refs(text)
        val subject = title(m)
        var received = false
        var sent = false
        var denied = false
        var byReference = false
        for (old in history) {
            if (old.risk != 0 || old.id == m.id || old.at <= 0 || old.at !in (m.at - WINDOW) until m.at ||
                !old.account.equals(m.account, true)) continue
            if (old.sent) {
                if (m.address.lowercase() !in recipients(old)) continue
            } else if (!SenderHistory.same(m, old)) continue
            val earlier = content(old)
            val matches = if (currentRefs.isNotEmpty()) {
                // A common subject cannot override a conflicting transaction reference.
                val prior = refs(earlier)
                currentRefs.size == 1 && prior == currentRefs
            } else if (registration) signup.containsMatchIn(earlier)
                else subject.length >= 10 && subject == title(old)
            if (!matches) continue
            byReference = currentRefs.isNotEmpty()
            if (!old.sent) received = true
            else if (decline.containsMatchIn(SenderVerification.currentText(old.body))) denied = true
            else sent = true
        }
        if (denied) return "A matching message in your Sent folder questions or denies the request. Check the original conversation before acting."
        val topic = when {
            byReference -> "with the same ${currentRefs.single().first} reference"
            registration -> "about registration"
            else -> "with this subject"
        }
        val evidence = when {
            sent && received -> "Sent and received mail $topic matches this address."
            sent -> "Your Sent folder has an earlier message to this address $topic."
            received -> "I found an earlier message from this address $topic."
            registration -> return "I found no matching registration email in the history checked. You may have signed up directly on the website."
            currentRefs.isNotEmpty() -> return "I found no single matching reference for this address in the mail checked."
            else -> return ""
        }
        val caution = when {
            SenderVerification.sensitive(m.subject,m.body).isNotEmpty() -> "The earlier exchange does not authorize this sensitive request."
            registration -> "This does not confirm you signed up or that the link is safe."
            else -> "A match does not confirm who sent this request."
        }
        return "Possible follow-up. $evidence $caution"
    }

    fun forAlert(ctx: Context, mailbox: String, sender: String, at: Long, subject: String, body: String, failed: Boolean = false): String {
        val m = MailItem("", mailbox, sender, sender, "", subject, body, at)
        if (at <= 0 || mailbox.isBlank() || !address.matches(sender) || !MailSync.allowed(ctx)) return ""
        app.vigil.security.identity.PrivacyActivity.note(app.vigil.security.identity.PrivacyActivity.Use.HISTORY)
        val history = MailStore.get(ctx).recentForComparison(mailbox, at - WINDOW, at)
        // Never present a failed sender as a matched conversation.
        if (!failed) describe(m,history).takeIf { it.isNotBlank() }?.let { return it }
        return addressHistory(m,history)
    }

    internal fun addressHistory(m: MailItem, history: List<MailItem>): String {
        val earlier = history.filter { it.at in (m.at-WINDOW) until m.at && it.account.equals(m.account,true) && it.id != m.id }
        return when {
            earlier.any { m.address.lowercase() in recipients(it) } -> "Recent Sent history includes this exact address."
            earlier.any { !it.sent && SenderHistory.same(m,it) } -> "Earlier mail showed this sender address."
            else -> ""
        }
    }
}
