package app.vigil.security.money

import app.vigil.security.email.AuthResults
import java.util.Locale

/** A decision about a single message using its mailbox provider's authentication results.
 * The phone does not verify DKIM itself. A header on its own is insufficient for a direct POST.
 */
internal object ListDelivery {
    private val post = Regex("""(?i)List-Unsubscribe\s*=\s*One-Click""")
    private val pass = Regex("""(?i)^dkim\s*=\s*pass(?:\s|$)""")
    private val property = Regex("""(?i)(?:^|\s)header\.([disb])\s*=\s*([^\s;]+)""")
    private val web = Regex("""(?i)<https?://""")

    fun oneClick(value: String) = post.matches(AuthResults.unfold(value))

    /** Only one header pair, and a unique matching signature with both list fields covered.
     * The provider's header.b prefix identifies the signature without trusting another signature from the same domain.
     */
    fun covered(trustedResults: String, signatures: List<String>, header: String): Boolean {
        if (trustedResults.isBlank() || signatures.size !in 1..12 || web.findAll(header).count() != 1) return false
        val signed = signatures.mapNotNull { signature ->
            if (signature.length > 16_384) return@mapNotNull null
            val fields = AuthResults.unfold(signature).split(';').filter { '=' in it }
            val tags = fields.associate { it.substringBefore('=').trim().lowercase(Locale.ROOT) to it.substringAfter('=').trim() }
            tags.takeIf { tags.size == fields.size }
        }
        val results = AuthResults.bare(AuthResults.unfold(trustedResults)).split(';')
        return results.any { raw ->
            val clause = raw.trim()
            if (!pass.containsMatchIn(clause)) return@any false
            val attrs = property.findAll(clause).associate { it.groupValues[1].lowercase(Locale.ROOT) to it.groupValues[2] }
            val host = attrs["d"] ?: attrs["i"]?.substringAfterLast('@') ?: return@any false
            val id = attrs["b"]?.takeIf { it.length >= 8 } ?: return@any false
            val sig = signed.singleOrNull { tags ->
                tags["d"].equals(host, true) && (attrs["s"] == null || tags["s"].equals(attrs["s"],true)) &&
                    tags["b"]?.filterNot(Char::isWhitespace)?.startsWith(id) == true
            } ?: return@any false
            val names = sig["h"].orEmpty().lowercase(Locale.ROOT).split(':').map(String::trim)
            "from" in names && "list-unsubscribe" in names && "list-unsubscribe-post" in names
        }
    }

    /** Keep a message's endpoints together. Gmail and Outlook often return newest first. */
    fun newest(a: MailList?, b: MailList): MailList {
        if (a == null) return b
        require(a.listKey == b.listKey)
        return if (a.lastSeen > b.lastSeen || (a.lastSeen == b.lastSeen && a.receivedMs > b.receivedMs)) a else b
    }

    fun refresh(previous: MailList?, fresh: MailList): MailList {
        if (previous == null) return fresh
        return newest(previous, fresh).copy(asked = previous.asked, done = previous.done, userFinished = previous.userFinished)
    }
}
