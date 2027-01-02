package app.vigil.security.email

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import javax.mail.internet.InternetAddress

/** Only a single unambiguous author may receive the mailbox's authentication evidence.
 * Sender, Reply-To and Resent-From can legitimately differ when mail was forwarded. */
internal object ProviderSender {
    fun single(raw: String): String? = runCatching {
        val text = AuthResults.unfold(raw)
        if (text.isBlank() || text.length > 4096 || text.any { it == '\r' || it == '\n' || it == '\u0000' }) return null
        val sender = InternetAddress.parseHeader(text, true).singleOrNull() ?: return null
        if (sender.isGroup) return null
        sender.validate()
        val address = sender.address ?: return null
        if (!MailProviderData.sameMailbox(null, address) || '<' in address || '>' in address) return null
        // Ensure the scanner sees the parsed mailbox, never an address inside the display name.
        if (EmailScanner.addrOf(text).equals(address, true)) text else address
    }.getOrNull()

    fun fields(values: List<String>): String = values.singleOrNull()?.let(::single).orEmpty()

    // Some clients emit unquoted "Name, role <address>". The role is
    // useful for detecting impersonation. Never infer authentication from
    // this fallback, or permit a second mailbox, group or header line.
    private val displayWithRole = Regex("""[^,<>@:;"\r\n]{1,100},[^,<>@:;"\r\n]{1,80}<([^<>@\s]+@[^<>@\s]+)>""")
    fun forScreening(values: List<String>): String {
        val value = values.singleOrNull()?.trim() ?: return ""
        single(value)?.let { return it }
        val address = displayWithRole.matchEntire(value)?.groupValues?.get(1) ?: return ""
        return value.takeIf { !it.any(Char::isISOControl) && single(address) == address && EmailScanner.addrOf(it).equals(address, true) }.orEmpty()
    }

    fun headers(headers: List<JsonObject>, name: String): List<String> = headers.mapNotNull {
        if ((it["name"] as? JsonPrimitive)?.contentOrNull?.trim().equals(name, true))
            (it["value"] as? JsonPrimitive)?.contentOrNull.orEmpty() else null
    }

    fun graph(address: String, name: String, headers: List<JsonObject>): String {
        val actual = single(address)?.takeIf { it == address && EmailScanner.addrOf(it) == address } ?: return ""
        val from = this.headers(headers, "From")
        if (from.isNotEmpty() && !EmailScanner.addrOf(fields(from)).equals(actual, true)) return ""
        val display = name.filterNot { it == '<' || it == '>' || it == '"' || it.isISOControl() }.trim()
        return if (display.isBlank()) actual else "\"$display\" <$actual>"
    }
}
