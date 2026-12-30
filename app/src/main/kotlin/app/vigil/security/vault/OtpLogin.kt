package app.vigil.security.vault

import app.vigil.security.vault.TotpManager.TotpEntry

/**
 * How an authenticator code and a login item fit together: which login a scanned code belongs to, and what a
 * scanned code may fill in. Works on plain values (not on `VaultItem`, whose file needs Android) so the rules are
 * unit-tested off the phone. The screens map vault items to [Ref] and back.
 */
object OtpLogin {
    /** The field a login keeps its authenticator key in. Older builds also used "totp" and "totp secret". */
    const val FIELD = "totp_secret"

    const val UNTITLED = "Authenticator code"

    /** The parts of a login item that matter here. */
    data class Ref(val id: String, val title: String, val username: String, val email: String, val url: String, val hasCode: Boolean)

    /** [exact] is true when both the site and the account name agree; false when only the site does. */
    data class Match(val login: Ref, val exact: Boolean)

    /**
     * Logins a scanned code may belong to, best first. The person always picks; nothing is attached on its own.
     *
     * A login matches when its title or website names the same site as the code's issuer. If any of those also
     * has the code's account as its user name or email, only those are returned. Otherwise every login for the
     * site is offered, because sites often label the code with a different name than the one used to sign in
     * (an email on one side, a handle on the other). A code without an issuer matches nothing: an account name
     * alone would list every login that uses the same email.
     */
    fun matches(logins: List<Ref>, issuer: String, account: String): List<Match> {
        val wanted = names(issuer)
        if (wanted.isEmpty()) return emptyList()
        val acct = account.trim()
        val sameSite = logins.filter { l -> (names(l.title) + names(l.url)).any { it in wanted } }
        val exact = if (acct.isEmpty()) emptyList() else sameSite.filter { it.username.trim().equals(acct, true) || it.email.trim().equals(acct, true) }
        val chosen = if (exact.isNotEmpty()) exact.map { Match(it, true) } else sameSite.map { Match(it, false) }
        // Logins that have no code yet come first: that is where a new code most likely goes.
        return chosen.sortedWith(compareBy<Match> { it.login.hasCode }.thenBy { it.login.title.lowercase() }).take(MAX_MATCHES)
    }

    const val MAX_MATCHES = 8

    class Filled(val title: String, val fields: Map<String, String>)

    /**
     * Puts a scanned code into a login being edited. The code always goes in; title, user name and website are
     * only filled when they are empty, never overwritten. The website is filled only when the issuer is itself a
     * domain name ("github.com"): a brand name is not turned into a guessed address, because autofill trusts
     * that field to decide where a password may be offered.
     */
    fun fill(title: String, fields: Map<String, String>, entry: TotpEntry): Filled {
        val out = LinkedHashMap(fields)
        out[FIELD] = OtpUri.build(entry)
        // The form edits one key; values an older build stored under another name would shadow the new code.
        out.remove("totp"); out.remove("totp secret")
        if (out["username"].isNullOrBlank() && out["email"].isNullOrBlank() && entry.account.isNotBlank()) out["username"] = entry.account.trim()
        if (out["url"].isNullOrBlank()) hostOf(entry.issuer)?.let { out["url"] = it }
        val newTitle = title.ifBlank { entry.issuer.trim().ifEmpty { entry.account.trim() } }
        return Filled(newTitle, out)
    }

    /** A new login made from nothing but a scanned code. */
    fun newLogin(entry: TotpEntry): Filled {
        val f = fill("", emptyMap(), entry)
        return Filled(f.title.ifBlank { UNTITLED }, f.fields)
    }

    /**
     * The code to draw as a QR for another phone. A key that was typed in by hand has no issuer or account, and
     * an authenticator app would list it without a name, so the item's own title and user name are used then.
     */
    fun forExport(entry: TotpEntry, title: String, username: String): TotpEntry {
        val issuer = entry.issuer.trim().ifEmpty { title.trim() }
        val account = entry.account.trim().ifEmpty { username.trim() }.ifEmpty { issuer }
        return entry.copy(issuer = issuer, account = account)
    }

    /** The host when [issuer] is a domain name such as "github.com" or "https://www.example.org/", else null. */
    fun hostOf(issuer: String): String? {
        val host = hostPart(issuer.trim().lowercase()) ?: return null
        if (host.length > 253 || !HOST.matches(host)) return null
        // A real top-level name is letters only; this keeps "1.2.3.4" and "v2.0" out.
        val tld = host.substringAfterLast('.')
        if (tld.length < 2 || !tld.all { it in 'a'..'z' }) return null
        return host
    }

    private val HOST = Regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")

    /** Scheme, "www.", port, path and query removed; null when what is left has no dot or has spaces. */
    private fun hostPart(text: String): String? {
        var t = text
        if (t.startsWith("https://")) t = t.substring(8) else if (t.startsWith("http://")) t = t.substring(7)
        t = t.substringBefore('/').substringBefore('?').substringBefore('#').substringAfterLast('@').substringBefore(':')
        t = t.removePrefix("www.")
        return if ('.' in t && t.none { it.isWhitespace() }) t else null
    }

    /**
     * The names a title, issuer or web address can be recognized by, reduced to lower-case letters and digits:
     * the whole text, and for a host its labels of four letters or more ("accounts.google.com" gives "google").
     */
    internal fun names(text: String): Set<String> {
        val t = text.trim().lowercase()
        if (t.isEmpty()) return emptySet()
        val out = LinkedHashSet<String>()
        squash(t).takeIf { it.isNotEmpty() }?.let { out += it }
        hostPart(t)?.let { host ->
            squash(host).takeIf { it.isNotEmpty() }?.let { out += it }
            host.split('.').map(::squash).filter { it.length >= 4 }.forEach { out += it }
        }
        return out
    }

    private fun squash(s: String): String = s.filter { it.isLetterOrDigit() }
}
