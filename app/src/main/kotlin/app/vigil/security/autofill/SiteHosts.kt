package app.vigil.security.autofill

import java.net.IDN

/**
 * The Public Suffix List (assets/autofill/public_suffix_list.dat): which endings, such as "co.uk" or "github.io", many
 * unrelated people register names under. It is the only reliable way to tell that login.chase.com and www.chase.com
 * are one site while alice.github.io and mallory.github.io are two.
 */
class PublicSuffixes private constructor(private val rules: Set<String>, private val wildcards: Set<String>, private val exceptions: Set<String>) {

    fun hasTopLevel(tld: String): Boolean = tld in rules

    /** The registrable domain ("a.b.example.co.uk" gives "example.co.uk"), or null when [host] is an address, a single label or itself a public suffix. */
    fun registrable(host: String): String? {
        if (SiteHosts.isAddress(host)) return null
        val labels = host.split('.')
        if (labels.size < 2 || labels.any { it.isEmpty() }) return null
        var suffixLabels = 1   // the list's own default: an unlisted top-level domain is a suffix
        for (i in labels.indices) {
            val tail = labels.subList(i, labels.size).joinToString(".")
            val n = labels.size - i
            if (tail in exceptions) { suffixLabels = n - 1; break }
            if (tail in rules && n > suffixLabels) suffixLabels = n
            if (n > 1 && labels.subList(i + 1, labels.size).joinToString(".") in wildcards && n > suffixLabels) suffixLabels = n
        }
        return if (labels.size <= suffixLabels) null else labels.takeLast(suffixLabels + 1).joinToString(".")
    }

    companion object {

        /** @throws IllegalArgumentException when [text] does not look like the published list */
        fun parse(text: String): PublicSuffixes {
            val rules = HashSet<String>(16_384); val wild = HashSet<String>(); val exc = HashSet<String>()
            for (raw in text.lineSequence()) {
                val line = raw.trim().substringBefore(' ').substringBefore('\t')
                if (line.isEmpty() || line.startsWith("//")) continue
                val body = line.removePrefix("!").removePrefix("*.")
                val ascii = if (body.all { it.code < 128 }) body.lowercase() else (try { IDN.toASCII(body, IDN.ALLOW_UNASSIGNED).lowercase() } catch (_: IllegalArgumentException) { continue })
                when { line.startsWith("!") -> exc += ascii; line.startsWith("*.") -> wild += ascii; else -> rules += ascii }
            }
            require("com" in rules && "co.uk" in rules) { "not a public suffix list" }
            return PublicSuffixes(rules, wild, exc)
        }
    }
}

/** Reading and comparing website addresses for autofill. Everything here compares whole names; nothing matches on a part of a word. */
object SiteHosts {
    /**
     * The host in a saved address or a reported domain, lower-cased and in ASCII form, or null when there is none.
     * Written by hand rather than with java.net.URI because people save things like "chase.com" and "HTTPS://Chase.com/login?a b",
     * and because "https://chase.com@evil.example" must be read as evil.example, the way a browser reads it.
     */
    fun hostOf(address: String?): String? {
        val text = address?.trim()?.takeWhile { !it.isWhitespace() && it != ',' }?.takeIf { it.isNotEmpty() } ?: return null
        val rest = if ("://" in text) {
            val scheme = text.substringBefore("://").lowercase()
            if (scheme != "https" && scheme != "http") return null
            text.substringAfter("://")
        } else text
        val authority = rest.takeWhile { it != '/' && it != '\\' && it != '?' && it != '#' }.substringAfterLast('@')
        if (authority.startsWith("[")) return authority.substringBefore(']', "").takeIf { it.length > 3 }?.let { "$it]".lowercase() }
        val name = authority.substringBefore(':').trimEnd('.')
        if (name.isEmpty()) return null
        val ascii = try { IDN.toASCII(name, IDN.ALLOW_UNASSIGNED).lowercase() } catch (_: IllegalArgumentException) { return null }
        val ok = ascii.length <= 253 && ascii.split('.').all { l -> l.isNotEmpty() && l.length <= 63 && l.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' } }
        return ascii.takeIf { ok }
    }

    /** A last label made only of digits is how an IPv4 address looks; "[" starts an IPv6 one. */
    fun isAddress(host: String): Boolean = host.startsWith("[") || host.substringAfterLast('.').all { it in '0'..'9' }

    /** Same site: the same host, or two hosts under one registrable domain. Without the suffix list only the first counts. */
    fun sameSite(a: String, b: String, suffixes: PublicSuffixes?): Boolean {
        if (a == b || a.removePrefix("www.") == b.removePrefix("www.")) return true
        val ra = suffixes?.registrable(a) ?: return false
        return ra == suffixes.registrable(b)
    }

    /** What to show a person: the registrable domain when known, else the host as it is. */
    fun display(host: String, suffixes: PublicSuffixes?): String = suffixes?.registrable(host) ?: host
}
