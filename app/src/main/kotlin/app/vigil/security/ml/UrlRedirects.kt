package app.vigil.security.ml

import java.util.Base64
import java.util.Locale

/**
 * Finds every web address carried inside a link ("?next=https://...", nested, encoded, repeated), and reads an address
 * the way a browser does. Pure Kotlin, no network.
 *
 * What is found here may only make a verdict worse. Anyone can add "?next=https://www.google.com/" to a phishing link, so
 * an inner address never vouches for the site that is really opened. The only outer hosts that need no verdict of their
 * own are the documented link-protection links in [proofpoint].
 */
object UrlRedirects {
    /** Longest link that is searched. Anything longer is cut, and [expand] reports that it could not see everything. */
    const val MAX_CHARS = 32_768
    /** Addresses checked per link and how deep they may be nested. Real sign-in chains stay well below both. */
    const val MAX_ADDRESSES = 16
    const val MAX_DEPTH = 6

    /** An address inside a link. [leads]: it sits where a site puts "send the visitor here next", not just any parameter. */
    data class Inner(val url: String, val leads: Boolean)

    /** One address to judge. [own] is [url] without the parameters that hold other addresses: those are
     *  judged by themselves. [service]: a link-protection service whose own host needs no verdict. [host]: the site a
     *  browser would open, or null when that can't be told, which is never safe. */
    data class Address(val url: String, val own: String, val leads: Boolean, val service: Boolean, val host: String?)

    /** [complete] is false when the link holds more, or deeper, addresses than Vigil checks. The first address is the link itself. */
    data class Expansion(val addresses: List<Address>, val complete: Boolean)

    // Names are compared in lower case without "_" and "-", so return_url, returnUrl and return-url are one name.
    private val LEAD_NAMES = setOf("url", "u", "uri", "redirect", "redirecturl", "redirecturi", "redirectto", "redir", "rurl", "target", "targeturl",
        "dest", "desturl", "destination", "destinationurl", "to", "link", "goto", "go", "next", "nexturl", "continue", "continueurl", "return", "returnurl",
        "returnto", "returnuri", "returl", "backurl", "callback", "callbackurl", "forward", "location", "out", "r", "q", "service", "relaystate")
    /** Of those, the ones where a bare "example.com/page" is a site and not a search or a page name. */
    private val BARE_NAMES = setOf("url", "u", "uri", "redirect", "redirecturl", "redirectto", "redir", "target", "targeturl", "dest", "desturl",
        "destination", "destinationurl", "link", "goto")
    private val PAGE_ENDINGS = setOf("php", "html", "htm", "asp", "aspx", "jsp", "jspx", "do", "action", "cgi", "pl", "json", "xml", "pdf", "js", "css", "png", "jpg", "jpeg", "gif", "svg", "txt")

    private val STARTS_HTTP = Regex("^https?:[/\\\\]*[^/\\\\?#\\s]", RegexOption.IGNORE_CASE)
    private val HOLDS_HTTP = Regex("https?:[/\\\\]", RegexOption.IGNORE_CASE)
    private val HTTP_SCHEME = Regex("^(https?):[/\\\\]*", RegexOption.IGNORE_CASE)
    private val OTHER_SCHEME = Regex("^[a-z][a-z0-9+.-]*://", RegexOption.IGNORE_CASE)
    private val SLASHES = Regex("^[/\\\\]{2,}")
    private val BARE_SITE = Regex("^(?:[a-z0-9-]+\\.)+([a-z]{2,24})(?::\\d{1,5})?(?:[/?#].*)?$", RegexOption.IGNORE_CASE)
    // "http" in Base64 always starts "aHR0c". Bing puts "a1" in front of it.
    private val BASE64_HTTP = Regex("^(?:a1)?(aHR0c[A-Za-z0-9+/_-]{6,})=*$")
    private val GOOGLE = Regex("^(?:www\\.)?google\\.(?:com|[a-z]{2}|com?\\.[a-z]{2})$")
    private val GOOGLE_AMP = Regex("^/amp/(?:s/)?([^/]+\\..+)$", RegexOption.IGNORE_CASE)
    /** Most of a link that may be read. Far beyond any real one; only the site's name is looked for past [MAX_CHARS]. */
    private const val MAX_RAW = 1_000_000
    /** How much of "user:password@" is kept. A long one is only there to push the real site out of sight. */
    private const val MAX_USER = 64

    // ------------------------------------------------------------------ reading an address like a browser

    /**
     * The same address in the form a browser would open: scheme in front, tabs and line breaks removed, "\" read as "/",
     * the host decoded. Without this, "evil.top?next=https://www.google.com/" or "https://evil.top\@www.google.com/"
     * can be read as a link to Google. Rules: WHATWG URL Standard, "basic URL parser" and "host parser".
     */
    fun canonical(raw: String): String = read(raw).url

    /** [url] as [canonical] gives it, and the site it opens (see [Address.host]). */
    internal class Reading(val url: String, val host: String?)

    internal fun read(raw: String): Reading {
        val s = raw.trim { it <= ' ' || it.isWhitespace() }.filter { it != '\t' && it != '\n' && it != '\r' }
        if (s.isEmpty()) return Reading(s, "")
        val http = HTTP_SCHEME.find(s)
        val other = if (http == null) OTHER_SCHEME.find(s)?.value else null
        val scheme: String; val rest: String
        when {
            http != null -> { scheme = http.groupValues[1].lowercase(Locale.ROOT); rest = s.substring(http.range.last + 1) }
            other != null -> { scheme = other.removeSuffix("://"); rest = s.substring(other.length) }
            else -> { scheme = "http"; rest = s.replaceFirst(SLASHES, "") }
        }
        val end = rest.indexOfFirst { it == '/' || (it == '\\' && other == null) || it == '?' || it == '#' }.let { if (it < 0) rest.length else it }
        val authority = rest.substring(0, end)
        val at = authority.lastIndexOf('@')
        // Cut here, not later: "https://www.google.com:<5000 letters>@evil.top" must keep its real host, which is the last part.
        val user = authority.substring(0, at + 1).takeLast(MAX_USER)
        val hostPort = authority.substring(at + 1)
        val colon = if (hostPort.startsWith("[")) hostPort.indexOf(':', hostPort.indexOf(']').coerceAtLeast(0)).let { if (']' in hostPort) it else -1 } else hostPort.indexOf(':')
        val host = if (colon < 0) hostPort else hostPort.substring(0, colon)
        val port = if (colon < 0) "" else hostPort.substring(colon)
        val tail = rest.substring(end)
        // Links for apps ("intent://", "upi://") are not opened by the rules for web addresses.
        if (other != null) return Reading("$scheme://$user$hostPort$tail", UrlFeaturizer.parse("$scheme://${hostPort.take(MAX_HOST)}").host.takeIf { hostPort.length <= MAX_HOST })
        val pathEnd = tail.indexOfFirst { it == '?' || it == '#' }.let { if (it < 0) tail.length else it }
        val path = tail.substring(0, pathEnd).replace('\\', '/').ifEmpty { if (tail.isEmpty()) "" else "/" }
        // A browser refuses an impossible port. Without a scheme it is more likely the text after a colon in a sentence.
        val badPort = http != null && port.length > 1 && port.drop(1).let { p -> !p.all { it in '0'..'9' } || (p.trimStart('0').ifEmpty { "0" }.let { it.length > 5 || it.toInt() > 65_535 }) }
        val real = HostNames.read(host)
        return Reading("$scheme://$user${real ?: host.take(MAX_HOST)}${port.take(MAX_USER)}$path${tail.substring(pathEnd)}", real.takeIf { !badPort })
    }
    private const val MAX_HOST = 260

    /** [raw] unchanged, except that a link written without "https://" gets it, so another app can open it. */
    fun openable(raw: String): String = raw.trim().let { if (HTTP_SCHEME.containsMatchIn(it) || OTHER_SCHEME.containsMatchIn(it)) it else "https://" + it.replaceFirst(SLASHES, "") }

    /**
     * What Vigil's server gets of a link: the site and the page, never what follows "?" or "#", nor a name and password in front of the
     * site. Reset and sign-in links carry their secret there. The server compares sites and pages, so its answer stays useful, and the
     * whole link has already been checked against the list on this phone.
     */
    fun withoutPrivateParts(raw: String): String {
        val s = canonical(raw).substringBefore('?').substringBefore('#')
        val start = s.indexOf("://").let { if (it < 0) 0 else it + 3 }
        val end = s.indexOfAny(charArrayOf('/', '\\'), start).let { if (it < 0) s.length else it }
        return (s.substring(0, start) + s.substring(start, end).substringAfterLast('@') + s.substring(end)).take(2048)
    }

    /** ASCII only: "%6" followed by a full-width digit is not an encoded letter to a browser. */
    private fun hex(c: Char): Int = if (c.code < 128) Character.digit(c, 16) else -1

    /** Percent-decoding that leaves broken sequences as they are instead of failing on them. */
    internal fun percentDecode(s: String): String {
        if ('%' !in s) return s
        val out = java.io.ByteArrayOutputStream(s.length)
        var i = 0
        while (i < s.length) {
            val hi = if (s[i] == '%' && i + 2 < s.length) hex(s[i + 1]) else -1
            val lo = if (hi >= 0) hex(s[i + 2]) else -1
            if (lo >= 0) { out.write(hi * 16 + lo); i += 3; continue }
            val cp = s.codePointAt(i); val n = Character.charCount(cp)
            out.write(s.substring(i, i + n).toByteArray(Charsets.UTF_8)); i += n
        }
        return String(out.toByteArray(), Charsets.UTF_8)
    }

    // ------------------------------------------------------------------ addresses inside a link

    /** [raw] and every address inside it, nearest first, each listed once. */
    fun expand(raw: String): Expansion {
        val start = read(raw.take(MAX_RAW))
        val first = start.url.take(MAX_CHARS)
        var complete = raw.trim().length <= MAX_CHARS
        val out = ArrayList<Address>()
        val seen = hashSetOf(first)
        val hosts = hashMapOf(first to start.host.takeIf { raw.length <= MAX_RAW })
        var level = listOf(Inner(first, true))
        var depth = 0
        while (level.isNotEmpty()) {
            val next = ArrayList<Inner>()
            for (a in level) {
                if (out.size >= MAX_ADDRESSES) { complete = false; break }
                val wrapped = proofpoint(a.url)
                val (found, own) = if (wrapped != null) wrapped.targets.map { Inner(it, true) } to a.url.substring(0, a.url.indexOf('/', 8) + 1) else inside(a.url, hosts[a.url])
                out += Address(a.url, own, a.leads, wrapped?.documented == true, hosts[a.url])
                for (i in found) {
                    val r = read(i.url)
                    if (seen.add(r.url)) { hosts[r.url] = r.host; next += Inner(r.url, i.leads) }
                }
            }
            if (!complete && out.size >= MAX_ADDRESSES) break
            if (next.isNotEmpty() && ++depth > MAX_DEPTH) { complete = false; break }
            level = next
        }
        return Expansion(out, complete)
    }

    /**
     * The sites [raw] says it sends the visitor on to, following only parameters made for that ("?url=", "?u=") at every
     * step. An address that merely stands somewhere in the link is not one of them.
     */
    fun forwards(raw: String): Set<String> {
        val out = LinkedHashSet<String>()
        var level = listOf(read(raw.take(MAX_RAW)).let { it.url.take(MAX_CHARS) to it.host })
        repeat(MAX_DEPTH) {
            level = level.flatMap { (url, host) -> (proofpoint(url)?.targets ?: inside(url, host).first.filter { it.leads }.map { it.url }) }
                .take(MAX_ADDRESSES).map { read(it) }.mapNotNull { r -> r.host?.let { h -> r.url to h } }.filter { out.add(it.second) }
        }
        return out
    }

    /** Redirect pages and link-protection services that only pass a visitor on to the address they carry. */
    fun carrier(raw: String): Boolean {
        val r = read(raw.take(MAX_RAW)); val h = r.host ?: return false
        val path = UrlFeaturizer.parse(r.url.take(MAX_CHARS)).path
        return proofpoint(r.url.take(MAX_CHARS)) != null || h.endsWith(".safelinks.protection.outlook.com") || h == "l.facebook.com" || h == "lm.facebook.com" || h == "l.instagram.com" ||
            (h == "www.google.com" && path == "/url") || (h == "www.youtube.com" && path == "/redirect") || (h == "www.linkedin.com" && path.startsWith("/redir/"))
    }

    /** Addresses directly inside [url] (canonical), and [url] without the parameters that held them. */
    private fun inside(url: String, host: String?): Pair<List<Inner>, String> {
        val found = ArrayList<Inner>()
        val start = url.indexOf("://").let { if (it < 0) return found to url else it + 3 }
        val hash = url.indexOf('#', start).let { if (it < 0) url.length else it }
        val ask = url.indexOf('?', start).let { if (it < 0 || it > hash) hash else it }
        val slash = url.indexOf('/', start).let { if (it < 0 || it > ask) ask else it }
        val path = url.substring(slash, ask)
        addressIn(path, embedded = true)?.let { found += Inner(it, false) }
        // Google's AMP pages: google.com/amp/s/example.com/page shows example.com, on every Google country site.
        if (host != null && GOOGLE.matches(host))
            GOOGLE_AMP.find(percentDecode(percentDecode(path)))?.let { found += Inner("https://" + it.groupValues[1], true) }
        var removed = false
        val kept = if (ask < hash) url.substring(ask + 1, hash).split('&').filter { part ->
            val inner = fromParameter(part) ?: return@filter true
            found += inner; removed = true; false
        } else emptyList()
        // Pages that run in the browser keep their own parameters after the "#".
        if (hash < url.length) url.substring(hash + 1).substringAfter('?').split('&').forEach { part -> fromParameter(part)?.let { found += it } }
        val own = if (!removed) url else url.substring(0, ask) + (if (kept.isEmpty()) "" else "?" + kept.joinToString("&")) + url.substring(hash)
        return found to own
    }

    private fun fromParameter(part: String): Inner? {
        val eq = part.indexOf('=')
        val name = if (eq < 0) "" else percentDecode(part.substring(0, eq)).lowercase(Locale.ROOT).removePrefix("amp;").replace("_", "").replace("-", "")
        val value = if (eq < 0) part else part.substring(eq + 1)
        val lead = name in LEAD_NAMES
        addressIn(value, embedded = false)?.let { return Inner(it, lead) }
        if (lead) {
            val v = plainHost(decodeUntil(value) { SLASHES.containsMatchIn(it) || BARE_SITE.matches(plainHost(it)) })
            // "//example.com" means "example.com with the same scheme"; "//account" is only a sloppy path.
            if (SLASHES.containsMatchIn(v)) { val r = v.replaceFirst(SLASHES, ""); if (BARE_SITE.matches(r)) return Inner("https://$r", true) }
            else if (name in BARE_NAMES) BARE_SITE.find(v)?.let { if (it.groupValues[1].lowercase(Locale.ROOT) !in PAGE_ENDINGS) return Inner("http://$v", true) }
        }
        return addressIn(value, embedded = true)?.let { Inner(it, false) }
    }

    /** The web address [value] is (or, when [embedded], holds somewhere), however many times it was encoded. */
    private fun addressIn(value: String, embedded: Boolean): String? {
        val pattern = if (embedded) HOLDS_HTTP else STARTS_HTTP
        val v = decodeUntil(value) { pattern.containsMatchIn(it) || (!embedded && BASE64_HTTP.matches(it)) }
        pattern.find(v)?.let { return v.substring(it.range.first) }
        if (embedded) return null
        val b64 = BASE64_HTTP.find(v)?.groupValues?.get(1) ?: return null
        val text = runCatching { String(Base64.getUrlDecoder().decode(b64.replace('+', '-').replace('/', '_')), Charsets.UTF_8) }.getOrNull() ?: return null
        return text.takeIf { STARTS_HTTP.containsMatchIn(it) }
    }

    /** Browsers drop tabs and line breaks anywhere in an address, so "ht<line break>tps://" is one too. */
    private fun unbroken(s: String) = if (s.any { it == '\t' || it == '\n' || it == '\r' }) s.filter { it != '\t' && it != '\n' && it != '\r' } else s

    /** "account\uFF0Dcheck.top/x" with its host in plain letters, so that a site without "https://" is recognized in any spelling. */
    private fun plainHost(v: String): String {
        if (v.length > MAX_CHARS || v.all { it.code < 128 } || '@' in v) return v
        val end = v.indexOfFirst { it == '/' || it == '\\' || it == '?' || it == '#' || it == ':' }.let { if (it < 0) v.length else it }
        return (HostNames.read(v.substring(0, end)) ?: return v) + v.substring(end)
    }

    private inline fun decodeUntil(value: String, done: (String) -> Boolean): String {
        var v = unbroken(value.trimStart(' ', '+'))
        repeat(MAX_DEPTH) {
            if (done(v) || '%' !in v) return v
            val d = unbroken(percentDecode(v).trimStart())
            if (d == v) return v
            v = d
        }
        return v
    }

    // ------------------------------------------------------------------ link-protection services

    /** [documented]: exactly the host and format its owner publishes. */
    private class Wrapped(val targets: List<String>, val documented: Boolean)

    /**
     * Where a link rewritten by Proofpoint URL Defense goes, or null when [url] is not one. The documented forms only
     * forward and are run by the company itself, so that host gets no verdict of its own. Everything else is judged on the
     * outside too: Google, Facebook, Outlook Safe Links and the rest cost nothing there because they are well-known sites.
     *
     * Formats: help.proofpoint.com, Threat Insight Dashboard, "URL Decoder API" (v1 and v2 on urldefense.proofpoint.com,
     * v3 on urldefense.com). The same formats on Proofpoint's other hosts are decoded, but do not skip the outer check.
     */
    private fun proofpoint(url: String): Wrapped? {
        val host = PROOFPOINT.firstOrNull { url.startsWith("https://$it/") } ?: return null
        val rest = url.substring("https://$host/".length)
        if (rest.startsWith("v3/__")) {
            val t = rest.substring(5)
            // The end mark could also occur inside the address, so both readings are checked.
            val targets = listOf(t.indexOf("__;"), t.lastIndexOf("__;")).filter { it > 0 }.distinct()
                .map { proofpointV3(t.substring(0, it), t.substring(it + 3).substringBefore('!')) }.filter { STARTS_HTTP.containsMatchIn(it) }
            return if (targets.isEmpty()) null else Wrapped(targets, host == "urldefense.com")
        }
        val version = listOf("v1", "v2").firstOrNull { rest.startsWith("$it/url?") } ?: return null
        val targets = rest.substringAfter('?').substringBefore('#').split('&').map { it.removePrefix("amp;") }.filter { it.startsWith("u=") }
            .map { it.substring(2) }.map { percentDecode(if (version == "v2") it.replace('-', '%').replace('_', '/') else it) }
            .filter { STARTS_HTTP.containsMatchIn(it) }
        return if (targets.isEmpty()) null else Wrapped(targets, host == "urldefense.proofpoint.com")
    }
    private val PROOFPOINT = listOf("urldefense.proofpoint.com", "urldefense.com", "urldefense.us")

    /** v3 replaces special characters with "*" (one) or "**" and a length letter (several), and lists them in Base64. */
    private fun proofpointV3(text: String, list: String): String {
        val chars = runCatching { String(Base64.getUrlDecoder().decode(list.trimEnd('=')), Charsets.UTF_8) }.getOrNull() ?: return text
        val lengths = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        val points = chars.codePoints().toArray()
        val out = StringBuilder(); var used = 0; var i = 0
        while (i < text.length) {
            if (text[i] != '*') { out.append(text[i++]); continue }
            val run = if (i + 2 < text.length && text[i + 1] == '*') lengths.indexOf(text[i + 2]) else -1
            val count = if (run >= 0) run + 2 else 1
            i += if (run >= 0) 3 else 1
            repeat(count) { if (used < points.size) out.appendCodePoint(points[used++]) }
        }
        return out.toString()
    }
}
