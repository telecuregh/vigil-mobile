package app.vigil.security.ml

import android.content.Context
import app.vigil.security.core.Severity
import app.vigil.security.core.WarningBasis
import java.util.Locale

data class UrlVerdict(
    val url: String,            // the link as it was given: this is the one to open
    val finalUrl: String,       // the address this verdict is about: the link itself, or a worse one hidden inside it
    val host: String,
    val score: Float,
    val severity: Severity,
    val reasons: List<String>,
    val displayHost: String,    // punycode decoded for human display
    val confidence: Float = 1f,
    val reputationTier: String = "UNKNOWN",
    val openHost: String = displayHost,         // the site that opens first (differs from displayHost when the danger is further on)
    val hosts: List<String> = listOf(host),     // every site named in the link, the first one opened first
    val basis: WarningBasis = WarningBasis.LINK,
    val government: GovernmentDomain? = null,
    val registrationNote: String = "",
    val reportedDomain: Boolean = false,
) {
    val safe get() = severity <= Severity.LOW
}

object UrlAnalyzer {
    private val PRIVATE_IP = Regex("^(10\\.\\d+|127\\.\\d+|192\\.168|169\\.254|172\\.(1[6-9]|2\\d|3[01]))\\.\\d+\\.\\d+$")
    private const val MAX_URL_CHARS = 4096
    /** A host on the person's own network or device (router, home server, work console): it can't be a phishing site on the internet. */
    fun isPrivateHost(host: String): Boolean = host.lowercase(Locale.ROOT).let { h ->
        PRIVATE_IP.matches(h) || h == "localhost" || h.endsWith(".local") || h.endsWith(".lan") || h.endsWith(".internal") || h.endsWith(".home.arpa")
    }

    /** Never throws: on an internal failure it records the error and fails closed with a caution verdict. */
    fun analyze(ctx: Context?, raw: String): UrlVerdict = try {
        val checked = analyzeInner(ctx, raw)
        val record = SiteFacts.registration(UrlFeaturizer.registeredDomain(checked.host))
        val verdict = if (record == null) checked else checked.copy(reportedDomain = record.reported == true || record.community > 0, registrationNote = when {
            record.community > 0 -> "ShieldLark has a moderator-reviewed website report. Check this request separately."
            record.reported == true -> "Phishing.Database lists this domain. This single report is unconfirmed."
            record.days == null -> "No matching record returned in time. This carries no risk by itself."
            record.days < 30 -> "Registered within the past 30 days. Verify separately."
            else -> "Registration found. This does not verify the sender or the request."
        })
        // Never attach a registry name from an embedded destination to a different host.
        if (verdict.safe && verdict.hosts.size == 1 && verdict.openHost == verdict.displayHost &&
            verdict.hosts.single() == verdict.host && verdict.host.endsWith(".gov", true))
            verdict.copy(government = GovernmentDirectory.find(ctx, verdict.host))
        else verdict
    } catch (t: Throwable) {
        app.vigil.security.core.CrashReporter.recordCaught("UrlAnalyzer.analyze", t)
        val h = raw.trim().substringAfter("://").substringBefore('/').substringBefore('?')
        UrlVerdict(raw.trim(), raw.trim(), h, 0.5f, Severity.MEDIUM,
            listOf("ShieldLark could not fully analyze this link, so treat it with caution"), h, 0.3f, basis = WarningBasis.PARTIAL)
    }

    private fun analyzeInner(ctx: Context?, raw: String): UrlVerdict {
        val input = raw.take(UrlRedirects.MAX_CHARS).trim()       // bounds work on pathological / pasted-novel inputs
        if (input.isBlank()) return UrlVerdict("", "", "", 0f, Severity.INFO, listOf("Nothing to check"), "", 0f)
        // A short link whose real address was looked up is judged by that address (see [SiteFacts]).
        if (SiteFacts.short(input)) SiteFacts.target(input)?.let { to ->
            val v = analyzeInner(ctx, to); val short = UrlFeaturizer.parse(input).host
            return v.copy(url = input, reasons = (if (v.severity >= Severity.MEDIUM) v.reasons + "Short link ($short). It really goes to ${v.displayHost}" else listOf("Short link ($short). It really goes to ${v.displayHost}") + v.reasons),
                openHost = short, hosts = (listOf(short) + v.hosts).distinct())
        }
        // The ML model is an asset; if it is missing or corrupt we degrade to the rule-based checks instead of failing.
        val model = runCatching { Models.url(ctx) }.onFailure { app.vigil.security.core.CrashReporter.recordCaught("UrlAnalyzer.model", it) }.getOrNull()
        // Every address in the link gets its own verdict and the worst one counts. An inner address can never clear the
        // site that is really opened: "phishing.example/?next=https://www.google.com/" is a link to phishing.example.
        val links = UrlRedirects.expand(raw)
        val outer = links.addresses.first()
        val openHost = UrlFeaturizer.parse(outer.url).host
        val judged = links.addresses.map { it to judge(ctx, model, input, it) }
            // An address on the home network cannot be a phishing site (sign-in pages often return to "localhost").
            .filter { (a, v) -> a === outer || isPrivateHost(openHost) || !isPrivateHost(v.host) }
        val outerV = judged.first().second
        val counted = judged.filter { (a, v) -> !a.service || v.score >= LISTED }.ifEmpty { judged }
        var best = counted.first()
        for (c in counted.drop(1)) {
            val sameSite = UrlFeaturizer.linkSite(c.second.host) == UrlFeaturizer.linkSite(best.second.host)
            val by = compareValuesBy(c, best, { it.second.severity }, { if (sameSite) 0 else interest(it.first) }, { if (sameSite) 0f else it.second.score })
            if (by > 0) best = c
        }
        val v = best.second
        val reasons = ArrayList(v.reasons)
        if (v.host != openHost) reasons += if (outer.service) "Opens through the link-protection service $openHost and goes to ${v.displayHost}"
            else "This link opens ${outerV.displayHost} first and can send you on to ${v.displayHost}"
        counted.map { it.second }.filter { it.host != v.host && it.host != openHost }.distinctBy { it.host }.take(3).forEach {
            reasons += if (it.severity >= Severity.MEDIUM) "It also points to ${it.displayHost}: ${it.reasons.first()}"
                else if (v.host == openHost && v.severity >= Severity.MEDIUM) "The address of ${it.displayHost} inside this link does not make it safe"
                else "It also points to ${it.displayHost}"
        }
        var score = v.score; var severity = v.severity
        var basis = v.basis
        if (!links.complete) {
            reasons += "ShieldLark could not check every address inside this link."
            if (severity < Severity.MEDIUM) basis = WarningBasis.PARTIAL
            if (severity < Severity.MEDIUM) { score = 0.5f; severity = Severity.MEDIUM; reasons.add(0, reasons.removeAt(reasons.size - 1)) }
        }
        return v.copy(score = score, severity = severity, basis = basis, reasons = reasons, openHost = outerV.displayHost, hosts = judged.map { it.second.host }.distinct())
    }

    private const val LISTED = 0.92f

    /**
     * When two addresses in a link look equally safe or unsafe, which one the verdict should name: a site with a scam-prone
     * address before an ordinary one, and a well-known site last, so message checks never take the link for a known brand's.
     */
    private fun interest(a: UrlRedirects.Address): Int {
        val p = UrlFeaturizer.parse(a.url)
        return when {
            !a.leads -> -1       // a picture or a referrer, not where the visitor goes
            UrlFeaturizer.isAllowlisted(p) || TrustedSites.matches(p.host) -> 0
            p.tld in UrlFeaturizer.BAD_TLDS || p.host in UrlFeaturizer.SHORTENERS || HostNames.display(p.host).let { d -> d.count { it == '-' } >= 2 || HostNames.trick(d) != null } ||
                BrandNames.imitated(p) -> 2
            else -> 1
        }
    }

    /** The verdict for one address alone. What it carries to other sites is left out ([UrlRedirects.Address.own]) and judged separately. */
    private fun judge(ctx: Context?, model: LinearModel?, input: String, address: UrlRedirects.Address): UrlVerdict {
        val unwrapped = address.own.take(MAX_URL_CHARS)
        val p = UrlFeaturizer.parse(unwrapped)
        val x = UrlFeaturizer.features(unwrapped)
        // Exact registered names may resemble a brand. Exclude only their spelling from this
        // check. Every redirect, blocked destination, subdomain and URL trick still counts.
        val registryName = (p.host == p.reg || p.host == "www." + p.reg) &&
            GovernmentDirectory.find(ctx, p.host) != null
        if (registryName) x[UrlFeaturizer.BRAND_MISSPELLED] = 0f
        var score = if (model != null) model.scoreSparse(UrlFeaturizer.hashedFeatures(unwrapped, model)) else 0.1f
        val reasons = ArrayList<String>()
        val contrib = model?.contributionsDense(x) ?: FloatArray(0)
        val names = UrlFeaturizer.NAMES
        fun hit(i: Int) = x[i] > 0f

        // FIX: Check if the registered domain is a known-good domain, or if this is a subdomain
        // of a known-good domain (e.g. mail.google.com, docs.google.com). The original code only
        // checked the registered domain exactly, causing subdomains of known-good sites to get
        // penalized by the model for having "deep subdomain nesting" or "long hosts".
        val regDomain = p.reg
        // Shared hosts (github.io, vercel.app, pages.dev...) let anyone publish a page, so their subdomains are never auto-trusted.
        val isKnownGood = UrlFeaturizer.isAllowlisted(p)
        // Sites the person marked as trusted (their own web apps, work sites) are treated like the built-in allowlist.
        val isUserTrusted = TrustedSites.matches(p.host)
        val isSubdomainOfKnownGood = isUserTrusted || (!isKnownGood && !UrlFeaturizer.sharedHost(p.host) && UrlFeaturizer.KNOWN_GOOD.any { good ->
            good !in UrlFeaturizer.SHARED_HOSTS && p.host.endsWith(".$good")
        })
        val regLabel = regDomain.substringBefore('.')
        // An international name is written "xn--..." in links. It is judged by its letters, the way a person sees it.
        val display = HostNames.display(p.host)
        val trick = HostNames.trick(display)
        val plainName = if (display.all { it.code < 128 }) display else HostNames.plainLetters(display)
        val lookalike = plainName != display && BrandNames.reads(plainName)
        val signs = if (display == p.host) x else x.copyOf().also { it[3] = display.count { c -> c == '-' }.toFloat() }   // not the hyphens of "xn--"
        val leet = !isKnownGood && !isSubdomainOfKnownGood && UrlFeaturizer.leetBrand(regLabel)

        if (leet) { reasons += "Domain swaps letters for digits to imitate a well-known brand (${p.reg})"; score = maxOf(score, 0.85f) }
        // A name made to be read as another one. That is a trick by itself, whatever the model says about the rest.
        val copy = if (isKnownGood || isSubdomainOfKnownGood || hit(5) || registryName) null else BrandNames.copy(p)
        val privateIp = hit(5) && PRIVATE_IP.matches(p.host)
        if (privateIp) reasons += "Address on your own network (a router or a device at home)"
        else if (hit(5)) reasons += "Host is a raw IP address, not a domain name"
        if (hit(6)) reasons += "Contains '@' -- the real destination is after the @"
        if (hit(UrlFeaturizer.BRAND_BORROWED) && !isKnownGood && !isSubdomainOfKnownGood) reasons += "A well-known brand name appears in the subdomain or alongside other words, not as the real domain (${p.reg})"
        if (hit(UrlFeaturizer.BRAND_MISSPELLED)) reasons += "Domain looks like a misspelling of a well-known brand (${p.reg})"
        if (hit(12) && !isKnownGood && !isSubdomainOfKnownGood) reasons += "Top-level domain .${p.tld} is commonly used in phishing"
        if (hit(17)) reasons += "Link shortener hides the real destination (offline mode can't expand it)"
        if (hit(24)) reasons += "Link points to an installable/executable file"
        if (hit(7)) reasons += "Non-standard port"
        // FIX: Raised threshold from 2 to 3 -- many legitimate URLs have paths like /login or
        // /account/verify that were triggering false positives.
        if (x[15] >= 3) reasons += "Path uses pressure words (login/verify/secure/account...)"
        // FIX: Raised threshold from 3 to 4 -- services like AWS, Azure, and CDNs legitimately
        // use deep subdomain nesting (e.g. us-east-1.console.aws.amazon.com).
        if (x[8] >= 4 && !isKnownGood && !isSubdomainOfKnownGood) reasons += "Unusually deep subdomain nesting"
        if (isUserTrusted) reasons += "You marked this site as trusted"
        else if (isKnownGood || isSubdomainOfKnownGood) reasons += "Registered domain is on the built-in allowlist"

        val mixedScript = trick != null
        if (trick == HostNames.Trick.MIXED_SCRIPTS) { reasons += "The site's name mixes letters from different alphabets, a trick to imitate another site"; score = maxOf(score, 0.9f) }
        if (trick == HostNames.Trick.IMITATES_LATIN) { reasons += "The site's name uses foreign letters that look like ordinary ones ($plainName)"; score = maxOf(score, 0.9f) }
        if (lookalike) { reasons += "Look-alike characters mimic a brand ($plainName)"; score = maxOf(score, 0.95f) }

        // FIX: Cap known-good domains at 0.05 (INFO) instead of 0.15 (LOW). Known-good domains
        // were being flagged as LOW risk, causing false positives on google.com, amazon.com etc.
        // Also apply the same cap to subdomains of known-good domains.
        if ((isKnownGood || isSubdomainOfKnownGood) && !hit(6) && !mixedScript) score = minOf(score, 0.05f)

        // A model score alone never makes a link "phishing": it needs a concrete structural indicator too. This is what
        // stops ordinary sites (login/account paths, short or unusual domains, CDNs, link-in-bio pages) from being flagged.
        if (!UrlFeaturizer.corroborated(signs, leet, mixedScript || lookalike, privateIp)) score = minOf(score, 0.45f)
        if (privateIp && !hit(6)) score = minOf(score, 0.2f)
        if (copy != null) { reasons.add(0, copy.why); score = maxOf(score, if (copy.sure) 0.8f else 0.55f) }

        if (model == null) {
            // Rule-only scoring: each strong structural indicator moves the score; no indicator = low risk.
            val strong = listOf(5, 6, 17, UrlFeaturizer.BRAND_MISSPELLED, 24).count { hit(it) } + (if (hit(12)) 1 else 0) + (if (hit(UrlFeaturizer.BRAND_BORROWED)) 1 else 0) + (if (hit(7)) 1 else 0)
            score = maxOf(score, (0.15f * strong).coerceAtMost(0.85f))
            reasons += "Offline ML model is unavailable, so only rule-based checks were used"
        }
        if (runCatching { app.vigil.security.enterprise.EnterpriseClient.reportedHost(p.host) }.getOrDefault(false))
            reasons += "Recently flagged on multiple phones in your organization. Check the site independently."
        var basis = WarningBasis.LINK
        if (runCatching { app.vigil.security.enterprise.EnterpriseClient.let { it.isBlockedHost(p.host) || (display != p.host && it.isBlockedHost(display)) } }.getOrDefault(false)) {
            basis = WarningBasis.POLICY
            reasons.add(0, "Blocked by your organization")
            score = 1f
        }
        // Live phishing lists, checked on the phone (see PhishList). A site the person marked as trusted is left alone.
        if (!isUserTrusted) runCatching { PhishList.match(p.host, address.url) ?: PhishList.match(p.host, unwrapped) }.getOrNull()?.let { match ->
            reasons.add(0, match.reason)
            if (match.actionable) {
                basis = WarningBasis.LINK_REPORT
                score = maxOf(score, 0.92f)
            }
        }
        // Threat intelligence: Vigil's signed threat list plus anything recorded on this phone, looked up in memory.
        // A listing adds its evidence and can raise the score (proof makes the link high risk; a weaker listing is
        // support or a hint, see IntelConsult.link). It never lowers what the checks above found. Addresses on the
        // person's own network are left out: no public list can say anything about a home router.
        if (!isPrivateHost(p.host)) runCatching { app.vigil.security.threatintel.ThreatIntelEngine.checkLink(p.host, address.url) }.getOrNull()?.let { hit ->
            val effect = app.vigil.security.threatintel.IntelConsult.link(hit.finding, score, isUserTrusted, hit.exactLink)
            if (effect.first) {
                basis = WarningBasis.LINK_REPORT
                reasons.add(0, effect.reason)
            } else reasons += effect.reason
            score = effect.score
        }

        // Registered days ago: real companies have had their sites for years. Alone it is only a reason to look twice.
        if (!isKnownGood && !isSubdomainOfKnownGood) SiteFacts.age(regDomain)?.takeIf { it in 0..29 }?.let { reasons.add(0, "This site was registered only ${if (it <= 1) "a day" else "$it days"} ago"); score = maxOf(score, 0.6f) }

        // Last, so nothing above can clear it: the site named here must be the one a browser opens. If the address can't be read
        // the way a browser reads it, or was cut before its end, nobody knows where it goes.
        if (address.host == null || address.host != p.host) {
            reasons.add(0, "ShieldLark can't tell which site this link opens. Its address is written in a way honest links are not")
            score = maxOf(score, 0.6f)
        }

        // FIX: Adjusted severity thresholds upward to reduce false positives. The original
        // thresholds (CRITICAL=0.9, HIGH=0.7, MEDIUM=0.45, LOW=0.25) were too aggressive,
        // causing many legitimate sites with long URLs or subdomains to be flagged MEDIUM.
        val severity = when {
            score >= 0.9f -> Severity.CRITICAL
            score >= 0.75f -> Severity.HIGH
            score >= 0.5f -> Severity.MEDIUM
            score >= 0.3f -> Severity.LOW
            else -> Severity.INFO
        }
        if (reasons.isEmpty()) reasons += if (severity <= Severity.LOW) "No phishing indicators found" else "Model flagged structural phishing indicators (${topContrib(contrib, names)})"
        val tier = UrlFeaturizer.hostReputationTier(p.host).name
        if (severity >= Severity.MEDIUM && tier == "UNKNOWN" && ThreatSignals.host(ctx, p.host))
            reasons += "The domain's spelling and structure resemble reported phishing sites."
        val conf = if (isKnownGood || isSubdomainOfKnownGood) 0.95f else if (score >= 0.8f) 0.9f else if (score >= 0.5f) 0.7f else 0.5f
        return UrlVerdict(input, address.url, p.host, score, severity, reasons, display, conf, tier, basis = basis)
    }

    private fun topContrib(c: FloatArray, names: List<String>): String =
        c.indices.filter { it < names.size }.sortedByDescending { c[it] }.take(3).filter { c[it] > 0.2f }.joinToString(", ") { names[it] }
}


/**
 * Sites the person has marked trusted (e.g. their own web apps). Stored as the site of one owner; subdomains match too. Where anyone can
 * open a page ("github.io", "co.ke"), only the one address counts: trusting a neighbor's page says nothing about the others there.
 */
object TrustedSites {
    /** The same form as the hosts in a verdict: a site saved as "müller.de" is opened as "xn--mller-kva.de". */
    private fun norm(host: String): String = host.trim().let { h -> if (h.any { it.code > 127 }) HostNames.read(h) ?: h else h }.lowercase(Locale.ROOT).removePrefix("www.")
    /** What is stored when [input] is trusted, or null when it cannot be. */
    internal fun regOf(input: String): String? {
        val h = runCatching { UrlFeaturizer.parse(input.trim()).host }.getOrNull()?.let(::norm) ?: return null
        if (h.isEmpty() || !h.contains('.') || h.startsWith("[") || h.all { it.isDigit() || it == '.' }) return null // no bare TLDs or raw IPs
        if (h in UrlFeaturizer.SHARED_HOSTS || open(h)) return null
        if (UrlFeaturizer.SHARED_HOSTS.any { h.endsWith(".$it") }) return h
        // Without the list nobody knows where one owner ends, so only this very host is trusted.
        return (list()?.registrable(h) ?: h).takeIf { it.contains('.') }
    }
    private fun list() = runCatching { UrlFeaturizer.suffixes() }.getOrNull()
    /** An ending under which anyone can register a name. */
    private fun open(host: String) = list()?.let { it.registrable(host) == null } == true
    internal fun covers(site: String, host: String): Boolean = when {
        site in UrlFeaturizer.SHARED_HOSTS || open(site) -> false
        host == site -> true
        !host.endsWith(".$site") -> false
        else -> UrlFeaturizer.SHARED_HOSTS.none { (host == it || host.endsWith(".$it")) && !site.endsWith(".$it") }
    }
    fun all(): List<String> = app.vigil.security.core.Prefs.trustedSites.sorted()
    fun matches(host: String): Boolean {
        val h = norm(host)
        return runCatching { app.vigil.security.core.Prefs.trustedSites.any { t -> covers(norm(t), h) } }.getOrDefault(false)
    }
    /** Returns the site that was trusted, or null if the input is not a trustable one: no address, or a place where anyone can put a page. */
    fun add(input: String): String? {
        val reg = regOf(input) ?: return null
        app.vigil.security.core.Prefs.trustedSites = app.vigil.security.core.Prefs.trustedSites + reg
        return reg
    }
    fun remove(domain: String) { app.vigil.security.core.Prefs.trustedSites = app.vigil.security.core.Prefs.trustedSites - domain }
}
