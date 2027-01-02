package app.vigil.security.identity

import org.jsoup.Jsoup
import java.net.URI
import java.net.URLDecoder
import java.text.Normalizer
import java.util.Locale

/** A transient self-search. Never serialize this object or include it in diagnostic output. */
internal data class BrokerProfile(
    val name: String = "", val age: String = "", val street: String = "",
    val city: String = "", val region: String = "", val phone: String = "", val email: String = ""
) {
    override fun toString() = "BrokerProfile(redacted)"

    val byAddress get() = name.isBlank()
    val canSearch get() = problem() == null

    fun problem(): String? {
        if (name.isBlank() && street.isBlank()) return "Enter your full name or street address."
        if (name.isNotBlank() && (name.trim().split(Regex("\\s+")).size < 2 || name.count(Char::isLetter) < 2))
            return "Enter your first and last name."
        if (street.isNotBlank() && (street.trim().length < 4 || street.none(Char::isLetter)))
            return "Check your street address."
        if (byAddress && city.isBlank()) return "Add your city to distinguish similar addresses."
        if (age.isNotBlank() && age.toIntOrNull() !in 1..120) return "Check your age."
        if (email.isNotBlank() && !Regex("""[^\s@]+@[^\s@]+\.[^\s@]+""").matches(email.trim())) return "Check your email address."
        if (phone.isNotBlank() && (phone.count(Char::isDigit) !in 7..15 || phone.any(Char::isLetter))) return "Check your phone number."
        if (listOf(name, street, city, region).any { s ->
                s.length > 100 || (s.isNotBlank() && s.none(Char::isLetter)) || "//" in s || s.any { !it.isLetterOrDigit() && it !in " ’'.,-/#" && Character.getType(it) != Character.NON_SPACING_MARK.toInt() } ||
                    s.count(Char::isDigit) > 6
            } || name.any(Char::isDigit) || city.any(Char::isDigit) || region.any(Char::isDigit)) return "Check the name and location."
        return null
    }

    /** Never send the street together with a name. Age, phone and email have no query representation. */
    fun terms(): List<String> {
        require(canSearch)
        return listOf(if (byAddress) street else name, city, region).map { it.trim().replace(Regex("\\s+"), " ") }.filter(String::isNotEmpty)
    }

    fun query(): String = terms().joinToString(" ") { "\"$it\"" } +
        if (byAddress) " residents" else " age address"
}

internal data class BrokerHit(val url: String, val title: String, val snippet: String) {
    override fun toString() = "BrokerHit(redacted)"
}

/** Only text returned for this result. Never populate a missing detail from the search form or URL. */
internal data class BrokerPreview(val title: String, val excerpt: String) {
    override fun toString() = "BrokerPreview(redacted)"
}

internal data class BrokerMatch(
    val broker: DataBroker, val url: String, val fields: List<String>, val corroborated: Boolean,
    val preview: BrokerPreview? = null,
) {
    override fun toString() = "BrokerMatch(${broker.id})"
    fun confirmed(types: List<String>, at: Long): Listing {
        require(types.isNotEmpty() && Listing.categories.containsAll(types))
        return Listing(url, types.distinct(), at, holder = broker.name).record("visible", at)
    }
}

internal object BrokerMatching {
    // Results are untrusted plain text, never actionable markup. Keep the same bounds as the search API.
    private val unsafe = Regex("""[\p{Cc}\p{Z}\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]+""")
    private fun display(value: String, limit: Int): String {
        val bounded = value.take(limit).dropLastWhile { it.isHighSurrogate() }
        val plain = if ('<' in bounded || '&' in bounded) Jsoup.parseBodyFragment(bounded).text() else bounded
        return plain.replace(unsafe, " ").trim()
    }
    private val spacing = Regex("""[^\p{L}\p{N}]+""")
    private val marks = Regex("""\p{Mn}+""")
    private val ages = Regex("""(?i)\bage(?:d)?\s*[:\-]?\s*(\d{1,3})\b|\b(\d{1,3})\s*(?:years? old|yrs? old)\b""")
    private val phones = Regex("""(?<!\d)\+?\d(?:[\s().\-]*\d){6,14}(?!\d)""")
    private val emails = Regex("""(?i)[\w.+%-]+@[\w.-]+\.[a-z]{2,}""")
    private val ignored = setOf("login","signin","search","opt-out","optout","privacy","privacy-policy","contact","about","support","blog","terms","remove","account","help","privacy-center","policy","logout","redirect","verify","reset","password","register","signup","control-privacy","opt_out","optoutform","auth","download")
    private val directory = DataBrokerRemoval.ALL_BROKERS.filter {
        it.category in setOf(BrokerCategory.PEOPLE_SEARCH, BrokerCategory.PUBLIC_RECORDS, BrokerCategory.BACKGROUND_CHECK)
    }.associateBy { it.website.removePrefix("www.") }

    val supportedSites get() = directory.keys.sorted()

    fun browserQuery(profile: BrokerProfile, site: String?): String {
        require(site == null || site in directory)
        return if (site == null) profile.query() else "site:$site " + profile.terms().joinToString(" ") { "\"$it\"" }
    }

    private fun words(value: String) = Normalizer.normalize(value.lowercase(Locale.ROOT), Normalizer.Form.NFD)
        .replace(marks, "").replace(spacing, " ").trim()
    private fun contains(text: String, term: String): Boolean {
        val key = words(term)
        return key.isNotEmpty() && " $key " in " $text "
    }

    private val suffix = mapOf("street" to "st", "avenue" to "ave", "road" to "rd", "drive" to "dr",
        "lane" to "ln", "boulevard" to "blvd", "court" to "ct", "place" to "pl", "apartment" to "apt")
    private fun address(value: String) = words(value).split(" ").joinToString(" ") { suffix[it] ?: it }
    private fun phoneKey(s: String) = s.filter(Char::isDigit).let { if (it.length == 11 && it.startsWith("1")) it.drop(1) else it }

    /** Only exact directory hosts and public listing paths. No query tokens, credentials or tracking links. */
    private fun target(raw: String): Pair<DataBroker, String>? {
        if (!raw.trim().startsWith("https://", ignoreCase = true)) return null
        val url = Listing.normalize(raw) ?: return null
        val uri = URI(url)
        val broker = directory[uri.host.removePrefix("www.")] ?: return null
        val parts = uri.path.lowercase(Locale.ROOT).split('/').filter(String::isNotBlank)
        if (parts.isEmpty() || parts.any { it in ignored || '%' in it || '@' in it || '=' in it || ';' in it } || parts.last().length < 2) return null
        if (parts.last().substringAfterLast('.', "") in setOf("apk", "exe", "zip", "pdf", "png", "jpg", "svg", "js")) return null
        return broker to url
    }

    // The browser only supplies a link. Never infer identity or what was visible from the URL.
    fun fromBrowser(link: String): BrokerMatch? = target(link)?.let { (broker, url) ->
        BrokerMatch(broker, url, emptyList(), false)
    }

    fun match(profile: BrokerProfile, hit: BrokerHit): BrokerMatch? {
        if (!profile.canSearch) return null
        val (broker, url) = target(hit.url) ?: return null
        val title = display(hit.title, 240)
        val excerpt = display(hit.snippet, 640).takeUnless { it == title }.orEmpty()
        val lines = listOf(title, excerpt).filter { it.isNotEmpty() }
        val normalized = lines.map(::words)
        // Do not create a full name, street or phone number by joining two unrelated fragments.
        val name = normalized.any { contains(it, profile.name) }
        val street = profile.street.isNotBlank() && lines.any { contains(address(it), address(profile.street)) }
        val city = normalized.any { contains(it, profile.city) }
        val region = normalized.any { contains(it, profile.region) }
        if (profile.byAddress && !(street && city) || !profile.byAddress && !name) return null
        // Never combine attributes across separate listings. Avoid treating a different age as corroboration.
        val age = profile.age.toIntOrNull()
        val shown = lines.asSequence().flatMap { ages.findAll(it) }
            .mapNotNull { (it.groups[1] ?: it.groups[2])?.value?.toIntOrNull() }.toSet()
        val phone = profile.phone.isNotBlank() && lines.any { line ->
            phones.findAll(line).any { phoneKey(it.value) == phoneKey(profile.phone) }
        }
        val email = profile.email.isNotBlank() && lines.any { line ->
            emails.findAll(line).any { it.value.equals(profile.email.trim(), true) }
        }
        if (!profile.byAddress && age != null && shown.isNotEmpty() && age !in shown && !email && !phone) return null
        val sameAge = age != null && shown == setOf(age)
        val fields = buildList {
            if (name) add("Name")
            if (street) add("Address")
            if (city) add("City")
            if (region) add("State or region")
            if (sameAge) add("Age")
            if (phone) add("Phone")
            if (email) add("Email")
        }
        val strong = phone || email || (name && street) || (name && sameAge && city)
        return BrokerMatch(broker, url, fields, strong, BrokerPreview(title, excerpt))
    }

    fun matches(profile: BrokerProfile, hits: List<BrokerHit>): List<BrokerMatch> =
        hits.mapNotNull { match(profile, it) }.sortedWith(compareByDescending<BrokerMatch> { it.corroborated }
            .thenByDescending { it.fields.size }).distinctBy { it.url.trimEnd('/') }

    /** Only matching results can retain a temporary preview while the search screen is open. */
    fun parsePage(html: String): List<BrokerHit> {
        val doc = Jsoup.parse(html)
        check(doc.selectFirst("#challenge-form, #anomaly-modal, .anomaly-modal, form[action*=anomaly]") == null)
        val results = doc.select(".result:not(.result--ad)")
        val links = results.mapNotNull { row ->
            val anchor = row.selectFirst("a.result__a") ?: return@mapNotNull null
            val href = anchor.attr("href")
            val url = runCatching {
                val uri = URI(href)
                if (uri.host in setOf("duckduckgo.com", "html.duckduckgo.com") && uri.path == "/l/") {
                    val value = uri.rawQuery.split('&').first { it.startsWith("uddg=") }.substringAfter('=')
                    URLDecoder.decode(value, "UTF-8")
                } else href
            }.getOrNull() ?: return@mapNotNull null
            BrokerHit(url, anchor.text().take(240), row.selectFirst(".result__snippet")?.text().orEmpty().take(640))
        }
        check(links.isNotEmpty() || doc.selectFirst(".no-results, .result--no-result") != null)
        return links.take(30)
    }
}
