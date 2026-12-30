package app.vigil.security.breachlist

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import java.time.LocalDate
import java.time.YearMonth
import java.time.ZoneOffset

/** What a company lost. The codes are the server's (breachList.ts); one this app does not know counts as [OTHER]. */
enum class Exposed(val code: String, val label: String) {
    PASSWORDS("passwords", "Passwords"), TOKENS("tokens", "Sign-in tokens or keys"), PAYMENT("payment", "Payment cards or bank accounts"),
    IDS("ids", "Government IDs"), EMAILS("emails", "Email addresses"), PHONES("phones", "Phone numbers"),
    ADDRESSES("addresses", "Home addresses"), OTHER("other", "Other personal details");
}

/** One hacked company from Vigil's signed list. */
data class HackedCompany(
    val id: String, val name: String, val domains: List<String>,
    /** "2026-12-17", or "2026-12" when only the month is known. */
    val date: String,
    /** Start (UTC) of the day it became public. A password changed since then is not the stolen one. */
    val known: Long,
    val exposed: Set<Exposed>, val summary: String, val steps: List<String>, val sourceName: String, val sourceUrl: String,
    /** The name alone says something private about a person, so it is never put in a notification. */
    val sensitive: Boolean,
) {
    /** What was taken lets somebody sign in. */
    val signInStolen get() = Exposed.PASSWORDS in exposed || Exposed.TOKENS in exposed
}

/**
 * Reads the `breaches` field of a knowledge pack. The pack is signed, but a mistake in it must never cost the rest of the
 * pack or the rest of the list: an entry that breaks a rule is left out, alone. No Android imports: unit-tested.
 */
object BreachList {
    const val MAX = 1_000
    private const val DAY = 86_400_000L
    private val ID = Regex("[a-z0-9][a-z0-9._-]{0,79}")
    private val DOMAIN = Regex("(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])")

    /** Newest first. [issuedAt] is the signed date of the pack: nothing can have become known after it. */
    fun parse(field: JsonElement?, issuedAt: Long): List<HackedCompany> {
        val seen = HashSet<String>()
        return (field as? JsonArray).orEmpty().asSequence().take(5 * MAX).mapNotNull { e -> runCatching { entry(e, issuedAt) }.getOrNull() }
            .filter { seen.add(it.id) }.sortedWith(compareByDescending<HackedCompany> { it.known }.thenBy { it.id }).take(MAX).toList()
    }

    private fun entry(e: JsonElement, issuedAt: Long): HackedCompany {
        val o = e as JsonObject
        val domains = strings(o["domains"]).distinct()
        require(domains.size in 1..20 && domains.all(DOMAIN::matches)) { "domains" }
        val date = text(o["date"], 10); val known = LocalDate.parse(text(o["known"], 10))
        if (date.length == 7) YearMonth.parse(date) else LocalDate.parse(date)
        val at = known.atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli()
        // A date that lies ahead could never be answered: no password can have been changed after it.
        require(known.year >= 1990 && at <= issuedAt + DAY) { "known" }
        val exposed = strings(o["exposed"]).mapTo(LinkedHashSet()) { c -> Exposed.entries.firstOrNull { it.code == c } ?: Exposed.OTHER }
        require(exposed.isNotEmpty()) { "exposed" }
        val source = o["source"] as JsonObject; val url = text(source["url"], 500)
        require(url.startsWith("https://") && url.none { it.isWhitespace() }) { "source" }
        return HackedCompany(text(o["id"], 80).also { require(ID.matches(it)) }, text(o["name"], 120), domains, date, at,
            Exposed.entries.filterTo(LinkedHashSet()) { it in exposed }, text(o["summary"], 1_000),
            strings(o["steps"]).take(10).onEach { require(it.length <= 500 && clean(it)) }, text(source["label"], 120), url,
            // Anything but a plain "false" keeps the name out of notifications.
            o["sensitive"]?.let { (it as? JsonPrimitive)?.booleanOrNull != false } ?: false)
    }

    private fun text(e: JsonElement?, max: Int): String {
        val p = e as JsonPrimitive
        require(p.isString && p.content.isNotBlank() && p.content.length <= max && clean(p.content)) { "text" }
        return p.content
    }
    private fun strings(e: JsonElement?): List<String> = (e as? JsonArray).orEmpty().map { val p = it as JsonPrimitive; require(p.isString) { "text" }; p.content }
    private fun clean(s: String) = s.none { it.isISOControl() || it in '\u200B'..'\u200F' || it in '\u202A'..'\u202E' || it in '\u2066'..'\u2069' }
}
