package app.vigil.security.breachlist

import app.vigil.security.autofill.PublicSuffixes
import app.vigil.security.vault.VaultHints
import app.vigil.security.vault.VaultItem
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * What is kept outside the vault so that Vigil can warn while the vault is locked (sealed by VaultHints). For each site a
 * keyed fingerprint and one date. The key is random and only in this file, so the fingerprints mean nothing elsewhere, and
 * there is no name of a site, login or company in here to read: companies the person was told about are fingerprints too.
 */
@Serializable
data class BreachHints(
    val key: String = newKey(),
    val sites: List<Site> = emptyList(),
    /** False until the vault was compared with a list for the first time. */
    val compared: Boolean = false,
    /** Companies the person was told about. */
    val told: Set<String> = emptySet(),
    /** Company and login pairs the person dealt with. */
    val done: Set<String> = emptySet(),
    /**
     * The first version marked only the company, not whether a password had to be changed. These are the companies that
     * already asked for that when the marks were taken over, so an old mark counts for them in full. Null: not taken over yet.
     */
    val before: Set<String>? = null,
) {
    /** [f]: fingerprint of the registrable domain. [t]: how old the oldest password saved for it is, at the least. [p]: false when no password is saved, only a passkey. */
    @Serializable data class Site(val f: String, val t: Long, val p: Boolean = true)

    private fun mac(what: String): String = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(Base64.getDecoder().decode(key), "HmacSHA256"))
        Base64.getEncoder().withoutPadding().encodeToString(doFinal(what.toByteArray(Charsets.UTF_8)))
    }
    private fun siteMark(domain: String) = mac("site:$domain")
    private fun companyMark(id: String) = mac("company:$id")
    private fun pairMark(companyId: String, itemId: String) = mac("pair:$companyId|$itemId")
    /** Said, or hidden, when the password was (or may have been) stolen. Without it only the milder news was. */
    private fun worse(mark: String) = mac("change:$mark")
    private fun covered(marks: Set<String>, mark: String, companyId: String, change: Boolean) =
        if (!change) mark in marks else worse(mark) in marks || (mark in marks && companyMark(companyId) in before.orEmpty())
    private fun marks(mark: String, change: Boolean) = if (change) listOf(mark, worse(mark)) else listOf(mark)

    /** A company listed at first without passwords and later with them is news again: a mark for the milder verdict does not cover "change this password". */
    fun wasTold(h: Hit) = told.isNotEmpty() && covered(told, companyMark(h.company.id), h.company.id, h.verdict <= Verdict.ASK)
    fun withTold(hits: List<Hit>) = copy(told = told + hits.flatMap { marks(companyMark(it.company.id), it.verdict <= Verdict.ASK) })
    fun isDone(company: HackedCompany, item: VaultItem, verdict: Verdict) = done.isNotEmpty() && covered(done, pairMark(company.id, item.id), company.id, verdict <= Verdict.ASK)
    fun withDone(a: Affected) = copy(done = done + a.hits.flatMap { marks(pairMark(it.company.id, a.item.id), it.verdict <= Verdict.ASK) })

    /** Takes over marks of the first version, once, against the list this phone has now: the one they were made with. */
    fun takenOver(list: List<HackedCompany>): BreachHints = when {
        before != null || (told.isNotEmpty() || done.isNotEmpty()) && list.isEmpty() -> this
        told.isEmpty() && done.isEmpty() -> copy(before = emptySet())
        else -> copy(before = list.filter { it.signInStolen }.mapTo(HashSet()) { companyMark(it.id) })
    }

    /** The same file with the sites of the vault as it is now. Decoys must already be gone. */
    fun withVault(items: List<VaultItem>, suffixes: PublicSuffixes?): BreachHints {
        val now = items.mapNotNull { i -> BreachMatch.site(i, suffixes)?.let { it to i } }.groupBy({ it.first }, { it.second }).map { (site, logins) ->
            val withPassword = logins.filter(BreachMatch::hasPassword)
            if (withPassword.isNotEmpty()) Site(siteMark(site), withPassword.minOf(BreachMatch::passwordFrom)) else Site(siteMark(site), logins.minOf { it.created }, p = false)
        }.sortedBy { it.f }
        return copy(sites = now)
    }

    /**
     * Companies with an account here from before they were hacked, as far as the hints can tell. A login whose real age is
     * unknown ([Verdict.ASK]) is not among them: that is a question for the screen, not an alarm.
     */
    fun affectedBy(list: List<HackedCompany>): List<Hit> {
        if (sites.isEmpty()) return emptyList()
        val bySite = sites.associateBy { it.f }
        return list.mapNotNull { c ->
            val found = c.domains.mapNotNull { bySite[siteMark(it)] }.filter { it.t < c.known }
            when {
                found.isEmpty() -> null
                found.none { it.p } -> Hit(c, Verdict.NO_PASSWORD)
                c.signInStolen -> Hit(c, Verdict.CHANGE)
                else -> Hit(c, Verdict.WATCH)
            }
        }
    }

    fun encode(): ByteArray = json.encodeToString(this).toByteArray(Charsets.UTF_8)

    companion object {
        private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
        private fun newKey() = Base64.getEncoder().encodeToString(ByteArray(32).also { SecureRandom().nextBytes(it) })
        /** Null for anything that is not such a file. Then a new one is started, which leads to one summary at most, never to every old notice again. */
        fun decode(bytes: ByteArray?): BreachHints? = bytes?.let { b -> runCatching { json.decodeFromString<BreachHints>(b.toString(Charsets.UTF_8)).also { require(Base64.getDecoder().decode(it.key).size == 32) } }.getOrNull() }
    }
}

/** The phone's secure storage does not answer at this moment. What is saved there may be fine, so nothing may be written over it. */
class StorageAway : Exception("secure storage not available")

object BreachStore {
    /**
     * The saved hints, or null when there really are none (no file, or one that can never be read again) and a new file may
     * be started. Throws [StorageAway] when the file may be fine but cannot be opened now: then this turn is skipped.
     */
    internal fun load(look: VaultHints.Look): BreachHints? = when (look) {
        is VaultHints.Look.Found -> BreachHints.decode(look.bytes)
        VaultHints.Look.NotNow -> throw StorageAway()
        else -> null
    }
}

/** What to say, and what to remember once it was said. */
data class Notice(val title: String, val text: String, val urgent: Boolean, val hints: BreachHints)

object BreachNotices {
    /** On the lock screen, in place of the notice. */
    const val PUBLIC_TITLE = "ShieldLark has a security notice"
    const val PUBLIC_TEXT = "Unlock your phone to read it."

    /**
     * One notice for everything that is new, or null. Each company is told once, and once more if
     * it turns out later that passwords were stolen too. The
     * first comparison of a vault speaks of old hacks and never names one; several at once are never a row of notices.
     */
    fun next(hints: BreachHints, list: List<HackedCompany>): Notice? {
        if (list.isEmpty() || hints.sites.isEmpty()) return null
        val new = hints.affectedBy(list).filterNot(hints::wasTold)
        val after = hints.withTold(new).copy(compared = true)
        if (new.isEmpty()) return null
        val change = new.count { it.verdict == Verdict.CHANGE }
        val only = new.singleOrNull()?.takeIf { hints.compared }
        return when {
            only == null -> Notice(if (new.size == 1) "A company you have an account with was hacked" else "${new.size} companies you have accounts with were hacked",
                (if (change == 0) "No password change is needed right now." else if (change == 1) "One password should be changed." else "$change passwords should be changed.") + " Unlock your vault to see which.", change > 0, after)
            only.company.sensitive -> Notice("A company you have an account with was hacked", "Unlock your vault to see which one and what to do.", change > 0, after)
            else -> Notice("${only.company.name} was hacked", when (only.verdict) {
                Verdict.NO_PASSWORD -> "You have an account there without a saved password. Watch for scam messages that mention it."
                Verdict.WATCH -> "You have an account there. Passwords are not listed as stolen. Watch for scam messages that mention it."
                else -> "You have an account there. Change this password."
            }, change > 0, after)
        }
    }
}
