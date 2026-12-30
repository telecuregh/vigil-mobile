package app.vigil.security.breachlist

import app.vigil.security.autofill.PublicSuffixes
import app.vigil.security.autofill.SiteHosts
import app.vigil.security.vault.ItemType
import app.vigil.security.vault.VaultItem
import app.vigil.security.vault.VaultVersions

/** What one hacked company means for one saved login. The order is the order on the screen. */
enum class Verdict {
    /** Something to sign in with was stolen, and the saved password is from before that became known. */
    CHANGE,
    /** The same, but Vigil only knows when the login came into the vault, which was later. How old the password really is, only the person knows. */
    ASK,
    /** The login is from before, but nothing to sign in with is listed as stolen. */
    WATCH,
    /** A passkey, or a login without a password. A stolen list cannot be used to sign in with a passkey. */
    NO_PASSWORD,
}

data class Hit(val company: HackedCompany, val verdict: Verdict)

/** One saved login and every hacked company it has to do with, the most pressing first. [samePassword]: other logins that use the very same password. */
data class Affected(val item: VaultItem, val hits: List<Hit>, val samePassword: List<VaultItem>) {
    val first get() = hits.first()
}

/** [noWebsite]: logins that could not be compared, because no website is saved in them. [compared]: those that were. */
data class MatchResult(val affected: List<Affected>, val compared: Int, val noWebsite: Int)

/** Compares saved logins with the list. Whole registrable domains only: "login.adobe.com" is adobe.com, "adobe-help.com" is not. */
object BreachMatch {
    private const val HOUR = 3_600_000L

    /** The one name a login is compared by, or null: no website, an address in the home network, or a place many people share ("github.io"). */
    fun site(item: VaultItem, suffixes: PublicSuffixes?): String? {
        val host = SiteHosts.hostOf(when (item.type) { ItemType.LOGIN -> item.fields["url"]; ItemType.PASSKEY -> item.fields["rpId"]; else -> null }) ?: return null
        return suffixes?.registrable(host)
    }

    fun hasPassword(item: VaultItem) = item.type == ItemType.LOGIN && !item.fields["password"].isNullOrBlank()

    /** The latest moment the password can be from. When the vault never saw it change, that is when the login was saved here. */
    fun passwordFrom(item: VaultItem): Long = item.fields["pw_changed"]?.toLongOrNull()?.takeIf { it > 0 } ?: item.created

    /**
     * Whether [passwordFrom] is when the password was really made, not just when it was typed or imported into the vault.
     * The vault stamps a new login with the moment it is saved, so a stamp close to that moment says nothing, unless the
     * item's own record of edits says the password was replaced.
     */
    fun ageKnown(item: VaultItem): Boolean {
        val at = item.fields["pw_changed"]?.toLongOrNull() ?: return false
        return at > 0 && (kotlin.math.abs(at - item.created) > HOUR || item.version?.cells?.containsKey(VaultVersions.FIELD + "password") == true)
    }

    fun verdict(item: VaultItem, company: HackedCompany): Verdict? = when {
        !hasPassword(item) -> if (item.created < company.known) Verdict.NO_PASSWORD else null
        company.signInStolen -> when {
            passwordFrom(item) < company.known -> Verdict.CHANGE
            ageKnown(item) -> null
            else -> Verdict.ASK
        }
        minOf(item.created, passwordFrom(item)) < company.known -> Verdict.WATCH
        else -> null
    }

    /** [done] says whether the person already dealt with this company, at this verdict, for this login. */
    fun match(items: List<VaultItem>, list: List<HackedCompany>, suffixes: PublicSuffixes?, done: (HackedCompany, VaultItem, Verdict) -> Boolean = { _, _, _ -> false }): MatchResult {
        val bySite = HashMap<String, MutableList<HackedCompany>>()
        for (c in list) for (d in c.domains) bySite.getOrPut(d) { ArrayList() } += c
        val logins = items.filter { !it.decoy && (it.type == ItemType.LOGIN || it.type == ItemType.PASSKEY) }
        val byPassword = logins.filter(::hasPassword).groupBy { it.fields["password"] }
        var compared = 0; var blind = 0
        val out = ArrayList<Affected>()
        for (item in logins) {
            val site = site(item, suffixes)
            if (site == null) { if (item.type == ItemType.LOGIN) blind++; continue }
            compared++
            val hits = bySite[site].orEmpty().mapNotNull { c -> verdict(item, c)?.takeUnless { done(c, item, it) }?.let { Hit(c, it) } }
                .sortedWith(compareBy<Hit> { it.verdict }.thenByDescending { it.company.known })
            if (hits.isEmpty()) continue
            val stolen = hits.any { it.verdict <= Verdict.ASK && Exposed.PASSWORDS in it.company.exposed }
            out += Affected(item, hits, if (stolen) byPassword[item.fields["password"]].orEmpty().filter { it.id != item.id } else emptyList())
        }
        out.sortWith(compareBy<Affected> { it.first.verdict }.thenByDescending { it.first.company.known }.thenBy { it.item.title })
        return MatchResult(out, compared, blind)
    }

    /** What to do, most important first. Every step is something the person does; Vigil changes nothing on any site. */
    fun steps(a: Affected): List<String> {
        val exposed = a.hits.flatMapTo(HashSet()) { it.company.exposed }; val verdict = a.first.verdict
        return buildList {
            if (verdict <= Verdict.ASK) {
                add("Open the site yourself, never from a link in a message, and change the password to a new one you use nowhere else.")
                if (a.samePassword.isNotEmpty()) add("Change the password on the other logins that use the same one too, each to a different password.")
                if (Exposed.TOKENS in exposed) add("In the account's security settings, sign out of all devices.")
            }
            addAll(a.hits.flatMap { it.company.steps }.distinct())
            if (verdict == Verdict.NO_PASSWORD) add("No password is saved in this entry. If the account also has a password, change it.")
            else add("Turn on two-step sign-in or a passkey, if the site offers it.")
            if (Exposed.PAYMENT in exposed) add("Look through your card and bank statements. If your card number was stolen, ask your bank for a new card.")
            if (Exposed.IDS in exposed) add("Consider a credit freeze. In the US it is free at Equifax, Experian and TransUnion.")
            add("Expect scam messages and calls that mention this hack. Do not use the links or numbers in them.")
        }
    }
}
