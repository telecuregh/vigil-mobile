package app.vigil.security.ml

import app.vigil.security.core.Severity
import app.vigil.security.proof.Tactics

/**
 * Signs that say little alone and a lot together. A bank does write that a card is blocked, a shop does write "today only", and
 * friends do write "call me". A message that sounds like the scams Vigil learned from, tells a story, wants something done
 * and also hurries, hides who it is or comes from a stranger is what scams are made of. The kinds have to be independent of each
 * other: three hurried words are one sign. The same signs are shown on the proof page (see [Tactics]).
 */
internal object Together {
    const val ID = "together"
    private const val SOUNDS = 0.93f
    /** A record of something the person did, a real one-time code, or advice about scams. */
    private val NOTICE = Regex("""(?i)\b(?:avl|avbl|available|avail\.?|closing) ?\.? ?bal|\bbal(?:ance)? is\b|\b(?:is |was |has been )?(?:debited|credited) (?:from|to|with|by|for|against)\b|\botp\b|one[- ]time (?:pass|pin|code)|\bif (?:this was )?not (?:done |initiated |requested )?(?:by )?you\b|if un-?authori[sz]ed|did you (?:try|use|make|request)|did not (?:ask|request|make)|out for delivery|is delivered|has been delivered|will never|would never|never (?:ask|call|share|initiate)|do(?: not|n'?t) (?:share|click|respond|disclose)|toll[- ]free|t&cs?\b|terms (?:and conditions )?apply|reply stop|text stop|opt[- ]?out|\bstop to\b|thank you for|thanks for""")
    /** An offer from a phone company or a shop to the customers it has. */
    private val OFFER = Regex("""(?i)\brecharge\b|\bdata (?:pack|bundle|plan)|\bbundles?\b|\bvouchers? (?:code|for)|\bpercent off|\d ?% off|\buse code\b""")

    /** [stranger]: from a phone number that is not saved. [around]: something else that was suspicious happened in the last hours. */
    fun proof(text: String, read: Float?, urls: List<UrlVerdict>, weak: List<Proof>, stranger: Boolean, around: Boolean): Proof? {
        if (read == null || read < SOUNDS || text.length > 1_200 || NOTICE.containsMatchIn(text) || OFFER.containsMatchIn(text)) return null
        val signs = Tactics.signs(text)
        if (signs.none(Tactics::asks) || (Tactics.WRONG !in signs && Tactics.PROMISE !in signs && Tactics.HIDDEN !in signs)) return null
        val strange = urls.filter { it.reputationTier == "UNKNOWN" && !UrlAnalyzer.isPrivateHost(it.host) }
        // A message whose only link is a site Vigil knows leads to no scammer.
        if (urls.isNotEmpty() && strange.isEmpty()) return null
        val brand = BrandList.claimed(text)
        val more = listOf(
            Tactics.LITTLE_TIME in signs, Tactics.NAMELESS in signs, Tactics.SECRET in signs, Tactics.ODD in signs,
            signs.count(Tactics::asks) >= 2, Tactics.WRONG in signs && Tactics.PROMISE in signs,
            strange.isNotEmpty(), strange.any { it.severity >= Severity.MEDIUM },
            brand != null && (strange.any { !brand.owns(it.host) } || stranger),
            MAILBOX.containsMatchIn(text), stranger, around, weak.isNotEmpty(), read >= 0.975f,
        ).count { it }
        return if (more >= 2) Proof(ID, TEXT, true) else if (more == 1) Proof(ID, TEXT, false) else null
    }
    private val MAILBOX = Regex("""(?i)[\w.+-]+@(?:gmail|yahoo|hotmail|outlook|live|aol|proton|protonmail|mail|gmx|yandex|qq|163)\.[a-z.]{2,6}\b""")
    const val TEXT = "Several signs that are weak alone point the same way together"
}
