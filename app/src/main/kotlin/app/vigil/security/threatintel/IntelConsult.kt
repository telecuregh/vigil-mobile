package app.vigil.security.threatintel

/**
 * What a threat-list match does to each checker's own verdict. One rule runs through all of it: a match can add
 * evidence and raise a verdict; it can never lower one, and only PROOF (the signed list, high confidence) may change a
 * verdict enough to alert alone.
 */
object IntelConsult {

    private fun qualifier(band: IntelBand): String = when (band) {
        IntelBand.PROOF -> ""
        IntelBand.SUPPORT -> " (medium confidence)"
        else -> " (low confidence, a hint only)"
    }

    private fun described(f: IntelFinding): String = if (f.why.isBlank()) "" else ". Reported as: ${f.why.trimEnd('.')}"

    // ---------------- Links ----------------

    /** [score] is the link checker's 0-1 risk after the change; [first] says the reason belongs at the top of the list. */
    data class LinkEffect(val score: Float, val reason: String, val first: Boolean)

    /**
     * The link checker's thresholds are: 0.3 low, 0.5 suspicious, 0.75 high risk (alerts), 0.9 critical.
     *  - PROOF: at least high risk; critical from a fused score of 90.
     *  - SUPPORT: suspicious when nothing else was found; one step more (never above 0.89) when the checker had
     *    already found the link suspicious on its own, because two independent findings agree.
     *  - HINT: shown, and the verdict is at least "low", which is still a safe verdict.
     *  - A site the person marked as trusted keeps its verdict; the listing is only mentioned.
     */
    fun link(f: IntelFinding, score: Float, userTrusted: Boolean, exactLink: Boolean): LinkEffect {
        val subject = if (exactLink) "This exact link" else "This site"
        val text = "$subject is ${f.listedBy()}${qualifier(f.band)}${described(f)}"
        if (userTrusted) return LinkEffect(score, "$text. You marked this site as trusted, so ShieldLark did not change its verdict", false)
        return when (f.band) {
            IntelBand.PROOF -> LinkEffect(maxOf(score, if (f.score >= 90) 0.92f else 0.8f), text, true)
            IntelBand.SUPPORT -> LinkEffect(if (score >= 0.5f) maxOf(score, minOf(score + 0.2f, 0.89f)) else 0.5f, text, false)
            IntelBand.HINT -> LinkEffect(maxOf(score, 0.3f), text, false)
            IntelBand.NONE -> LinkEffect(score, text, false)
        }
    }

    // ---------------- Files ----------------

    /** The finding text for a file whose SHA-256 is listed. The scanner maps the band to its own levels. */
    fun fileText(f: IntelFinding): String = when (f.band) {
        IntelBand.PROOF -> "Known malicious file, ${f.listedBy()}${described(f)}. Don't open it."
        IntelBand.SUPPORT -> "This exact file is ${f.listedBy()}${qualifier(f.band)}${described(f)}. Only open it if you were expecting it."
        else -> "This exact file is ${f.listedBy()}${qualifier(f.band)}${described(f)}."
    }

    // ---------------- DNS Guard ----------------

    /** DNS Guard refuses a name only on proof. Anything weaker would break sites on a guess. */
    fun blocksDns(f: IntelFinding?): Boolean = f != null && f.band == IntelBand.PROOF

    // ---------------- Phone numbers ----------------

    /** [risk] is added to the number checker's running total; [proof] lifts its 0.49 cap for unproven numbers. */
    data class PhoneEffect(val risk: Float, val proof: Boolean, val reason: String)

    /**
     * The number checker alerts from 0.3 ("suspicious") and treats 0.55 as high risk.
     *  - PROOF: 0.6 and counts as proof, so a listed scam number is high risk by itself.
     *  - SUPPORT: 0.25, just under the alert line, so it only alerts together with another sign.
     *  - HINT: 0.12, a note.
     */
    fun phone(f: IntelFinding): PhoneEffect {
        val text = "${f.listedText()}${qualifier(f.band)}${described(f)}"
        return when (f.band) {
            IntelBand.PROOF -> PhoneEffect(0.6f, true, text)
            IntelBand.SUPPORT -> PhoneEffect(0.25f, false, text)
            IntelBand.HINT -> PhoneEffect(0.12f, false, text)
            IntelBand.NONE -> PhoneEffect(0f, false, text)
        }
    }

    // ---------------- Lookup box ----------------

    /** The headline for a manual lookup. */
    fun headline(band: IntelBand, kind: IntelKind): String = when {
        kind == IntelKind.VULNERABILITY && band != IntelBand.NONE -> "Being used in attacks"
        band == IntelBand.PROOF -> "Known threat"
        band == IntelBand.SUPPORT -> "Likely threat"
        band == IntelBand.HINT -> "Weak signal"
        else -> "Not listed"
    }

    /** What the person should do, in one or two sentences. */
    fun advice(band: IntelBand, kind: IntelKind): String = when {
        kind == IntelKind.VULNERABILITY && band != IntelBand.NONE ->
            "Attackers are using this flaw. Install the latest update for the product it affects."
        band == IntelBand.PROOF -> when (kind) {
            IntelKind.PHONE -> "Don't answer or call back, and don't share codes or money with this number."
            IntelKind.FILE_HASH, IntelKind.APK_HASH -> "Don't open or install this file. Delete it."
            else -> "Don't open it and don't type anything into it."
        }
        band == IntelBand.SUPPORT -> "More than one sign points to a threat, but it is not proven. Treat it with care."
        band == IntelBand.HINT -> "One weak report only. It is a hint, not proof. Be a little more careful than usual."
        else -> "Nothing ShieldLark has lists this. That is not proof it is safe; ShieldLark's other checks still apply."
    }
}
