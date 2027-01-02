package app.vigil.security.ml

/** Recognize publication metadata only after the scanner has checked all links
 * and the sender. A footer is never sufficient evidence by itself. */
internal object PublicationMail {
    private val delivery = Regex("""(?i)\b(?:(?:the |your )?e-?mail address for (?:this|your) subscription is|(?:this|the) (?:newsletter|e-?mail) (?:was|is) sent to|you (?:are receiving|received) this (?:newsletter|e-?mail) (?:at|because you subscribed with))\s+[\w.+-]{1,80}@[\w.-]{1,120}""")
    private val editorial = Regex("""(?i)\b(?:newsletters?|weekly digest|daily digest|news bulletin|this (?:issue|edition)|in this issue|mailing list)\b""")
    private val preferences = Regex("""(?i)\b(?:manage (?:my|your) subscriptions?|subscription preferences|advertis(?:e|ing)|privacy policy|editorial|newsletters? faq|archives?|previous issues?)\b""")
    private val unsubscribe = Regex("""(?i)\bunsubscribe\b""")
    private val sensitive = Regex("""(?i)\b(?:verify|validation|confirm|authenticate|credentials?|sign[ -]?in|log[ -]?in|passwords?|passcode|pin|otp|security code|bank|account|billing|wallet|invoice|send money|pay|payment|charge[ds]?|refund|wire|deposit|transfer|debit|credit card|prize|winner|won|claim|gift card|crypto\w*|bitcoin|cash|guaranteed|urgent\w*|immediately|suspended|avoid|act now|reply|respond|contact|call|whatsapp|telegram|scan|qr|attached|attachment|install|download|open|click|tap|provide|forward|enter your|share your|send (?:me|us|your))\b""")

    // A scheme added by the URL parser isn't a redirect. Preserve every other
    // change, including query, destination path and nested destinations.
    internal fun direct(link: UrlVerdict): Boolean {
        if (!link.safe || link.host in UrlFeaturizer.SHORTENERS || UrlAnalyzer.isPrivateHost(link.host)) return false
        if (link.finalUrl == link.url) return true
        if ("://" in link.url) return false
        // Hostnames are case-insensitive. Keep path and query comparisons exact.
        val name = link.url.substringBefore('/').substringBefore('?').substringBefore('#')
        if (name.isEmpty() || !name.equals(link.host, ignoreCase = true)) return false
        return link.finalUrl == "http://${link.host}${link.url.drop(name.length)}"
    }

    fun matches(text: String, urls: List<UrlVerdict>, proofs: List<Proof>): Boolean {
        if (text.length !in 250..5000 || urls.size > 8 || proofs.none { it.id == ScamAnalyzer.WORDING } ||
            proofs.any { it.id != ScamAnalyzer.WORDING && it.id != "sign-want" }) return false
        val tail = text.takeLast(1000)
        if (!unsubscribe.containsMatchIn(tail) || !preferences.containsMatchIn(tail) ||
            !editorial.containsMatchIn(text) || !delivery.containsMatchIn(tail)) return false
        if (urls.any { !direct(it) }) return false
        // An address shown as a subscription record does not ask for a reply.
        val rest = delivery.replace(text, " ")
        return !sensitive.containsMatchIn(rest) && !ScamJudge.neverAsked(rest) &&
            Signs.read(rest, urls).isEmpty()
    }
}
