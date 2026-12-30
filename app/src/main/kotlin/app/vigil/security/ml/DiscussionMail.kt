package app.vigil.security.ml

/** A list-management URL in a discussion footer isn't necessarily a request
 * to open a page. The ordinary sender, destination and request checks run first. */
internal object DiscussionMail {
    private val admin = Regex("""(?i)https?://[a-z0-9.-]+/(?:mailman|lists)/listinfo/[a-z0-9_+.-]{1,64}/?""")
    private val footer = Regex("""(?i)\b(?:mailing list|list information|list info|list archive|list maintainer|subscription information|unsubscribe)\b|\(un\)subscription""")
    private val reply = Regex("""(?i)^\s*(?:re|aw):\s|\b(?:wrote|writes|said):\s|(?:^|\s)>\s*\w""")
    private val demand = Regex("""(?i)\b(?:urgent\w*|immediately|deadline|suspend\w*|refund|charge|billing|payment|pay|cash|prize|reward|funds?|invest\w*|profits?|invoice|balance|bank|card|wire|transfer|account|login|log in|sign in|password|code|pin|otp|credentials?|identity|security alert|verify|confirm|upload|install|download|attached|attachment|click|tap|follow the link|respond|reply (?:to|with)|contact|call|whatsapp|telegram|send (?:your|me|us)|private|confidential)\b|[$£€]|(?:\d[ ().-]*){8}""")

    fun matches(text: String, urls: List<UrlVerdict>, proofs: List<Proof>): Boolean {
        if (text.length !in 80..4000 || proofs.none { it.id == ScamAnalyzer.WORDING } ||
            proofs.any { it.id != ScamAnalyzer.WORDING && it.id != "sign-want" }) return false
        val link = urls.singleOrNull() ?: return false
        if (!link.safe || link.finalUrl != link.url || !admin.matches(link.url) ||
            link.host in UrlFeaturizer.SHORTENERS || UrlAnalyzer.isPrivateHost(link.host)) return false
        val tail = text.takeLast(360)
        if (!tail.contains(link.url) || !footer.containsMatchIn(tail) || !reply.containsMatchIn(text)) return false
        val prose = text.replace(link.url, " ")
        if ("://" in prose || demand.containsMatchIn(prose) || ScamJudge.neverAsked(prose)) return false
        return Signs.read(prose, emptyList()).isEmpty()
    }
}
