package app.vigil.security.ml

/** A list-management URL in a discussion footer isn't necessarily a request
 * to open a page. The ordinary sender, destination and request checks run first. */
internal object DiscussionMail {
    private val admin = Regex("""(?i)https?://[a-z0-9.-]+/(?:mailman|lists)/listinfo/[a-z0-9_+.-]{1,64}/?""")
    private val footer = Regex("""(?i)\b(?:mailing list|list information|list info|list archive|list maintainer|subscription information|unsubscribe)\b|\(un\)subscription""")
    private val reply = Regex("""(?i)^\s*(?:re|aw):\s|\b(?:wrote|writes|said):\s|(?:^|\s)>\s*\w""")
    private val technical = Regex("""(?i)\b(?:source code|code (?:snippet|sample|fragment|base|review|could|should)|(?:wireless|network|graphics|video|sound|pci|ethernet|expansion) cards?)\b""")
    private val subject = Regex("""(?i)\b(?:kernel|programming|compil\w+|hardware|software|drivers?|linux|versions?|server|debugging|patch|build|source code|wireless card)\b""")
    private val request = Regex("""(?i)\b(?:send|share|enter|forward|confirm|read|give|provide|reveal|paste|buy|purchase|pay)\b.{0,42}\b(?:codes?|cards?|digits?|numbers?|details)\b|\b(?:gift|payment|prepaid|credit|debit|validation|verification|login|one.time)\b""")
    private val reference = Regex("""(?i)\b(?:list archives?|mailing list|list maintainer|list administrator|list information)\b""")
    private val date = Regex("""\b(?:19|20)\d\d[-.](?:0[1-9]|1[0-2])[-.](?:0[1-9]|[12]\d|3[01])\b""")
    private val demand = Regex("""(?i)\b(?:urgent\w*|immediately|deadline|suspend\w*|refund|charge|billing|payment|pay|cash|prize|reward|funds?|invest\w*|profits?|invoice|balance|bank|card|wire|transfer|account|login|log in|sign in|password|code|pin|otp|credentials?|identity|security alert|verify|confirm|upload|install|download|attached|attachment|click|tap|follow the link|respond|reply (?:to|with)|contact|call|whatsapp|telegram|send (?:your|me|us)|private|confidential)\b|[$£€]|(?:\d[ ().-]*){8}""")

    fun matches(text: String, urls: List<UrlVerdict>, proofs: List<Proof>): Boolean {
        if (text.length !in 80..4000 || proofs.none { it.id == ScamAnalyzer.WORDING } ||
            proofs.any { it.id != ScamAnalyzer.WORDING && it.id != "sign-want" }) return false
        if (urls.size !in 1..5 || urls.any { !PublicationMail.direct(it) }) return false
        val link = urls.firstOrNull { admin.matches(it.url) } ?: return false
        val tail = text.takeLast(360)
        if (!tail.contains(link.url) || !reply.containsMatchIn(text)) return false
        if (!footer.containsMatchIn(tail) && !reference.containsMatchIn(text)) return false
        if (request.containsMatchIn(text) || ScamJudge.neverAsked(text)) return false
        val technicalTopic = subject.containsMatchIn(text) || technical.containsMatchIn(text)
        if (urls.size > 1 && !technicalTopic) return false
        // Keep the destinations visible to the action checks. Only ignore URL
        // tokens when testing whether the prose contains a sensitive request.
        if (Signs.read(text, urls).isNotEmpty()) return false
        var prose = text
        for (url in urls) prose = prose.replace(url.url, " ")
        if (technicalTopic) prose = technical.replace(date.replace(prose, " "), " ")
        return "://" !in prose && !demand.containsMatchIn(prose)
    }
}
