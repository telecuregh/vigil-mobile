package app.vigil.security.ml

import java.util.Locale

/** A short status update needs two related facts. This only discounts wording,
 * never sender, link, attachment or other evidence. Don't infer that the sender is genuine. */
internal object InformationalMail {
    private fun pair(topic: String, context: String) = Regex("\\b(?:$topic)\\b") to Regex("\\b(?:$context)\\b")
    private val notices = listOf(
        pair("payment|invoice|receipt|paid in full|payment confirmation",
            "paid in full|payment received|received (?:a |your |the )?payment|processed successfully|payment (?:has been |was )?(?:received|successful|processed)"),
        pair("subscription|membership|plan|renewal|licen[cs]e",
            "renews on|renewal date|usual statement|automatically renews|from (?:your |the )?settings"),
        pair("order|purchase|subscription|plan",
            "received your order|thank you for your purchase|(?:plan|subscription) is (?:now )?active"),
        pair("maintenance|upgrading|systems? upgrade|service interruption|it team|downtime",
            "unavailable|unaffected|not affected|stay signed in|save your work|no (?:further )?action"),
        pair("security awareness|security (?:course|training)|phishing awareness|compliance training",
            "never share|report (?:anything|suspicious)|internal process|security team|help desk|training (?:opens|starts)|course (?:takes|covers)|spotting (?:phishing|suspicious)"),
        pair("passwords?|account security", "characters|next time you sign in|your own device|never ask"),
        pair("welcome (?:aboard|to)|joining|new (?:role|job)|onboarding|first day",
            "orientation|reception|first[ -]day schedule|meet you|your manager|please arrive|ready (?:for you|when you arrive)"),
        pair("project|materials|shared folder|documents",
            "edit (?:access|rights|permissions) (?:are |is )?(?:limited|restricted|enabled) for|read.only (?:access|permissions)"),
        pair("project|proposal|draft|report", "focus on (?:section|chapter|page)s?|more time.{0,32}adjust (?:our |the )?(?:plan|schedule)|(?:nothing|no issues?) blocks? (?:the )?release"),
        pair("training|seminar|workshop", "(?:slides|recording|materials) (?:are |is )?(?:now )?available internally"),
        pair("meeting|schedule|timeline|find [0-9]{1,2} minutes|meet (?:this|next)",
            "flexible between|works for me|available between|suits (?:you|me)")
    )
    private val payment = Regex("""\b(?:payment|invoice|order|purchase|paid in full|receipt)\b""")
    private val record = Regex("""\b(?:for your records|billing|your statement|your account|no (?:further )?action|balance is (?:now )?zero|receipt|from your settings|usual statement)\b""")
    private val blocked = Regex("""\b(?:urgent\w*|download|execute|run the|access here|follow (?:this|the) link|respond now|act now|unlock|release funds|renew now|update your|reconfirm|reactivate|keep access|payment due|amount due|due today|confidential|private key|secret|cash|momo|mobile money|immediately|asap|overdue|unpaid|suspend\w*|lock\w*|expire\w*|unexpected|unrecognised|unrecognized|unauthori[sz]ed|dispute|reverse|refund|claim|prize|call|dial|ring|contact|support line|whatsapp|telegram|sms|text me|reply with|reply to|respond with|send|provide|enter|confirm|verify|validate|authenticate|approve|authori[sz]e|submit|complete (?:this|your)|fill|upload|forward|share|give|tell|pass|reveal|paste|scan|click|tap|open|visit|install|enable|reset|change your password|log ?in|sign ?in|otp|codes?|pin|passcode|credentials?|cvv|card|routing|iban|bank|wallet|deposit|pay|wire|transfer|fee|fees|crypto\w*|bitcoin|gift cards?|overpayment|new details|new account|payment instructions|remit|to cancel|cancel now|cancel here|avoid|final notice|security alert|suspicious activity)\b|@|(?:\d[\s.()\-]*){7}""")
    // Exclude only the particular non-request, never the rest of the sentence.
    private val harmless = Regex("""\b(?:if you (?:wish|want|would like) to cancel,? (?:do so |please do so )?before (?:the |your )?renewal date|available in your account for download|never share your password|next time you sign in|no (?:further )?action (?:is )?(?:required|needed))\b""")
    private val riskyPath = Regex("""(?i)[?@#%\\]|(?:login|signin|sign-in|verify|secure|checkout|auth|payment|password|reset|confirm|cancel|redirect|download|claim|wallet|\.zip|\.exe|\.apk)""")
    // An invitation to suggest a time is not a request for sensitive information.
    private val scheduling = Regex("""\b(?:tell me|let me know) (?:what (?:time )?suits you|when you are free)(?: and i(?: will|'ll) send (?:a |an |the )?(?:calendar )?invite)?\b""")
    private val optionalNumber = Regex("""\bcall me (?:on |at )?\+?\d[\d ().-]{7,24}\d if (?:that|it) is (?:easier|more convenient)\b""")
    private val workplace = Regex("""\b(?:orientation|welcome aboard|first.day|team meeting|maintenance|it team|seminar|workshop|training)\b""")
    private val financial = Regex("""[$£€]|\b(?:payment|charges?|paid|invoice|deposit|orders?|refund|purchase|subscription|renewal|bill|payroll|bank|account number|balance|financial|support|money|fraud)\b""")
    private val spaces = Regex("""\s+""")
    fun matches(text: String, urls: List<UrlVerdict>, hasAction: Boolean = false): Boolean {
        if (text.length !in 30..600 || urls.size > 1 || '>' in text || '<' in text) return false
        if (text.any { it.category == CharCategory.FORMAT }) return false
        val url = urls.singleOrNull()
        if (url != null && (!url.safe || url.finalUrl != url.url || riskyPath.containsMatchIn(url.url) ||
                    url.host in UrlFeaturizer.SHORTENERS)) return false
        val body = (if (url == null) text else text.replace(url.url, " ")).lowercase(Locale.ROOT).replace(spaces, " ")
        val optional = url == null && workplace.containsMatchIn(body) && !financial.containsMatchIn(body) &&
            optionalNumber.findAll(body).take(2).count() == 1
        if (hasAction && !optional) return false
        val prose = if (optional) optionalNumber.replace(body, " ") else body
        if (optional && Signs.Kind.WANT in Signs.read(prose, emptyList())) return false
        val remaining = prose.replace(harmless, " ").replace(scheduling, " ")
        if ("://" in body || blocked.containsMatchIn(remaining) || ScamJudge.neverAsked(remaining)) return false
        if (payment.containsMatchIn(body) && !record.containsMatchIn(body)) return false
        return notices.any { (topic, context) -> topic.containsMatchIn(body) && context.containsMatchIn(body) }
    }
}
