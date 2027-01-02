package app.vigil.security.ml

import app.vigil.security.core.Severity

/**
 * One sign is never enough for a warning. Sounding like a scam, naming a bank or being in a hurry happens in honest mail every day; what
 * honest mail does not do is several of these at once. This names the separate kinds of sign in a message, so that a warning can ask
 * for two of them and can say which they were. Three hurried sentences are one kind. Measured on real mail, see docs/RELEASE-2.22.0.md.
 */
internal object Signs {
    enum class Kind(val id: String, val text: String) {
        WANT("sign-want", "Wants you to act: open something, sign in, confirm or call"),
        TROUBLE("sign-story", "Says something is wrong with an account, a mailbox, a delivery or a payment"),
        PRIZE("sign-story", "Promises something you won or can claim"),
        MONEY("sign-story", "Is about money that is to be moved or received"),
        PUSH("sign-push", "Rushes you, or threatens that you will lose something"),
        WHO("sign-who", "Greets you without knowing your name"),
        ROLE("sign-who", "Signs as a department, not as a person or a company you can check"),
        LINK("sign-link", "Its link goes to a site ShieldLark cannot connect with the sender"),
        NAME("sign-name", "Speaks for a company or an agency, and does not send you to its real site or number"),
        CLOAK("sign-cloak", "Hides characters inside its words, so that filters cannot read them"),
    }
    private val TROUBLE = Regex("""(?i)\b(?:account|mailbox|mail ?box|e-?mails?|in-?box|password|storage|quota|card|payment|invoice|parcel|package|delivery|shipment|subscription|membership|profile|online access|access|wallet|messages?|mails?|tax|return|refund|benefits?|domain|session|server)\b[^.!?\n]{0,60}\b(?:suspend\w*|block\w*|lock\w*|restrict\w*|limit(?:ed)?|expir\w*|disabl\w*|deactivat\w*|terminat\w*|clos(?:ed|ure)|on hold|held|fail\w*|undeliver\w*|not (?:been )?deliver\w*|pending|full|exceed\w*|declin\w*|overdue|unusual|unrecogni[sz]ed|unauthori[sz]ed|suspicious|problem|issue|error|outstanding|due to expire|deletion|delet(?:ed|ion)|shut ?down)\b|\b(?:suspend\w*|block(?:ed|ing)|lock(?:ed|ing)|restrict\w*|expir\w*|disabl\w*|deactivat\w*|terminat\w*|fail(?:ed|ure)|undeliver\w*|pending|unusual|unrecogni[sz]ed|unauthori[sz]ed|suspicious|\d+ (?:new |incoming |pending |unread )?(?:mails?|messages?|emails?|documents?|files?))\b[^.!?\n]{0,60}\b(?:account|mailbox|e-?mails?|in-?box|password|storage|card|payment|parcel|package|delivery|messages?|mails?|access|sign-?in|log-?in|activity|transaction|document|files?|quarantine\w*)\b|\b(?:quota|storage)\b[^.!?\n]{0,40}\b(?:reached|low|used|\d+ ?%)|\brunning out of (?:storage|space)\b|\b(?:unauthori[sz]ed|unrecogni[sz]ed|recent|new|suspicious) (?:sign-?in|log-?in|device|charge|payment)\b|\b(?:cancell?ation|termination|closure|deletion) request\b|\binfected|malware|virus(?:es)? (?:detected|found)|trouble with your\b""")
    private val ACT = Regex("""(?i)\b(?:verif\w+|confirm|validat\w+|re-?validat\w+|updat\w+|upgrad\w+|re-?activat\w+|activat\w+|restor\w+|retriev\w+|releas\w+|unlock|recover|keep|retain|review|resolve|log ?in|sign ?in|re-?authenticate|authenticate|renew|re-?confirm|re-?schedule|complete|submit|provide)\b[^.!?\n]{0,50}\b(?:account|identity|mailbox|e-?mail|in-?box|password|details|information|payment|billing|credentials?|access|messages?|mails?|delivery|address|card|ownership|storage|quota|form|document|same|activity|here|below|now)\b""")
    // "Release" and "updates" can describe software rather than a request.
    // Preserve offsets for highlights and re-check every other action verb.
    private val descriptive = Regex("""(?i)\b(?:(?:major|minor|stable|software|maintenance|new) release (?:and )?(?:now )?(?:supports|includes|contains|fixes)\b|(?:instant|automatic|regular) updates to keep (?:site|product|the website's) information (?:fresh|current|up to date)\b|(?:we were|i was) trying to verify (?:the )?(?:client|server)'s identity\b|version \d+(?:\.\d+){1,3} updates (?:all|the) components\b)""")
    private fun actionText(text: String) = descriptive.replace(text) { " ".repeat(it.value.length) }
    /** Money, a gift card or a code to be sent. */
    private val HAND = Regex("""(?i)\b(?:send|pay|deposit|transfer|wire|buy|purchase|forward|return)\b[^.!?\n]{0,50}(?:\b(?:money|remainder|rest|fees?|amount|balance|difference|gift ?cards?|codes?|bitcoin|btc|usdt|crypto|zelle|cash ?app|venmo|western union|moneygram|check|cheque)\b|[$\u20AC\u00A3\u20B9]\s?\d)""")
    private val WRITE = Regex("""(?i)\b(?:contact|write|e-?mail|reply|reach|message|respond)\b[^.!?\n]{0,60}[\w.+-]+@[\w-]+\.[a-z]{2,}""")
    private val CLICK = Regex("""(?i)\b(?:click|tap|press|follow|open|use|view|scan|download)\b[^.!?\n]{0,30}\b(?:here|below|link|button|the attach\w+|attached|document|file|qr|invoice|now|the following)\b|\b(?:view|review|open|read|access|download|sign|get) (?:the |your |shared )?(?:document|file|message|invoice|voicemail|fax|statement|payment)s?\b""")
    private val PUSH = Regex("""(?i)\b(?:within|in (?:the )?(?:next )?|less than|under) ?\(?\d+\)? ?(?:hours?|hrs?|h|days?|minutes?)\b|\b(?:immediate(?:ly)?|urgent(?:ly)?|asap|as soon as possible|right away|final (?:notice|warning|reminder)|last (?:warning|chance|reminder)|act now|before it'?s too late|expires? (?:today|soon|tonight|in)|today only|action required|important notice|permanently|failure to|or (?:else|your)|will be (?:closed|deleted|suspended|terminated|disabled|lost|blocked|deactivated|charged|returned|locked|removed))\b""")
    private val MONEY = Regex("""(?i)\b(?:you (?:are|have been|got) (?:hired|selected)|(?:deposit|cash) (?:it|the|this|your)?[^.!?\n]{0,10}(?:check|cheque))\b|\b(?:dollars|usd|euros)\b[^.!?\n]{0,40}\b(?:to you|for you|charity)\b|\b(?:beneficiar\w+|next of kin|inherit\w+|million|fund(?:s)? (?:transfer|release)|transfer(?:red)? (?:of|the|this|these|out)|foreign (?:partner|account|bank)|confidential\w*|commission|deceased|late (?:husband|father|client)|barrister|percent(?:age)? of|\d+ ?% of|contract sum|consignment|donat\w+|diplomat\w*|atm card|compensation|overdue payment|loan|investment|wire|bitcoin|btc|crypto\w*|wallet)\b|\b(?:per|a|each) (?:day|week|video|task)\b[^.!?\n]{0,40}\b(?:earn|paid|payment)|\b(?:earn|payment is|paid|make) [^.!?\n]{0,20}(?:[$€£₹]|\b(?:usd|eur|inr|nz\$|a\$|pkr|ngn))\s?[\d,]+|\b(?:signals?|returns?|profits?|gains?) (?:room|group|of \d+|have been)\b|\b(?:remittance|ach|eft|swift|wire)\b[^.!?\n]{0,30}\b(?:advice|copy|payment|transfer|report|request)\b""")
    // A settled invoice is not an account problem. A greeting about a new role
    // doesn't imply a prize. Remove just the phrase, keeping any other claims.
    private val SETTLED = Regex("""(?i)\bpaid in full\b""")
    private val WELCOME = Regex("""(?i)\bcongratulations on (?:starting |joining )?(?:your |the |our |a )?(?:new )?(?:role|position|job|team)\b""")
    private val COURSE = Regex("""(?i)\b(?:spotting|recognising|recognizing|identifying|reporting) suspicious (?:messages|emails)\b""")
    private fun storyText(text: String): String {
        val settled = SETTLED.replace(text) { " ".repeat(it.value.length) }
        val welcome = WELCOME.replace(settled) { " ".repeat(it.value.length) }
        return COURSE.replace(welcome) { " ".repeat(it.value.length) }
    }
    private val PRIZE = Regex("""(?i)\b(?:won|winner|winning|congratulations|lottery|jackpot|prize|gift card|reward|selected|claim your|free (?:gift|iphone|trial)|giveaway|cash ?back|eligible)\b""")
    private val GREET = Regex("""(?i)\bdear (?:customer|user|client|member|sir|madam|account|valued|beneficiary|friend|email|webmail|sir/madam|winner|owner|[\w.]+@)\b|\bhello (?:dear|user|customer)\b|\battention:?\b|\bgreetings\b""")
    private val NUMBER = Regex("""(?i)\b(?:call|dial|phone|contact|text|whatsapp)\b[^.!?\n]{0,60}\+?\d[\d\s().-]{7,}\d""")
    private val ROLE = Regex("""(?i)\b(?:support|admin\w*|security|help ?desk|service|billing|account\w*|team|notification\w*|alert\w*|mail|webmail|server|bank|it|hr|payroll|post(?:master)?|delivery|customer|update|department|desk|center|system|no-?reply|office)\b""")
    private val UNSEEN = Regex("(?<=\\p{L})(?:[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u00AD\uFEFF]|&(?:#820[3-7]|shy|zwnj|zwj|lrm|rlm);)")
    private const val MAX = 12_000

    /** [senderName] and [senderDomain]: of an email whose sender is known. Links to the sender's own site are no sign. */
    fun read(raw: String, urls: List<UrlVerdict>, senderName: String = "", senderDomain: String = "", mail: Boolean = true): Set<Kind> {
        val hidden = UNSEEN.findAll(raw.take(MAX)).take(3).count() >= 3
        // What it advises you not to do is not what it wants.
        val text = Advice.without(UNSEEN.replace(raw.take(MAX), ""))
        val foreign = urls.any { u -> !UrlAnalyzer.isPrivateHost(u.host) && u.reputationTier == "UNKNOWN" && (senderDomain.isBlank() || UrlFeaturizer.registeredDomain(u.host) != senderDomain) }
        val story = storyText(text)
        val act = ACT.containsMatchIn(actionText(text)); val click = CLICK.containsMatchIn(text)
        return buildSet {
            if (act || click && foreign || NUMBER.containsMatchIn(text) || HAND.containsMatchIn(text) || WRITE.containsMatchIn(text)) add(Kind.WANT)
            if (TROUBLE.containsMatchIn(story)) add(Kind.TROUBLE) else if (PRIZE.containsMatchIn(story)) add(Kind.PRIZE) else if (MONEY.containsMatchIn(text)) add(Kind.MONEY)
            if (PUSH.containsMatchIn(text)) add(Kind.PUSH)
            if (GREET.containsMatchIn(text)) add(Kind.WHO) else if (senderDomain.isNotBlank() && ROLE.containsMatchIn(senderName)) add(Kind.ROLE)
            if (urls.any { it.severity >= Severity.MEDIUM && it.reputationTier != "TRUSTED" && it.reputationTier != "KNOWN" } || foreign && (!mail || act || click && senderDomain.isNotBlank())) add(Kind.LINK)
            if (!mail && foreign && BrandList.claimed(raw.take(MAX)) != null) add(Kind.NAME)
            if (hidden) add(Kind.CLOAK)
        }
    }

    /** For the proof page: where the words of a sign stand. */
    fun words(id: String, text: String): List<IntRange> = Advice.without(text).let { t -> when (id) {
        "sign-want" -> HAND.findAll(t) + ACT.findAll(actionText(t)) + CLICK.findAll(t) + NUMBER.findAll(t) + WRITE.findAll(t)
        "sign-story" -> storyText(t).let { story -> TROUBLE.findAll(story).ifEmpty { PRIZE.findAll(story) }.ifEmpty { MONEY.findAll(t) } }
        "sign-push" -> PUSH.findAll(t)
        "sign-who" -> GREET.findAll(t)
        else -> emptySequence()
    }.map { it.range }.take(4).toList() }

    fun proofs(kinds: Set<Kind>) = kinds.map { Proof(it.id, it.text, false) }
}
