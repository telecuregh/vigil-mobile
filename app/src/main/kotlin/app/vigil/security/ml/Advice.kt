package app.vigil.security.ml

/**
 * Tells advice from a request. "Do not share your PIN" and "share your PIN" have the same words and opposite meanings: the first is
 * what every bank writes. Advice is taken out before Vigil looks for what a message asks for, so it neither makes a real message
 * look like a scam nor makes a scam that repeats it look real. The rest of the message is judged as it stands. Pure Kotlin.
 */
object Advice {
    private const val SECRET = """(?:pins?|codes?|otps?|passcodes?|passwords?|pass ?words?|ip pin|cvv|card (?:number|details|information)|full card|account (?:number|details|information)|personal (?:information|details|data)|banking (?:information|details)|login|log-?in (?:details|information)|credentials|security (?:code|answers?)|social security|ssn|seed phrase|recovery phrase|secret phrase|private keys?|it|this|them|these)"""
    private const val HAND = """(?:shar(?:e|ing)|giv(?:e|ing)(?: out| away)?|tell(?:ing)?|disclos(?:e|ing)|reveal(?:ing)?|provid(?:e|ing)|send(?:ing)?|read(?:ing)?|enter(?:ing)?|writ(?:e|ing)|hand(?:ing)?|forward(?:ing)?|show(?:ing)?|post(?:ing)?|text(?:ing)?|email(?:ing)?|repeat(?:ing)?|let(?:ting)?|pass(?:ing)?|say(?:ing)?|submit(?:ting)?|type|typing)"""
    private const val NOT = """(?:do not|don'?t|don’t|dont|never|(?<!do )(?<!did )(?<!does )not|no one|nobody|should ?n[o']?t|must ?n[o']?t|cannot|can'?t|avoid|refrain from|be careful (?:not to|about|when))"""
    /** "Never share your PIN", up to the end of the thought. */
    private val KEEP = Regex("""(?i)(?<!\b(?:if|since|because|as|when|unless) (?:you|u) )\b$NOT\b[^.!?\n;:]{0,45}?\b$HAND\b[^.!?\n;:]{0,70}?\b$SECRET\b[^.!?\n;:]*""")
    /** "Keep your PIN private", "your PIN is personal". */
    private val PRIVATE = Regex("""(?i)\b(?:keep(?:ing)?|protect|safeguard|guard)\b[^.!?\n;:]{0,40}\b$SECRET\b[^.!?\n;:]*|\b$SECRET\b[^.!?\n;:]{0,30}\b(?:is|are|stays?|remains?|should be|must be)\b[^.!?\n;:]{0,20}\b(?:personal|private|confidential|secret|yours alone|for you only|only for you)\b[^.!?\n;:]*""")
    /** "No reply with a password is needed." */
    private val NEEDLESS = Regex("""(?i)\b(?:no|not|without)\b[^.!?\n;:]{0,50}\b$SECRET\b[^.!?\n;:]{0,30}\b(?:needed|required|necessary)\b""")
    /** "Sharing your PIN puts your money at risk." */
    private val HARM = Regex("""(?i)\b(?:shar|giv|disclos|reveal)ing\b[^.!?\n;:]{0,50}\b$SECRET\b[^.!?\n;:]{0,20}\b(?:puts?|may|might|could|can|risks?|lets?|allows?|gives?|exposes?)\b[^.!?\n;:]*""")
    /** "We will never ask for your PIN", "our staff does not call you to ask". */
    private val PROMISE = Regex("""(?i)\b(?:we|our|no one|nobody|staff|employees?|representatives?|agents?|bank|[a-z]+)\b[^.!?\n;:]{0,60}?\b(?:never|will not|won'?t|won’t|would never|do(?:es)? not|doesn'?t|don'?t)\b[^.!?\n;:]{0,40}?\b(?:ask|call|contact|request|email|e-mail|text|require|need|demand|phone|message)\b[^.!?\n;]*""")
    /** "Scammers may ask you to...", "If someone asks for your PIN, hang up". */
    private val WARNING = Regex("""(?i)\b(?:scammers?|fraudsters?|criminals?|thieves|impostors?|imposters?|con artists?|hackers?)\b[^.!?\n;:]{0,40}\b(?:may|might|can|could|will|would|often|sometimes|try|tries|pretend|pose|use|ask|call|send|want|claim|say|tell)\b[^.!?\n]*|\b(?:if|when|whenever|should) (?:some(?:one|body)|any(?:one|body)|a caller|a stranger|you (?:get|receive))\b[^.!?\n]{0,120}\b(?:hang up|do not|don'?t|don’t|never|report|ignore|delete|call us|it is a scam|it'?s a scam|contact us)\b[^.!?\n]*""")
    /** "...except our agent", "but tell the officer": that part is no advice. */
    private val BUT = Regex("""(?i)(?:\b(?:except|unless|other than|only)\b[^.!?\n;:]{0,25}\b(?:our|the|my|this|your assigned)\b[^.!?\n;:]{0,25}\b(?:agent|officer|representative|support|technician|manager|department|team|courier|detective|investigator)\b|[,;]?\s*\b(?:but|instead|and then|then|and)\b\s+(?:please\s+)?(?:$HAND|reply|respond|confirm|verify|call|click|tap|go to|move|transfer|pay|buy)\b)[^.!?\n]*""")
    /** A PIN shown to the person who hands over an order, a ride or a delivery. Not with a card or cash in the same breath: that is the courier scam. */
    private val HANDOVER = Regex("""(?i)\b(?:shar|giv|tell|show|provid|read)(?:e|ing)?\b[^.!?\n;:]{0,30}\b(?:pin|code|passcode)\b[^.!?\n;:]{0,30}\b(?:driver|dasher|rider|delivery (?:person|partner|driver|agent|man|executive)|shopper|associate|cashier|front desk|pharmacist|host|store (?:clerk|associate|staff)|clerk|counter|locker)\b[^.!?\n;:]*""")
    private val CARD = Regex("""(?i)\b(?:bank|debit|credit|atm)\b|\bcash\b|\bcard\b""")
    // A compound warning covers both buying cards and sending their codes.
    // Keep a later, independent request visible to the other checks.
    private val giftAdvice = Regex("""(?i)(?<!\bif you )\b(?:never|do not|don['’]?t|avoid)\s+(?:ever\s+)?(?:buy|purchase|pay with|buying|purchasing)\s+(?:\w+\s+){0,2}gift ?cards?\s+(?:and|or)\s+(?:send|share|text|give|read|sending|sharing)\b[^.!?;\n,]{0,40}?\b(?:codes?|numbers?|pins?)\b""")
    private val ANY = Regex("""(?i)\b(?:pins?|codes?|otps?|passcodes?|passwords?|cvv|card|account|personal|login|credentials|security|ssn|phrase|keys?|information|details)\b""")

    private val BANK_WARNING = Regex("""(?i)\bno (?:real |legitimate |genuine |reputable )?(?:bank|lender|credit union|company|support agent) (?:will |would |should |ever ){0,2}asks? (?:you )?to\b[^.!?;\n]{0,200}""")
    private val CONTRAST = Regex("""(?i)\b(?:but|however|instead|except|unless|now please|so please)\b""")

    /** [text] without its advice; every other character stays where it was. The same text when it has none. */
    fun without(text: String): String {
        if (text.length < 8 || !ANY.containsMatchIn(text)) return text
        val out = StringBuilder(text)
        fun drop(from: Int, to: Int) { for (i in from until to) if (out[i] != '\n') out[i] = ' ' }
        fun advice(r: Regex) { for (m in r.findAll(text)) {
            val end = BUT.find(m.value)?.let { m.range.first + it.range.first } ?: (m.range.last + 1)
            drop(m.range.first, end)
        } }
        for (m in giftAdvice.findAll(text)) if (!CONTRAST.containsMatchIn(m.value)) drop(m.range.first, m.range.last + 1)
        listOf(KEEP, PRIVATE, NEEDLESS, HARM).forEach(::advice)
        for (m in BANK_WARNING.findAll(text)) {
            val end = CONTRAST.find(m.value)?.range?.first ?: m.value.length
            drop(m.range.first, m.range.first + end)
        }
        for (m in PROMISE.findAll(text)) if (ANY.containsMatchIn(m.value) && !Regex("(?i)^(?:if|please|you)\\b").containsMatchIn(m.value)) drop(m.range.first, m.range.last + 1)
        for (m in WARNING.findAll(text)) drop(m.range.first, m.range.last + 1)
        if (!CARD.containsMatchIn(text)) for (m in HANDOVER.findAll(text)) drop(m.range.first, m.range.last + 1)
        return out.toString()
    }

    /** True when [quote] is in the message only as advice: a model that points to "do not share your PIN" as the request has misread it. */
    fun only(quote: String, text: String): Boolean {
        if (quote.isBlank()) return false
        if (without(quote).isBlank() || without(quote).count { it.isLetter() } < quote.count { it.isLetter() } / 2) return true
        val rest = without(text)
        return rest != text && ScamJudge.inMessage(quote, text) && !ScamJudge.inMessage(quote, rest)
    }
}
