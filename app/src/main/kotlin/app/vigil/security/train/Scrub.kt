package app.vigil.security.train

import app.vigil.security.core.FeedbackEntry

/**
 * Takes the person out of a message before it may become a training example. What makes a scam a scam stays: the wording, the
 * site a link goes to, that a code or an amount is there. Names, numbers, addresses and the rest of a link go. Pure Kotlin.
 */
object Scrub {
    private val LINK = Regex("""(?i)\b(https?://)([^\s/?#<>"']+)([^\s<>"']*)""")
    private val BARE = Regex("""(?i)(?<![@\w.-])((?:[a-z0-9-]+\.)+[a-z]{2,24})(/[^\s<>"']*)""")
    private val EMAIL = Regex("""(?i)[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})""")
    private val MONEY = Regex("""(?i)(?:[$€£₦₵]|\b(?:usd|ghs|ksh|kes|ngn|gbp|eur|inr|rs\.?)\s?)\s?\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)?\s?(?:dollars|cedis|shillings|naira|pounds|euros|usd|ghs|kes|usdt|btc)\b""")
    private val WALLET = Regex("""\b(?:0x[0-9a-fA-F]{20,}|bc1[a-z0-9]{20,}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|[A-Z]{2}\d{2}[A-Z0-9]{11,30})\b""")
    private val PHONE = Regex("""\+?\(?\d(?:[\s().-]{0,2}\d){6,}""")
    private val STREET = Regex("""(?i)\b\d{1,6}\s+(?:[a-z0-9.'-]+\s){0,3}(?:street|st|avenue|ave|road|rd|lane|ln|drive|dr|boulevard|blvd|court|ct|way|place|pl|terrace|circle)\b\.?(?:,?\s*(?:apt|unit|suite|#)\s*\w+)?""")
    private val REFERENCE = Regex("""\b(?=[A-Z0-9-]*\d)(?=[A-Z0-9-]*[A-Z])[A-Z0-9][A-Z0-9-]{5,}\b""")
    private val DATE = Regex("""\b(?:19|20)?\d{1,4}[/.-]\d{1,2}[/.-]\d{1,4}\b""")
    private val NUMBER = Regex("""(?<![\w\[])\d{3,}(?!\w)""")
    private const val NAME = """\p{Lu}[\p{L}'’-]+(?:[ ]\p{Lu}[\p{L}'’-]+){0,2}"""
    private val GREETED = Regex("""(?m)(^|[.!?\n]\s*)((?i:hi|hey|hello|dear|good morning|good evening|good afternoon|hola|thanks|thank you|akwaaba)[, ]+)($NAME)""")
    private val SAID = Regex("""\b((?i:my name is|this is|it's|it is|i am|i'm|mr\.?|mrs\.?|ms\.?|dr\.?|pastor|rev\.?|sister|brother|love,|regards,|sincerely,|from:|to:)\s+)($NAME)""")
    /** Said after "this is" or "dear" without being anybody's name. */
    private val NOBODY = setOf("customer", "client", "user", "member", "sir", "madam", "friend", "friends", "team", "all", "valued", "winner", "beneficiary", "account", "your", "the", "a", "an", "not", "to", "from", "officer", "agent", "support", "security", "bank", "important", "urgent", "mom", "mum", "dad", "grandma", "grandpa", "god", "why", "our", "about", "just", "regarding", "taxpayer", "applicant", "resident", "parent", "parents", "neighbor", "colleague", "honey", "dear", "there")

    /** [people]: names the phone knows, from contacts. */
    fun text(message: String, people: Collection<String> = emptyList()): String {
        var s = message.take(2000)
        s = EMAIL.replace(s) { "[EMAIL]@" + it.groupValues[1].lowercase() }
        s = LINK.replace(s) { m -> m.groupValues[1].lowercase() + m.groupValues[2].substringAfterLast('@').lowercase().substringBefore(':') + if (m.groupValues[3].length > 1) "/[PATH]" else "" }
        s = BARE.replace(s) { it.groupValues[1].lowercase() + if (it.groupValues[2] == "/[PATH]") "/[PATH]" else if (it.groupValues[2].length > 1) "/[PATH]" else "" }
        s = WALLET.replace(s, "[ACCOUNT]")
        s = STREET.replace(s, "[ADDRESS]")
        s = MONEY.replace(s, "[AMOUNT]")
        s = DATE.replace(s, "[DATE]")
        s = PHONE.replace(s, "[NUMBER]")
        s = REFERENCE.replace(s, "[REFERENCE]")
        s = NUMBER.replace(s, "[NUMBER]")
        fun name(before: String, n: String) = if (n.split(' ').first().lowercase() in NOBODY) before + n else "$before[NAME]"
        s = GREETED.replace(s) { m -> m.groupValues[1] + name(m.groupValues[2], m.groupValues[3]) }
        s = SAID.replace(s) { m -> name(m.groupValues[1], m.groupValues[2]) }
        for (p in people.filter { it.length >= 3 }.sortedByDescending { it.length }) for (part in (listOf(p) + p.split(' ')).filter { it.length >= 3 && it.first().isUpperCase() && it.lowercase() !in NOBODY })
            s = Regex("(?<![\\p{L}\\[])" + Regex.escape(part) + "(?!\\p{L})").replace(s, "[NAME]")
        return s.replace('\t', ' ').replace(Regex("\\s*\\n\\s*"), " ").trim()
    }

    /** One line per different message: label, then the words. The sender is never in it, and the last mark on a message counts. */
    fun export(all: List<FeedbackEntry>, people: Collection<String> = emptyList()): String {
        val out = LinkedHashMap<String, Int>()
        for (e in all) { val t = text(e.text, people); if (t.length >= 8 && e.label in 0..1) { out.remove(t); out[t] = e.label } }
        return out.entries.joinToString("\n") { "${it.value}\t${it.key}" }
    }
}
