package app.vigil.security.ml

/**
 * What families and friends ask each other: the wifi password, the code for the garage, the extra twenty dollars back. The same words
 * are in scams, so a bare request of this kind needs something more before it is a warning.
 *
 * A name never excuses anything. Accounts of friends are taken over every day and then used on the people who trust them, so what such
 * an account asks for keeps its warning whoever wrote it: a code that opens an account, gift card numbers, crypto, money to a new
 * place, money together with haste or secrecy. Pure Kotlin.
 */
internal object Household {
    private fun rx(p: String) = Regex(p, RegexOption.IGNORE_CASE)
    private const val SECRET = """(?:codes?|pass ?codes?|pass ?words?|pins?|log-?ins?|combination|combo)"""
    private const val HAND = """(?:send|share|give|tell|text|forward|read|reply|message|need|what(?:'s| is| was)|whats|remind|drop|e-?mail)"""
    /** Places and things in and around a home, a school or an office. Their codes open no account. */
    private const val THING = """(?:wi-?fi|router|internet|garage|gate|door|front ?door|alarm|lock ?box|locker|lock|storage|shed|building|apartment|cabin|house|office|gym|pool|key ?pad|safe|bike|i ?pad|tablet|tv|zoom|meeting|class ?room|school|lunch|library|printer|suitcase|elevator|laundry|parking|air ?bnb|guest)"""
    private const val WATCH = """(?:netflix|hulu|disney\+?|spotify|roku|hbo|max|peacock|paramount\+?|youtube (?:tv|premium)|crunchyroll|plex)"""
    private val house = rx("""\b$THING\b[^.!?\n]{0,30}\b$SECRET\b|\b$SECRET\b[^.!?\n]{0,30}\b$THING\b""")
    private val watch = rx("""\b$WATCH\b[^.!?\n]{0,40}\b$SECRET\b|\b$SECRET\b[^.!?\n]{0,30}\b$WATCH\b""")
    private val asksSecret = rx("""\b$HAND\b[^.!?\n]{0,45}\b$SECRET\b""")
    private val SENTENCE = Regex("[^.!?\\n]+")
    /** Every code or password it asks for belongs to a house, a door or the wifi. */
    private fun houseOnly(t: String) = house.containsMatchIn(t) && SENTENCE.findAll(t).none { asksSecret.containsMatchIn(it.value) && !house.containsMatchIn(it.value) }
    private val secret = rx("""\b$SECRET\b""")
    // A new wording rule must not undo the household decision about this same password.
    // Match the service as the object of the request, not a mention in another sentence.
    private val streamingPassword = rx("""\bpassword for (?:our |the |your )?$WATCH(?:\s*\+)?(?:[.!?]|\s|$)""")
    fun bareStreamingPassword(text: String): Boolean =
        text.length <= 180 && streamingPassword.containsMatchIn(text) &&
            secret.findAll(text).take(2).count() == 1 && !accountCode(text) &&
            !pressure.containsMatchIn(text) && !hush.containsMatchIn(text) && !hijacked(text)
    /** A code that lets somebody into an account: it was just sent to the phone, or it belongs to a bank, a wallet or a messenger. */
    private val opens = rx("""\b(?:bank\w*|whats ?app|telegram|signal|messenger|instagram|facebook|snapchat|tik ?tok|google|gmail|apple id|i ?cloud|microsoft|pay ?pal|cash ?app|zelle|venmo|chase|wells fargo|(?<!gift )card|atm|credit|debit|e-?mail|account|mo ?mo|m-?pesa|wallet|sim|carrier|verizon|t-?mobile|at&t)\b[^.!?\n]{0,40}\b$SECRET\b|\b$SECRET\b[^.!?\n]{0,40}\b(?:bank\w*|whats ?app|telegram|instagram|facebook|google|gmail|i ?cloud|pay ?pal|cash ?app|zelle|venmo|card|atm|account|wallet)\b|\b(?:verification|security|confirmation|log-?in|sign-?in|one[- ]time|two[- ]factor|2fa|backup|recovery|activation|(?:\d|six|four|five|eight)[- ]?digits?) (?:codes?|numbers?|pins?)\b|\b(?:six|four|five|eight|\d) (?:digits|numbers)\b|\b(?:otp|cvv|ssn|seed phrase)\b""")
    private val arrives = rx("""\b(?:codes?|numbers?|digits|text|sms|message|it)\b[^.!?\n]{0,30}\b(?:(?:you|your phone|u) (?:just |will |should |may |might |'ll )?(?:got|get|gets|received?|see)|(?:just )?(?:came|come|comes|arrived?|arrives|pops? up)|(?:was|were|been|be|is|are|just|i|we|they|it|that) (?:just |being |accidentally )?(?:sent|texted|e-?mailed))\b|\b(?:will|just|to|accidentally|by (?:mistake|accident)) (?:text|send|sent|texted|e-?mail(?:ed)?|get|got|receive[d]?)\b[^.!?\n]{0,30}\b(?:codes?|digits|numbers?|pin)\b|\b(?:sent|texted) (?:you )?(?:a|the|an|my) (?:\w+ )?(?:codes?|digits|numbers?)\b[^\n]{0,60}\bmistake\b""")
    /** Haste, or a reason why the person cannot be called. */
    private val pressure = rx("""\b(?:urgent(?:ly)?|asap|immediately|right (?:now|away)|hurry|quick(?:ly)?|fast|emergency|(?:do not|don'?t|dont) (?:call|phone|ring)|can(?:no|')?t (?:talk|call|speak|get to)|(?:in|into) (?:a |back to back )?(?:meetings?|calls)|phone (?:is )?(?:broke|broken|dead|lost)|lost my (?:phone|wallet)|wallet (?:was |got )?(?:stolen|lost)|stolen|stuck|stranded|jail|bail|arrest\w*|custody|lawyer|hospital|surgery|medicine|customs|airport|visa|please help|help me|only one i)\b""")
    private val hush = rx("""\b(?:do not|don'?t|dont|never) (?:tell|let|say|mention)\b|\bkeep (?:it|this) (?:between|secret|quiet|private|to yourself)|\bbetween us\b|\btell no ?one\b|\bour secret\b""")
    /** The money is to go to another place than before. */
    private val elsewhere = rx("""\b(?:new|other|another|different|this|that|following|below|temporary) (?:\w+ )?(?:account|number|iban|wallet|address|person|cash ?app|zelle|till)\b|\b(?:to|for) my (?:landlord|friend|agent|lawyer|boss|cousin)\b|\bforward it\b|\bon my behalf\b|\d[\d ().-]{6,}\d""")
    private val money = rx("""[$£€₦₵₹]\s?\d|\b\d[\d,.]*\s?(?:k|dollars?|bucks|pounds?|euros?|usd|ghs|cedis|naira|ksh|kes)\b|\b(?:hundred|thousand)\b|\b(?:money|cash|funds|zelle|venmo|cash ?app|wire|bill|rent|loan)\b""")
    private val crypto = rx("""\b(?:bitcoins?|btc|crypto\w*|usdt|ethereum|usdc|wallet address|seed phrase)\b""")
    private val cards = rx("""\b(?:gift ?cards?|(?:apple|i ?tunes|steam|google play|play|razer|amazon|ebay|target|walmart|vanilla|visa|sephora|prepaid) (?:gift )?cards?|vouchers?)\b""")
    private val cardAsk = rx("""\b(?:codes?|numbers?|the backs?|back of|scratch\w*|photos?|pictures?|pics?|pins?|reimburse|pay you back|refund you|clients?|vendor|staff|bitcoin|grab \d|(?:need|buy|get|pick up|purchase) (?:me |us |you to )?(?:some|a few|\d|two|three|four|five|six|ten|several))\b""")
    private val remote = rx("""\b(?:any ?desk|team ?viewer|rust ?desk|quick ?support|share your screen|remote (?:access|control))\b""")
    /** What somebody offers to send is not what he asks for: "I'll send the code tonight". */
    private val offered = rx("""\b(?:i(?:'ll| will| can| could| would|'m going to| am going to|'m gonna|'d)|let me) (?:also |then |just |gladly |happily )?(?:send|text|give|share|forward|e-?mail|message|tell|bring|drop|read)\b(?! me| us)[^.,;!?\n]{0,60}""")
    fun withoutOffers(text: String): String = offered.replace(text) { " ".repeat(it.value.length) }

    /** The writer wants what a stolen account wants. */
    fun hijacked(raw: String): Boolean {
        val t = raw.replace('\u2019', '\'')
        val wants = withoutOffers(t)
        return crypto.containsMatchIn(t) || remote.containsMatchIn(t) || accountCode(t) && wanted.containsMatchIn(wants) ||
            cards.containsMatchIn(t) && cardAsk.containsMatchIn(wants) ||
            money.containsMatchIn(t) && (pressure.containsMatchIn(t) || elsewhere.containsMatchIn(t) || hush.containsMatchIn(t) && !celebrates.containsMatchIn(t))
    }
    private val wanted = rx("""\b(?:send|share|give|tell|text|forward|read|reply|pass|show|screenshot|need|message|what (?:does|is|did)|what'?s|let me know|confirm|enter|type|put in)\b""")
    private fun accountCode(t: String) = opens.containsMatchIn(t) || arrives.containsMatchIn(t) && secret.containsMatchIn(t) && !watch.containsMatchIn(t) ||
        arrives.containsMatchIn(t) && rx("""\b(?:digits|six numbers|code)\b""").containsMatchIn(t) && !watch.containsMatchIn(t) && !house.containsMatchIn(t)

    private val celebrates = rx("""\b(?:birthday|b-?day|\d0th|anniversary|(?:baby|bridal) shower|surpris\w+|party|graduation|wedding|retirement|christmas|present|going away|bachelor(?:ette)?)\b""")
    fun celebration(raw: String) = celebrates.containsMatchIn(raw) &&
        !pressure.containsMatchIn(raw) && !hijacked(raw)

    private val again = rx("""\b(?:same|usual) (?:\w+ ){0,3}(?:as|like) (?:last time|always|before|usual|ever)\b|\blike (?:last (?:time|month)|always|usual)\b|\bthe usual (?:way|account|place)\b""")
    private val SUM = Regex("""[$£€]\s?(\d[\d,]*)|\b(\d[\d,]*)\s?(?:dollars|bucks|pounds|euros)\b""", RegexOption.IGNORE_CASE)
    /** Money between friends: a named sum of at most a hundred. */
    private fun small(t: String) = SUM.findAll(t).map { m -> m.groupValues.drop(1).first { it.isNotEmpty() }.replace(",", "").toLongOrNull() ?: Long.MAX_VALUE }.toList().let { it.isNotEmpty() && it.max() <= 100 }

    private val check = rx("""\b(?:che(?:ck|que)s?|deposit\w*)\b""")
    private val SECRETS = setOf("code", "never-secret")
    private val BACK = setOf("reversal", "overpay", "never-return")
    private val HUSH = setOf("secret", "never-secrecy")
    private val PAY = setOf("never-wire", "never-person")
    private val TONE = setOf("wording", "asks", "together")

    /**
     * [found] with the everyday requests taken out or made weak. From a saved [contact] a bare one is left out, from anybody else it is
     * listed to look at. A house code opens no account, so asking for it says nothing about anybody. [reach]: there is a link, a number
     * or an address in it. [stranger]: from a number that is not saved, which is how these scams begin.
     */
    fun ease(found: List<Proof>, raw: String, contact: Boolean, stranger: Boolean, reach: Boolean): List<Proof> {
        val rules = found.filter { !it.id.startsWith("sign-") && it.id !in TONE && it.id != "newnumber" }
        if (rules.isEmpty() || reach || raw.length > 3_000) return found
        val t = raw.replace('\u2019', '\'')
        // The check rule also reads "paid twice, refund the extra". Without a check in it that is the same finding as "overpay".
        val ids = rules.map { if (it.id == "fakecheck" && !check.containsMatchIn(t)) "overpay" else it.id }.toSet()
        if (hijacked(t)) return found
        fun gone() = found.filter { it.id == "newnumber" }
        fun weak() = found.map { it.copy(strong = false) }
        return when {
            ids.all { it in SECRETS } && houseOnly(t) && !accountCode(t) -> gone()
            ids.all { it in SECRETS } && watch.containsMatchIn(t) && !opens.containsMatchIn(t) -> if (contact) gone() else if (stranger) found else weak()
            stranger -> found
            ids.all { it in BACK } && small(t) && !pressure.containsMatchIn(t) -> if (contact) gone() else weak()
            ids.all { it in HUSH } && celebrates.containsMatchIn(t) && !pressure.containsMatchIn(t) -> if (contact) gone() else weak()
            ids.all { it in PAY } && again.containsMatchIn(t) && !pressure.containsMatchIn(t) -> if (contact) gone() else weak()
            contact && ids.all { it in SECRETS } -> weak()
            else -> found
        }
    }
}
