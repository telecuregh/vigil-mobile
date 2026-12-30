package app.vigil.security.screening

/**
 * Lines that chat apps write themselves: "Sent a photo", "Missed voice call", "2 new messages". Only a text that is such a line and
 * nothing more is left out. The same words inside a message from a person ("I sent a file with your unpaid invoice, open it") decide
 * nothing, and neither does anything with a link, a number or a sum in it. Pure Kotlin.
 */
internal object NoticeNoise {
    private const val WHO = """(?:[^\n:]{1,60}?(?::\s*|\s+))?"""
    private const val SENT = """(?:an? |the )?(?:\d+ )?(?:photos?|pictures?|images?|stickers?|gifs?|videos?|voice (?:message|note)s?|audio(?: message)?|files?|documents?|attachments?|contacts?(?: card)?|locations?|links?|polls?)"""
    private val STATUS = Regex("""(?i)^\W*(?:""" +
        """$WHO(?:is )?typing|$WHO(?:is )?recording(?: audio| a voice message)?|$WHO(?:has )?(?:sent|shared)(?: you)? $SENT|$SENT|""" +
        """$WHO(?:missed|incoming|ongoing|declined) (?:group )?(?:voice |video |audio )?calls?(?: from [^\n.,:]{1,40})?|(?:\d+ )?missed (?:voice |video )?calls?|""" +
        """${WHO}reacted\b[^\n]{0,60}|checking for (?:new )?messages|(?:you have )?\d+ (?:new |unread )*messages?(?: (?:from|in) \d+ (?:chats?|conversations?))?|""" +
        """(?:chat )?backup (?:is )?(?:complete|completed|in progress|paused)|(?:this message was|you) deleted(?: this message)?|$WHO(?:joined|left)(?: the (?:group|chat|call))?)\W*(?:\(\d{1,2}:\d{2}\))?\W*$""")
    private val LINK = Regex("""(?i)https?:|www\.|\b[a-z0-9-]{2,}\.[a-z]{2,}(?:/|\b)""")
    private val SUM = Regex("""[$£€₦₵₹]\s?\d|\b\d[\d,.]*\s?(?:dollars?|usd|euros?|pounds?|ghs|cedis|naira|ksh)\b""", RegexOption.IGNORE_CASE)
    private val NUMBER = Regex("""\d(?:[\s().-]?\d){6,}""")

    /** Something in it a person could act on. */
    fun actionable(text: String): Boolean = LINK.containsMatchIn(text) || SUM.containsMatchIn(text) || NUMBER.containsMatchIn(text)

    fun chatStatus(text: String): Boolean = text.length <= 120 && !actionable(text) && STATUS.matches(text.trim())
}
