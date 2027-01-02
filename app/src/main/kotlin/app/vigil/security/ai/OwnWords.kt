package app.vigil.security.ai

import app.vigil.security.voice.spokenWordsOf

/** Requests that lead to a screen of Vigil's, in the person's own words. */
internal object OwnWords {
    class Place(val route: String, val say: String)
    private const val LEAD = "^(?:(?:hey|ok|okay|(?:shield ?lark|vigil)|please|can you|could you|i want to|i want you to|let me|help me|how do i|how can i|to) )*"
    private val TRAIN = Regex(LEAD + "(?:train|teach)(?: (?:you|yourself|(?:shield ?lark|vigil)|the ai|my ai|your ai|your brain))?(?: (?:myself|now|something|new things|more))*$|${LEAD}open (?:the )?train(?:ing)?(?: (?:shield ?lark|vigil))?(?: screen)?$")
    private const val ANY = "(?: (?:my|a|an|the|this|some|these|own|new|another|your))*(?: (?:pdf|word|excel|text|csv))? "
    private const val DOCS = "(?:files?|documents?|docs?|pdfs?|spreadsheets?)"
    private val FROM_FILE = Regex(LEAD + "(?:(?:(?:train|teach)(?: (?:you|yourself|(?:shield ?lark|vigil)|the ai|my ai|your ai))?(?: (?:with|from|on|using|by reading))|(?:learn|study)(?: (?:from|with))?)$ANY(?:$DOCS|notes|books?)|(?:upload|add|give you|load|import)$ANY$DOCS)" +
        "(?: (?:to|so|for|and|you|vigil|can|learn|train|teach|study|training|remember|it|the|ai|from|with|your|brain|yourself|memory|into|in|on))*$")
    private val WAKE = Regex(LEAD + "(?:train|teach)(?: you| (?:shield ?lark|vigil))? (?:my voice|the wake word|hey (?:shield ?lark|vigil)|to hear me|how i say hey (?:shield ?lark|vigil))$")
    private val MAIL = Regex(LEAD + "(?:connect|add|link|set up)(?: to)?(?: (?:my|a|an|another|other|more|multiple|new|second|third|all|all my|several|two|three|the))* (?:gmails?|gmail accounts?|outlook|outlook accounts?|emails?|email accounts?|e mails?|mailbox|mailboxes|inbox|inboxes|yahoo(?: mail)?|icloud(?: mail)?)(?: (?:accounts?|inboxes|at the same time|too|please))*$")
    fun place(said: String): Place? {
        val t = spokenWordsOf(said)
        return when {
            t.length > 100 -> null
            WAKE.matches(t) -> Place("train", "Open Train ShieldLark and say Hey ShieldLark four times. I will learn how you say it.")
            FROM_FILE.matches(t) -> Place("train", "Open Train ShieldLark and choose the file under Learn from a file. I read it on this phone and answer from it.")
            TRAIN.matches(t) -> Place("train", "Open Train ShieldLark. There you can give me files to learn from, teach me your voice, show me scams and real messages, and give me answers to remember.")
            MAIL.matches(t) -> Place("email", "Open Email and add them there. You can connect as many as you like, several Gmails too, and I check all of them.")
            else -> null
        }
    }
}
