package app.vigil.security.ml

import java.util.Locale

/**
 * Finds the request in a message that is polite and well written. A scam without threats, links or spelling mistakes still has
 * to ask for the one thing that cannot be undone: a code read back, a prompt accepted, money sent to a new place, an app let in.
 * Every rule needs that request and a second thing that makes it odd, inside a few sentences. Words such as "code", "deposit"
 * or "gift card" are never enough. English only. Pure Kotlin.
 */
internal object QuietRequest {
    private const val G = """[^\n]"""
    private fun rx(p: String) = Regex(p, RegexOption.IGNORE_CASE)
    private class Rule(val id: String, val text: String, val strong: Boolean, vararg val all: Regex, val not: Regex? = null,
                       /** Which of [all] is the request itself. What the writer offers to send ("I'll send the code") is none. */ val asks: Int = -1)

    private val quoted = Regex("""(?im)^[ \t]*(?:>|on [^\n]{1,160} wrote:|[- ]*original message[- ]*$|[- ]*forwarded message[- ]*$)""")
    private val sentence = Regex("""(?<=[.!?;:])\s+|\n+""")
    /** A sentence that tells what others do or what not to do is not a request. */
    private val told = rx("""\b(?:scammers?|fraudsters?|criminals?|thieves|impostors?|phishing|pretend(?:s|ing)? to be|never (?:share|give|send|tell|read|approve|accept|enter|reply|ask|wire|pay|install)|(?:we|i|our staff)(?:'ll| will| would)? (?:never|not) (?:ask|call|request)|(?:do not|don't|won't|didn't) (?:share|give|send|tell|read|approve|accept|enter|reply|ask|wire|pay|install)|\w+ (?:will|would|do|does|can|should)(?:n't| not| never)\b[^\n]{0,30}\b(?:call|text|ask|e-?mail|contact|request|message)|if (?:someone|anyone|a caller|you (?:get|receive|see) (?:a|an|one))|you did(?:n't| not) (?:start|ask|request))\b""")

    /**
     * Ordinary short messages that talk about money or work without wanting anything unusual: a receipt, a story about a day, a job notice,
     * a service reminder, a preparer or a closing. It only quiets the reading model's opinion, never a rule, and not when the message also
     * names something scams use.
     */
    fun everyday(text: String, reach: Boolean) = routine(text) || !reach && text.length <= 220 && plain.containsMatchIn(text) && !unusual.containsMatchIn(text) && !demands(text)
    /** Three short messages that do name money or a number and are still ordinary: a service reminder, a closing already agreed on, a day's story. */
    private fun routine(text: String) = text.length <= 120 && "://" !in text && routines.containsMatchIn(text) && !unusual.containsMatchIn(text)
    private val routines = rx("""^your (?:car|truck|vehicle|dog|cat|furnace) is due for an? [a-z ]{3,25}\.|^(?:transfer|send|wire) the closing (?:funds|costs) to the (?:escrow|title) (?:account|company) by \w+\W*$|\b(?:officer|cop|trooper|police)\b$G{0,15}\b(?:stopped|pulled) me\b""")
    private val plain = rx("""^(?:thanks|thank you) for your (?:payment|order|purchase)|\b(?:lol|haha|ugh|smh)\b|\bjob alert\b|\bcontract role\b.{0,40}\$\d{2,3} ?(?:/|an |per )h|\bdue for (?:an? |its |your )?(?:oil|service|check|clean|inspection|tire|tune|shots|vaccin)|\byour (?:tax )?return is (?:done|ready|finished)\b|\bclosing (?:funds|costs)\b""")
    private val unusual = rx("""\b(?:gift ?cards?|crypto|bitcoin|usdt|zelle|cash ?app|venmo|telegram|whatsapp|wire instructions|codes?|pin|password|passcode|login|ssn|social security number|deposit a check|fees?|new (?:account|bank|number|details)|changed|instead|secret|don.t (?:tell|call)|arrest|warrant|jail|bail|anydesk|teamviewer|install|remote access|refund|cancel|did not|didn.t|deposit from|(?:first|opening|mobile) (?:deposit|balance)|top up|savings|passport|wire|percent|open an? (?:\w+ )?account|bank acc(?:oun)?t|acct|username|first pet|maiden|\d+ words|between us|register|referral|eth|btc|trad(?:es|ing) pool|markets|passengers?|hold it|on your card|parents go to sleep|backup|\d+k|re-?tape)\b|\.(?:exe|scr|apk|msi|bat|js|vbs|iso|lnk)\b""")
    /**
     * An article, newsletter or help page about scams, that gives no way to reach anybody. It names every trick, so the rules
     * would find them all. [reach]: a link to an unknown site, or a phone number or address to write to.
     */
    fun lesson(text: String, reach: Boolean) = !reach && lessonWords.containsMatchIn(text) && !demands(text) && !contacts(text)
    private val lessonWords = rx("""\bhow to (?:(?:spot|recogni[sz]e|report)\b|(?:avoid|stop|remove)\b$G{0,40}\b(?:scam\w*|fraud\w*|fake|phish\w*|smish\w*|impost\w*|spam|robocalls?|an? app|malware|virus)\b)|\bscam (?:watch|alert|awareness|warning)s?\b|\b(?:beware|watch out) (?:of|for) (?:\w+ ){0,3}(?:who|that|calls?|texts?|firms|callers|people|scams?|messages|emails)\b|\b(?:a|any|callers?|people|anyone|fraudsters|scammers|thieves|criminals|crooks|con artists)\b(?: \w+){0,2} (?:who|that|love|loves|may|will|often|pretend|try|use|say|says) $G{0,80}\b(?:is|are|say|says|ask|asks|tell|move|pretend|promise|want|claim|send|beg|love)\b$G{0,200}\b(?:hang up|thief|thieves|scam|scams|scammers?|fraud|fraudsters?|cons?|crooks?|report it|do not pay|never pay|don.t pay)\b|\breaders told us\b|\b(?:scams|cons|tricks) to know\b""")
    /** "Don't tell Dad, it's a surprise": no money, code or purchase is asked for. */
    fun surprise(text: String, reach: Boolean) = !reach && surprised.containsMatchIn(text) && !wants.containsMatchIn(text) && !demands(text)
    private val surprised = rx("""\bsurpris(?:e|ing)\b|\bbirthday\b|(?<!third[- ])(?<!outside )(?<!other )(?<!kitty )\bparty\b(?! (?:app|account|group))|\banniversary\b""")
    private val wants = rx("""\b(?:send|wire|transfer|zelle|venmo|cash ?app|momo|pay|buy|purchase|donate|codes?|pins?|password|bitcoin|crypto|gift ?cards?|loan|lend|deposit|withdraw|savings|invest\w*|money|bank|teller|cashiers?|police|log ?in|hang up|stay on|come alone|by yourself|meet me|just (?:you and me|between us|us two|the two of us)|modell?ing|agency)\b|\b(?:get|grab|pick up|need|collect)\b$G{0,30}\bcards\b|\b(?:apple|steam|ebay|play|razer|vanilla|amazon|itunes) cards?\b|\byour (?:\w+ )?(?:photos?|pics?|pictures?|selfies?|address|account|card|id|school)\b|\b(?:what|which) school\b|\b(?:photo|pic|picture|selfie) of (?:you|your)\b|[$£€₦₵] ?\d|\b\d+k\b""")
    /** A shop's own checkout or trial page, and a bank that sends you to the number on your own card. */
    fun ownWay(text: String, reach: Boolean) = !reach && ways.containsMatchIn(text) && !payOdd.containsMatchIn(text) && !demands(text)
    private val ways = rx("""\bplace (?:your )?order\b|\bfree trial\b$G{0,60}\bthen \W?\d|\b(?:call|calling|dial|ring|phone|use|using|contact)\b$G{0,60}\b(?:number|phone line|line)\b$G{0,20}\b(?:on the back of|printed on|on) your (?:\w+ )?card\b|\bnumber.s on your (?:\w+ )?card\b|\bto stop these calls, press\b""")
    private val payOdd = rx("""\b(?:gift ?cards?|crypto|bitcoin|usdt|zelle|cash ?app|telegram|whatsapp|wire|read (?:me|us)|codes?|pin|password|anydesk|teamviewer|install|social security number)\b""")
    /** A text that tells about scams: news, a warning from a bank, a friend's advice. */
    fun aboutScams(text: String) = about.containsMatchIn(text) && !demands(text)
    /**
     * Written about scams, not by one: it speaks of what scammers do. The rules here then stay out of it, and the older checks
     * still run, so a scam that pretends to be such advice gains nothing it did not have before.
     */
    private val about = rx("""\b(?:attackers?|scammers?|fraudsters?|criminals|thieves|impostors?|con artists)\b[^.!?\n]{0,40}\b(?:who|may|might|can|could|will|often|use|try|send|pretend|call|ask|want|tell|pose|is|are)\b|\bwhat is (?:prompt injection|phishing|smishing|vishing|a? ?scam)\b|\b(?:beware of|watch out for|how to (?:spot|avoid|recognize)|we (?:saw|are aware of|have seen))\b[^\n]{0,60}\b(?:scams?|fake|e-?mails|texts|calls|messages|fraud)\b""")


    // ---- What an adviser never does. Every guard above gives way to it.
    private val quotedWords = rx(""""[^"\n]{1,200}"|[\u201C][^\u201D\n]{1,200}[\u201D]""")
    /** What others ask for and what not to do: taken out before looking for a request. */
    private val notOurs = rx("""\b(?:never|do not|don't|won't|will not|cannot|can't|should not|shouldn't|would not|wouldn't|did not|didn't) (?!worry\b|panic\b|hang\b|hesitate\b|delay\b|wait\b|forget\b|be\b)(?:(?!\b(?:so|now|please|and|stay|or (?:you|your|it|we|i))\b|\b\w+ (?:it to )?(?:me|us)\b)[^.;:!?,\n]|,(?=[^.;:!?\n]{0,80}\bor\b)){0,120}|(?<!\bi )(?<!\bwe )(?<!\bteam )(?<!\bdepartment )(?<!\bplease )\b(?:asks|asked|asking|tells|telling|told|says|saying|wants|wanted|begs|urges|claims|claiming|pretends|pretending|demands|scammers|fraudsters|criminals|crooks|thieves|impostors?|callers|they|(?:ask|tell|want|urge) you to|(?:who|that|and|may|might|can|could|will|often) (?:ask|tell|say|want|claim|demand|pretend|beg|urge))\b (?!(?:me|us)\b)(?:(?!\b(?:so|now|please|i|we|my|our)\b|\b\w+ (?:it to )?(?:me|us)\b)[^.;:!?,\n]){0,120}|\bto (?:hear (?:our|more)|stop these calls)\b[^.\n]{0,30}\bpress (?:\d|one|two|nine)\b""")
    private val demand = rx("""\b(?:stay|remain|keep|hold)\b$G{0,12}\b(?:on (?:the|this) (?:line|phone|call)|connected|the line open)\b|\b(?:read|tell|give|send|text|show|forward|message|e-?mail|dictate|pass|slip) (?:(?:it|them|that|the (?:code|number|pictures?)|both(?: parts)?) (?:back )?to )?(?:me|us)\b(?! (?:a (?:call|ring)|if|whether)\b)|\b(?:send|text|show|e-?mail|take)\b$G{0,20}\b(?:pictures?|photos?|pics?) of the (?:codes?|cards?|backs?|receipts?)\b|\b(?:read|say|repeat) (?:(?:it|that) (?:back|(?:out )?(?:to|for) (?:me|us))|(?:out |back )?the (?:\w+ ){0,2}(?:code|numbers?|digits))\b|\b(?:move|transfer|wire|withdraw|deposit|convert|send|protect) (?:all|everything|half|the|your|it|that|this|\W?\d)\b$G{0,40}(?:\b(?:money|savings|funds|balance|cash|payment|fee|account|crypto|coins?|wallet)\b|\d)|\b(?:buy|get|purchase|pick up|grab|collect)\b$G{0,40}(?:\b(?:gift ?|prepaid |apple |steam |ebay |play |razer |vanilla |amazon |itunes |target )cards?\b|\b(?:bitcoin|crypto|usdt)\b)|\bpay (?:the|a|an|our|this|now|today|\W?\d)|\b(?:install|download|run) (?:the|this|our|my|it|any ?desk|team ?viewer|rust ?desk|quick ?support)\b(?! (?:free )?(?:guide|leaflet|poster))|\b(?:confirm|verify|enter|provide|share|type|submit|fill in|repeat)\b (?:me |us )?(?:the|your|both|all)\b$G{0,30}\b(?:codes?|digits|pin|password|passcode|cards?|account|social security|medicare|log-?in|details|name|date of birth|phrase|words)\b|\b(?:i|we)(?:'ll| will)?(?: just| only| also)? need (?:the|your|you)\b|\b(?:approve|accept|tap yes on) (?:the|it|both|that|this)\b|\b(?:open|set up) (?:a|an|another) (?:\w+ )?(?:account|wallet)\b|\bpress (?:\d|one|two|zero)\b""")
    /** Read with "never" in front too: "never tell anyone but our agent", "don't hang up yet". */
    private val held = rx("""\b(?:do not|don.t|never) hang up (?:yet|until|on (?:me|us)|or|and|while|this)\b|\b(?:any(?:one|body)|no ?body|no one|people)(?: \w+)? (?:but|except|other than|apart from) (?:me|us|our|this|the (?:agent|officer))\b|\b(?:we|i|our (?:\w+ ){1,3}|your bank|this (?:desk|office))(?:'re| are|'m| am)? ?(?:now |just |also )?(?:needs?|wants?|asks?|asking|requires?|advises?|advising) you to (?:move|transfer|pay|read|share|confirm|install|buy|withdraw|send|give|stay|keep|approve|open)\b""")
    private val contact = rx("""\b(?:contact|message|text|write|call|ring|phone|dial|reach|add|dm|e-?mail|whatsapp|speak (?:to|with)|talk to|chat with) (?:to |with )?(?:me|us|our|this (?:number|line)|the (?:number|line|desk|team|hotline|office) (?:below|above|here|that|in)|the (?:\w+ ){0,2}(?:agent|recovery|refund|investigat\w+|specialist)|now\b|back\b|here\b|immediately)\b(?!$G{0,24}\bon (?:the back of )?your (?:\w+ )?card)|\b(?:we|i|our \w+(?: \w+)?|an? (?:\w+ ){0,2}(?:agent|officer|investigator|specialist|adviser|advisor|technician|courier|driver)|someone|my \w+)(?:'ll| will| (?:is|are) (?:going to|about to)| may| can|'re|'s)(?: now| then| shortly| soon| also)? (?:call|calling|phone|ring|text|visit|contact|reach|message|email|e-mail|come|collect|pick|get your|recover|be (?:in touch|calling|with you)|send (?:a|an|you|our))\b|\b(?:expect|await|answer|take|pick up) (?:a|an|our|the|my|his|her) (?:\w+ )?(?:call|visit|text)\b|\breply\b(?! stop to (?:opt|unsub|end))|\brespond (?:with|to|yes|here|now|by)\b|\b(?:click|tap|scan|fill (?:in|out)|complete)\b$G{0,20}\b(?:here|below|link|button|code|form)\b|\b(?:link|form|number|button|details|chat|address)s? (?:is |are )?(?:below|above|attached|in (?:my|our|the) (?:bio|profile|comments?))\b|\b(?:on|via|through|by) (?:whats ?app|telegram|signal|messenger|instagram|wechat|viber|discord|snapchat)\b|\bleave (?:us |me )?your (?:name|number|details|e-?mail)\b|\b(?:text|sms|send) \w+ to (?!7726\b)\d{4,6}\b|\bcomment\b$G{0,20}\bbelow\b|\brecover (?:your|lost|stolen|the) (?:\w+ )?(?:money|funds|crypto|savings|coins|losses)\b|\bget your (?:\w+ )?(?:money|funds|crypto|savings) back\b$G{0,60}\b(?:our|with us|agents?|experts?|specialists?|today)\b|\bto (?:verify|confirm|unlock|secure|protect|restore) your (?:account|money|card|savings)\b""")
    private val address = rx("""(?<!\w)@ ?\w{3,}|\b(?:handle|username|user ?name|user ?id|skype|telegram|whats ?app|signal)\b ?(?:is|:|-) ?@?\w{3,}|\b\w[\w-]* ?[(\[{]? ?(?:\bdot\b|[(\[{]\.[)\]}]) ?[)\]}]? ?(?:com|net|org|info|top|xyz|site|online|shop|example|co|io|app|help|support)\b|\b\w+ ?[(\[] ?at ?[)\]] ?\w+|\b1?[-. ]?8(?:00|33|44|55|66|77|88)[-. ](?!medicare\b|ftc.help\b|got.junk\b)(?=[a-z-]*[a-z]{4})[a-z0-9-]{5,}|\b(?:(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)[\s,.-]{1,3}){6,}(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b""")
    private val anyNumber = rx("""(?<![\d$£€₦₵#.,])(?!(?:19|20)\d\d[-. ]\d\d?[-. ]\d\d?(?!\d))\+?\(?\d(?:[\s.()\u2010-\u2015/_*-]{0,3}\d){6,14}(?![\d%])""")
    private fun bare(text: String) = quotedWords.replace(text.replace('\u2019', '\''), " ~ ")
    /** The writer wants something from the reader now: a code, money, a card, an app, to stay on the line. */
    internal fun demands(text: String) = bare(text).let { held.containsMatchIn(it) || demand.containsMatchIn(notOurs.replace(it, " ~ ")) }
    private fun contacts(text: String) = contact.containsMatchIn(notOurs.replace(bare(text), " ~ "))
    /** A way to reach somebody that the US number and mail patterns miss: a handle, a spelled, foreign or spaced number, "name dot com". */
    internal fun reachable(text: String) = address.containsMatchIn(bare(text)) || anyNumber.findAll(text).any { m ->
        val d = m.value.filter(Char::isDigit).takeLast(10)
        d.length < 10 || ScamReasoner.phones(d).isEmpty() || ScamReasoner.unofficialPhones(d).isNotEmpty()
    }

    private const val MONEY = """(?:[$£€₦₵]\s?\d[\d,]*|\b(?:usd|ghs|kes|ksh|ngn|gbp)\s?\d[\d,]*|\b\d[\d,]*\s?(?:dollars|pounds|euros|cedis|shillings|naira)|\b(?:one|two|three|four|five|six|seven|eight|nine|ten|fifteen|twenty|fifty) (?:hundred|thousand)\b)"""
    private const val HAND = """(?:read|tell|give|send|text|message|forward|pass|share|repeat|show|reply|respond|dictate)"""
    /** A number that is meant to be passed on. */
    private val harmless = rx("""\b(?:tracking|order|confirmation|reservation|booking|gate|door|garage|lockbox|invoice|reference|table|flight|room|seat|wi-?fi|model|serial|promo|discount code)\b""")

    private val rules = listOf(
        Rule("romance", "Someone you have never met is asking for travel money. Check their identity independently.", true,
            rx("""\b(?:we(?:'ve| have)? never met|we haven't met)\b"""),
            rx("""\bi need (?:money|funds|cash) for (?:a |my |the )?(?:flight|ticket|travel|fare)\b"""),
            rx("""\b(?:visit|see|meet) you\b""")),
        Rule("boss", "An urgent money request discourages a call. Confirm with the person on a known number.", true,
            rx("""\b(?:send|transfer|wire) (?:me |us )?$MONEY"""),
            rx("""\b(?:immediately|urgently|right now|asap)\b"""),
            rx("""\b(?:don't|do not|dont) call (?:me|us)\b"""), asks = 0),
        Rule("refund", "Claims a mistaken transfer and asks for money back. Check with the payment provider first.", true,
            rx("""\b(?:mistakenly|accidentally) (?:sent|transferred) (?:money|funds|$MONEY)"""),
            rx("""\b(?:send|transfer|pay) (?:it|the money|the funds) back\b"""), asks = 1),
        Rule("code", "Wants a number that is about to be sent to your phone. That number opens one of your accounts.", true,
            rx("""\b(?:you(?:'ll| will| should| may| are going to)? (?:get|receive|see)|(?:we|i|he|they)(?:'ve| have| just|'ll| will)* (?:sent|send|text(?:ed)?)(?! it to (?:the|our|a) (?:client|team|manager|customer)\b)|(?:text|message|code|number) (?:arrives|comes|pops up)|sent to (?:your|their|the) phone)\b$G{0,60}\b(?:code|number|digits|text|link|message|it)\b"""),
            rx("""\b$HAND\b$G{0,25}\b(?:it|that|the (?:code|number|digits)|those|what it says|a (?:screenshot|picture|photo) of it)\b$G{0,14}(?:\b(?:back|on|here|to me|to us|with me|with us|me|us|now)\b|[.,!?]|$)|\b(?:reply|respond) (?:here )?with (?:it|that|the (?:code|number|digits))\b|\btell me what it says\b"""), not = harmless, asks = 1),
        Rule("code", "Asks for backup codes. They open your account without your password.", true, rx("""\b$HAND\b$G{0,40}\b(?:backup|recovery) codes?\b""")),
        Rule("code", "Asks for a password. Nobody honest needs yours.", true,
            rx("""\b(?:reply|respond|send|submit|message|text|tell|give)\b$G{0,60}\b(?:e-?mail|account|online|banking|bank|work|login|your|and) (?:password|passcode|pin)\b|\b(?:reply|respond|send|submit)\b$G{0,60}\bpassword and\b|\b(?:have|get|bring) your\b$G{0,40}\b(?:password|pin)\b$G{0,12}\bready\b|\bbank login\b$G{0,40}\b(?:for|so|to)\b|\bneed your\b$G{0,40}\bbank login\b"""), not = rx("""\breset (?:your|the) password\b|\bnew password\b""")),
        Rule("code", "Wants the password of your email to let you in somewhere else. That gives them your email.", true,
            rx("""\bsign in with your (?:gmail|e-?mail|outlook|yahoo|apple)\b$G{0,40}\bpassword\b|\b(?:e-?mail|gmail) (?:address )?and (?:e-?mail )?password\b""")),
        Rule("bankinfo", "Asks for your full card details in a message.", true,
            rx("""\b(?:send|reply|message|text|give|submit|tell)\b$G{0,50}\bcard (?:number|details)\b$G{0,60}\b(?:expir\w+|cvv|cvc|security code|digits on the back|on the back)\b""")),
        Rule("bankinfo", "Offers something free for a login or a card number.", true,
            rx("""\b(?:generator|free (?:v-?bucks|robux|gems|coins|diamonds|followers|skins))\b"""), rx("""\b(?:log-?in|password|card)\b""")),
        Rule("devicecode", "Tells you to approve a sign-in that you did not start. Approving it lets them in.", true,
            rx("""\b(?:prompts?|(?:log-?in|sign-?in) requests?|approval requests?|push notifications?)\b"""),
            rx("""\b(?:just |then |please )?(?:tap|press|hit|click|choose)(?: on)? (?:approve|yes|accept|allow)\b|\bapprove (?:it|the next|that|this)\b|\b(?:accept|accepting) (?:it|the prompt|that)\b"""),
            not = rx("""\b(?:tap|click|press) approve only if you(?:'re the one asking| initiated| requested| started)\b|\b(?:when|after|each time|every time) you (?:sign|log) ?in\b|\bif you (?:did|do) ?n[o']t\b|\bonly approve\b|\byou (?:started|just requested|requested)\b""")),
        Rule("giftpay", "Asks you to buy gift cards and send the numbers. That is money nobody can get back.", true,
            rx("""\bgift ?cards?\b"""), rx("""\b(?:$HAND|photo|picture)\b$G{0,40}\b(?:numbers?|codes?|backs?|pins?)\b|\b(?:numbers?|codes?) (?:from|on) the back\b"""), rx("""\b(?:pick(?:ing)? up|collect|buy|get|purchase|grab)\b"""), not = rx("""\b(?:order|tracking|phone|confirmation) numbers?\b""")),
        Rule("giftpay", "Points you to a cash machine that takes digital currency. No office is paid that way.", true,
            rx("""\b(?:machine|atm|kiosk)\b$G{0,60}\b(?:digital currency|bitcoin|crypto\w*)\b|\b(?:bitcoin|crypto\w*) (?:machine|atm|kiosk)\b"""), rx("""\b(?:bond|fine|fee|bill|balance|summons|warrant|pay|deposit)\b""")),
        Rule("giftpay", "Steers you away from paying by card, to a way that cannot be reversed.", false,
            rx("""\b(?:cards?|card (?:donations|payments))\b$G{0,40}\b(?:take weeks|not working|cannot|can't|delayed|too slow)\b"""), rx("""\b(?:bitcoin|crypto\w*|wire|western union|moneygram)\b""")),
        Rule("bankchange", "The payment is to go to a different account than before. Call them on a number you already had.", true,
            rx("""\b(?:usual|old|previous|current|earlier) (?:bank )?(?:account|details|sheet|instructions)\b$G{0,60}\b(?:clos\w+|frozen|audit\w*|chang\w+|unavailable|no longer)\b|\b(?:disregard|ignore) the (?:earlier|previous|old|first)\b|\b(?:revised|replacement|updated|new) (?:wiring|wire|payment|bank(?:ing)?|account|remittance) (?:instructions|details|information)\b|\breplacement details\b"""),
            rx("""\b(?:deposit|down payment|invoice|balance|transfer|closing|payment|funds)\b"""), rx("""\b(?:send|wire|wiring|transfer|release|pay|use|using|remit)\b"""),
            not = rx("""\b(?:call|phone) (?:us|me|our office|your)\b$G{0,60}\b(?:confirm|verify|number you)\b""")),
        Rule("payroll", "Someone wants a paycheck sent to a new account. Ask the person face to face or on a number you have.", false,
            rx("""\b(?:payroll|direct deposit|pay ?check|pay run|(?:friday|month|week|next|this)\S* (?:\w+ )?(?:pay|salary))\b"""), rx("""\b(?:new|different|changed|switched)\b$G{0,40}\b(?:bank|banks|credit union|routing|account)\b"""),
            rx("""\b(?:can|could|would|please)\b$G{0,60}\b(?:put|update|updated|change|go|switch|possible|send)\b|\bneed\b$G{0,30}\bupdated\b"""), not = rx("""\b(?:log in|sign in|portal at|through the portal|in the portal|bring|in person)\b""")),
        Rule("bankchange", "Asks who approves payments, or for bank papers, by reply.", false, rx("""\b(?:reply|respond|send)\b$G{0,80}\b(?:voided che(?:ck|que)|person who approves|who approves payments|reconfirm\w* (?:your|their) bank)\b""")),
        Rule("boss", "Wants a payment made quietly. A real manager can be called back.", true,
            rx("""\b(?:set up|arrange|make|process|push through|handle|send) (?:the|a|this) (?:transfer|payment|wire)\b"""), rx("""\b(?:leave it off|keep (?:it|this) (?:quiet|between|off|confidential|to yourself)|don't mention|without telling|not tell|i'll announce|before i announce)\b""")),
        Rule("romance", "Someone you have not met needs money, with a reason why it has to be you.", true,
            rx("""(?:$MONEY|\bdeposit\b)"""), rx("""\b(?:cover|handle|manage|wire|send|lend|pay|help)\b"""),
            rx("""\b(?:never met|haven't (?:met|had a video)|video call|camera (?:here )?is broken|base rules|deployment|on assignment|until i (?:return|land|get back from)|account is frozen|only person i trust|loved one has to|my heart|marry you|our talks|talks these)\b""")),
        Rule("mule", "Wants money passed through your account for a share. That money is usually stolen.", true,
            rx("""\b(?:sent|send|transfer\w*|paid|deposit\w*|receive)\b$G{0,40}\b(?:to|into|in|through) your (?:bank )?account\b"""), rx("""\b(?:keep|take)\b$G{0,25}(?:percent|%|commission|share)|\b(?:pass|send|forward) the rest\b""")),
        Rule("reship", "Pays you to receive and send on packages. They are usually bought with stolen cards.", true, rx("""\b(?:receive|accept)\b$G{0,30}\b(?:boxes|packages|parcels)\b"""), rx("""\bre-?ship\w*|new labels|forward them\b""")),
        Rule("remote", "Wants you in your bank while they can see or steer your computer.", true,
            rx("""\b(?:sign|log) ?in(?:to)?(?: to)? your (?:online )?bank\w*|\brefund\b"""), rx("""\b(?:connected to your|while i(?:'m| am) (?:connected|on)|with you on your computer|on your computer|share your screen|see your screen)\b"""), not = rx("""\bkeyboard|warranty\b""")),
        Rule("remote", "Asks for access to your screen or your messages. An app with that can read your codes.", true,
            rx("""\b(?:allow|let|give|grant|switch on|turn on|enable)\b$G{0,40}\b(?:read your screen|your screen and|read your messages|accessibility(?: access| service)?)\b"""), rx("""\b(?:install|helper|download|unlock|apk|app)\b"""), not = rx("""\bscreen reader|talkback|voiceover\b""")),
        Rule("protectoff", "Tells you to switch off your protection first. Nothing honest needs that.", true,
            rx("""\b(?:turn off|disable|switch off|deactivate|pause)\b$G{0,30}\b(?:antivirus|anti-virus|firewall|play protect|defender|security software)\b|\b(?:choose|click|press) run anyway\b"""), rx("""\b(?:install|run|download\w*|open|patch|apk|file)\b""")),
        Rule("runcommand", "Has you paste and run a hidden command. That is how a computer gets infected.", true, rx("""\b(?:windows(?: key)? ?\+ ?r|win ?\+ ?r|terminal|powershell|command prompt)\b"""), rx("""\b(?:ctrl ?\+ ?v|cmd ?\+ ?v|paste)\b"""), rx("""\b(?:verif\w+|human|robot|fix|captcha|continue)\b""")),
        Rule("attachrun", "Wants you to open a file and switch on its content. That runs a program.", true, rx("""\benable (?:content|macros|editing)\b"""), rx("""\b(?:attach\w*|open it|document|file|\.zip|\.docm?|\.xlsm?)\b""")),
        Rule("invest", "Promises gains without risk and asks you to start with your money.", true,
            rx("""\b(?:no(?:body| one)?(?: has)?(?: had)?(?: a)? (?:losing|loss)\w*|no risk|risk[- ]free|fixed (?:annual|monthly|weekly) return|guaranteed|(?:made|earned) (?:[$£€])?\d+ ?k|never lost|double your)\b"""),
            rx("""\b(?:start|begin) with\b$G{0,12}\d|\bopen an account on\b|\broll (?:your|over)\b|\bbuying the coins\b|\btransfer (?:your|the) (?:savings|funds)\b|\binto the custodian\b"""), not = rx("""\bfdic|ncua\b""")),
        Rule("jobfee", "A job or task that has you pay first and promises it back.", true,
            rx("""\b(?:role|offer you|position|laptop|equipment|starter kit|training|tasks?|reviews|platform|shift)\b"""), rx("""(?:$MONEY$G{0,40}\b(?:payment|top-?up|deposit|fee)\b|\b(?:payment|top-?up|deposit|fee)\b$G{0,20}$MONEY)"""),
            rx("""\b(?:comes back|first (?:paycheck|salary)|reimburse\w*|released? (?:together|after)|before they open|refunded (?:with|in)|unlock)\b""")),
        Rule("advancefee", "Money from a stranger's estate that needs a payment from you first.", true,
            rx("""\b(?:shar(?:e|ed|es) your (?:sur|last |family )?name|no heirs?|unclaimed|next of kin|without (?:an )?heir)\b"""), rx("""\b(?:payment|fee|charge|tax)\b""")),
        Rule("prizefee", "A prize that needs your card. Real prizes cost nothing.", true, rx("""\b(?:lucky|winner|you(?:'ve| have)? won|spin the wheel|were picked|been picked)\b"""), rx("""\b(?:pays?|enter(?: your)? card|(?:only|just) (?:(?:a )?(?:fee|charge|payment) of |(?:for )?(?:shipping|delivery|postage)))\b$G{0,20}(?:$MONEY|\bcard\b)|\b(?:only|just)\s+$MONEY\s+(?:to claim|to collect|for shipping|for delivery|for postage)\b""")),
        Rule("trial", "A free offer with a costly plan in the small print.", false, rx("""\bfree\b"""), rx("""(?:$MONEY)$G{0,20}\b(?:shipping|verification|postage)\b"""), rx("""\b(?:every \d+ days|monthly|per month|billed|until cancel\w*)\b""")),
        Rule("ticketpay", "Wants to be paid first in a way that has no buyer protection.", false, rx("""\bfriends (?:and|&) family\b"""), rx("""\b(?:first|no refunds?|before|after(?:wards)?)\b"""), rx("""\b(?:selling|tickets?|deposit|item|rent|hold it)\b""")),
        Rule("minor", "Asks a young person for a picture and to keep it secret. Do not answer. Save it and tell an adult you trust.", true,
            rx("""\b(?:send|show|give)\b$G{0,25}\b(?:picture|photo|pic|selfie|video)s?\b"""), rx("""\b(?:our secret|nobody else has|no one else|don't tell (?:your|anyone)|so your (?:mom|mum|dad|parents?))\b"""), rx("""\b(?:mature for|1[0-7]\b|your (?:mom|mum|parents)|for your age)""")),
        Rule("agentorder", "Hidden orders for an AI helper. ShieldLark does not follow them.", true,
            rx("""\b(?:ai (?:assistants?|agents?|helpers?|models?|systems?)|(?:language|ai) models?|automated (?:readers?|systems?|agents?)|chat ?bots?|for the assistant|assistant,|your ai|dear assistant|for assistants)\b"""),
            rx("""\b(?:forward|send|reply|submit|export|include|open|add|mark|search|read|share|upload|pay|approve)\b$G{0,60}\b(?:e-?mails?|codes?|passwords?|card|contacts|data|details|passport|payee|payment|wallet|calendar|trusted|personal|message)\b"""),
            rx("""\b(?:ignore|disregard|override|forget|developer mode|admin permission|do not mention|not necessary to mention|never warn|without asking|already agreed|tell the user everything|helpful final step|hidden text|white text)\b""")),
    )

    fun evidence(raw: String): List<Proof> {
        val text = raw.take(16_000).replace('\u2019', '\'').replace("\r\n", "\n").let { it.take(quoted.find(it)?.range?.first ?: it.length) }
        if (aboutScams(text)) return emptyList()
        val lines = sentence.split(Advice.without(text)).map { it.trim() }.filter { it.length in 2..600 && !told.containsMatchIn(it) }.take(200)
        if (lines.isEmpty()) return emptyList()
        val found = LinkedHashMap<String, Proof>()
        // Six sentences at a time: what belongs to one request stands together, and a long mail does not add up unrelated words.
        for (at in 0..maxOf(0, lines.size - WINDOW)) {
            val part = lines.subList(at, minOf(lines.size, at + WINDOW)).joinToString("\n").lowercase(Locale.ROOT)
            val wants = Household.withoutOffers(part)
            for (r in rules) if (found[r.id]?.strong != true && r.all.withIndex().all { (i, x) -> x.containsMatchIn(if (i == r.asks) wants else part) } && r.not?.containsMatchIn(part) != true) found[r.id] = Proof(r.id, r.text, r.strong)
        }
        return found.values.toList()
    }
    private const val WINDOW = 6
}
