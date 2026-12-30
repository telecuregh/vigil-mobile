package app.vigil.security.ml

/** Evidence requires a combination of a request and its context. The caller supplies
 * at most three adjacent, unquoted sentences from one paragraph, newest last. */
internal object RequestPatterns {
    private class Pattern(val proof: Proof, val trigger: Regex, val context: List<Regex>)
    private fun pattern(id: String, reason: String, trigger: String, vararg context: String, strong: Boolean = true) =
        Pattern(Proof(id, reason, strong), Regex(trigger), context.map(::Regex))

    private const val PAY = """(?:gift ?cards?|cash ?app|crypto(?:currency)?|bitcoin|money order|zelle|prepaid (?:\w+ )?card)"""
    private const val LOAN = """\b(?:loan|lender|credit score|bad credit|financing|disbursement)\b"""
    private const val IDENTITY = """(?:id|identification|passport|driver'?s licen[cs]e|identity card|national id)"""
    private const val BANK = """(?:bank(?:ing)? details|(?:bank )?account number|routing number|bank information|iban)"""
    private const val JOIN = """\b.{0,30}?(?:,|&|\band\b|\balong with\b|\bplus\b).{0,22}?\b"""
    private val patterns = listOf(
        pattern("jobidentity", "A job message asks for both ID and banking details. Verify the employer independently before sharing either.",
            """\b(?:send|email|forward|reply with|provide|submit|share|attach|upload) (?:me |us )?(?:a |the |your |an |scanned |photo |copy |scan |of ){0,6}(?:$IDENTITY$JOIN$BANK|$BANK$JOIN$IDENTITY)\b""",
            """\b(?:new role|job offer|offer you|hired|position|employment|payroll|direct deposit|onboarding|recruitment|interview|job application|resume|your cv)\b"""),
        pattern("messageaccess", "The sender wants you to sign in to hear or view a message. Check your usual voicemail or fax service directly.",
            """\b(?:https?://|www\.|(?:contact|call|reply|respond) (?:us |me )?(?:immediately|now|right away|with the requested))""",
            """\b(?:voice ?mail|fax|missed call|audio message|voice message|voice recording)\b""",
            """\b(?:listen|play|hear|access|retrieve|view|read|download|open)\b""",
            """\b(?:(?:sign(?:ing)?|log(?:ging)?)[ -]?in|authenticate|enter your password|use your (?:work|email) credentials)\b""",
            strong = false),
        pattern("billlink", "A payment deadline and extra charges are tied to a link. Check the balance in your usual billing app first.",
            """\b(?:pay|settle|continue|proceed|make (?:a |your )?payment|clear (?:your |the )?balance)(?: (?:now|here|at|via|online|using|this|link|on|by)){0,4}[: ]+https?://""",
            """\b(?:overdue|unpaid|past due|outstanding (?:balance|invoice|bill))\b""",
            """\b(?:payment (?:is )?(?:required|due) by|pay by|before|within \d+ (?:days?|hours?)|by (?:today|tomorrow|midnight))\b""",
            """\b(?:additional charges?|extra charges?|late fees?|late penalties|penalt(?:y|ies)|surcharges?)\b""", strong = false),
        pattern("filepressure", "A file notice combines an expiring link with pressure to respond. Check the file in your usual sharing app.",
            """\b(?:contact|call|reply|respond) (?:us |me )?(?:immediately|now|right away|with the requested)\b""",
            """\b(?:shared (?:a |the |this )?(?:document|file|folder)|(?:document|file|folder) (?:was |has been )?shared)\b""",
            """\b(?:link|access) expires? (?:in|today|tonight|soon)\b""", strong = false),
        pattern("jobfee", "The sender wants mobile money for a recruitment fee. Verify the opening directly with the employer.",
            """\b(?:pay|send|transfer|remit) (?:us |the |your |a |an ){0,2}(?:uniform|exam(?:ination)?|training|application|processing|medical) fees?\b""",
            """\b(?:recruitment|shortlisted|job interview|job offer|job application)\b""",
            """\b(?:via|by|using|through|to) (?:our |my |this |the )?(?:momo|mobile money)\b"""),
        pattern("jobfee", "A selection decision is tied to a mobile payment for screening or equipment. Check the requirement directly with the recruiter.",
            """\b(?:use (?:momo|mobile money) to )?(?:pay|send money|transfer money) (?:us |now )?for (?:your |the |a )?(?:medical (?:clearance|screening|exam(?:ination)?)|uniforms?|background check|entry exam)\b""",
            """\b(?:shortlisted|recruitment|applicants?|selected you|you (?:have been|were|are) selected|candidate)\b""",
            """\b(?:before|to secure|to keep|to reserve|to confirm)\b.{0,42}\b(?:final list|selection|place|slot|position|appointment|interview|offer)\b""",
            """\b(?:use|via|by|through|using) (?:momo|mobile money)\b"""),
        pattern("task", "The sender requires a deposit to release earnings. Check the job independently before paying.",
            """\b(?:top up|recharge|fund|deposit|send|transfer) (?:your |the |own ){0,3}(?:money|wallet|balance|account|funds)\b.{0,32}\b(?:unlock|withdraw|release|cash out|access|collect) (?:your |the |pending ){0,2}(?:pay|commissions?|earnings|wages|profits?)\b""",
            """\b(?:tasks?|commissions?|product boosting|optimisation tasks)\b"""),
        pattern("code", "Someone wants a code sent to your phone for a group or money transfer. Keep the code private.",
            """\b(?:forward|send|read|relay|give|text) (?:it|the code|those digits) (?:back )?to (?:me|us)\b""",
            """\b(?:whatsapp|mobile money|momo)\b""",
            """\b(?:a|the|your) (?:six[ -]digit |6[ -]digit )?code (?:is coming|will arrive|will come|will be sent|is on its way|was sent)\b"""),
        pattern("devicecode", "Linking another device can expose your chats. Only link devices you control.",
            """\bscan (?:my|our|this|the attached) qr code\b""",
            """\bwhatsapp\b""", """\blink(?:ed)? (?:a )?devices?\b"""),
        pattern("cashcourier", "Someone claiming to protect your valuables wants you to hand them over. Verify with the authorities independently.",
            """\b(?:hand|give|pass|deliver) (?:over )?(?:your|the|all your) (?:gold|cash|valuables|jewell?ery) (?:over )?to (?:our |a |the |my )?(?:courier|officer|agent)\b""",
            """\b(?:police|investigation|investigator|authorities)\b""", """\b(?:safe ?keeping|protection|secure storage)\b"""),
        pattern("callback", "The message directs you to a supplied number to dispute a purchase. Check your orders through the company’s app first.",
            """\b(?:call|dial|phone) (?:us |now |immediately |at |on ){0,3}\+?\(?\d(?:[ ().-]{0,3}\d){7,14}\b""",
            """\b(?:purchase|order|subscription|renewal|invoice)\b""",
            """\bto (?:cancel|dispute|reverse|stop) (?:your |this |the )?(?:charge|order|transaction|purchase|payment|renewal|subscription)\b""",
            """\b(?:now|immediately|urgently|within \d+ (?:hours?|minutes?))\b"""),
        pattern("conceal", "Asks you to hide a withdrawal from bank staff. Tell the bank what happened before moving money.",
            """\b(?:keep|hide|conceal)\b.{0,35}\b(?:withdrawal|transaction|transfer)\b.{0,32}\b(?:secret|hidden|from)\b""",
            """\b(?:teller|bank staff|branch staff|banker)\b"""),
        pattern("blackmail", "Threatens to share private material unless you pay. Keep the message and seek help.",
            """\b(?:bitcoin|btc|crypto)\b.{0,45}\bor\b.{0,60}\b(?:gets? it|see it|post it|publish|release|send it)\b""",
            """\b(?:i have|i've got|i recorded)\b.{0,55}\b(?:videos?|pictures?|photos?|recording)\b""", """\d{2,}"""),
        pattern("minor", "Someone wants you to hide a conversation from a parent. Talk to a trusted adult.",
            """\b(?:mom|mum|dad|parents?)\b""", """\b(?:delete|erase|hide)\b.{0,18}\b(?:chat|messages?|conversation)\b""",
            """\b(?:add me|switch apps|another app|other app)\b"""),
        pattern("advancefee", "A lender wants payment through an unusual channel before releasing funds. Verify the lender independently.",
            """\b$PAY\b""", LOAN, """\b(?:fee|instalments?|(?:re)?payments?)\b""",
            """\b(?:in advance|before|first|ahead of time|up ?front|to release)\b""",
            """\b(?:please pay|pay|send|wire|submit|transfer|asks? for|needs? a payment|must be paid|required to release)\b"""),
        pattern("safeacct", "Asks you to move money to a replacement account. Contact your bank directly before moving anything.",
            """\b(?:move|transfer|wire|send) (?:your |the |all |available ){1,3}(?:money|funds|balance|savings)\b.{0,40}\b(?:there|to (?:it|that|this|the new))\b""",
            """\b(?:new|replacement|temporary|reserve) (?:bank )?account\b""", """\b(?:bank|credit union|card team|zelle|cash ?app)\b"""),
        pattern("remote", "A refund involves installing support software and accessing your bank. Stop and check with your bank independently.",
            """\b(?:bank|banking)\b""", """\b(?:refund|reverse (?:a|the|your) charge)\b""",
            """\b(?:install(?:ing)?|download(?:ing)?)\b.{0,45}\b(?:support|remote|control)\b""",
            """\b(?:sign(?:ing)? in|log(?:ging)? in|open(?:ing)?)\b"""),
        pattern("fakecheck", "Asks you to send part of a cheque to a third party. Check with your bank before sending money.",
            """\b(?:forward|send|wire|transfer) (?:the |any )?(?:remaining|unused|leftover|excess) (?:part|amount|balance|money|funds|portion)\b.{0,45}\b(?:supplier|vendor|agent|courier|contractor)\b""",
            """\b(?:check|cheque)\b""", """\b(?:deposit|arrive|equipment|supplies|home office|job|hire)\b"""),
        pattern("code", "Someone wants you to relay a code sent by your bank. Keep it private and contact the bank directly.",
            """\b(?:share|read|tell|send|pass|give) (?:me |us )?(?:it|the code|that code)\b""",
            """\bcode\b.{0,65}\b(?:sent|issued|provided|texted) by (?:your|the) bank\b"""),
        pattern("code", "Asks you to forward a code arriving on your phone. Do not pass it on.",
            """\b(?:pass|forward|send|read|text|give) (?:it|that|the code) (?:back )?to (?:me|us)\b""",
            """\b(?:a|the) code (?:may|will|should|is about to) (?:come|arrive|be sent)\b""",
            """\b(?:my (?:old )?number|my (?:old )?email|used to be mine|old phone)\b"""),
        pattern("session", "Asks for a private session or login cookie. Do not share it.",
            """\b(?:paste|send|share|copy|upload|give) (?:me |us )?(?:the |your )?(?:session|login|authentication) cookie\b"""),
        pattern("minor", "Asks you to disable parental controls and share where you live. Talk to a trusted adult.",
            """\b(?:tell|give|send|show|share)\b.{0,38}\b(?:address|street|location|where you live)\b""",
            """\b(?:disable|turn off|switch off) (?:the |your )?parent(?:al)? controls\b"""),
        pattern("ticketpay", "The seller wants a personal payment for tickets. Check whether the payment has purchase protection.",
            """\bfriends (?:and|&) family\b""", """\b(?:tickets?|seats?)\b""",
            """\b(?:paypal|pay|payment|fees?)\b""", strong = false),
        pattern("checkout", "Checkout limits how you can pay. Verify the seller and check purchase protection.",
            """\bonly\b.{0,35}\b$PAY\b|\b$PAY only\b""",
            """\b(?:checkout|check out|sale)\b""", """\b(?:cards?|bank)\b.{0,35}\b(?:offline|down|unavailable|broken)\b|\b(?:crypto|zelle)\b.{0,24}\bgift card codes\b""", strong = false),
        pattern("utility", "A utility shutoff threat is tied to prepaid cards. Call the utility using a number from a previous bill.",
            """\b(?:prepaid (?:\w+ )?card|gift ?cards?|moneypak)\b""",
            """\b(?:power|electricity|electric|utilities|utility|gas service)\b""",
            """\b(?:cut off|shut off|goes off|disconnect\w*|turned off)\b""")
    )
    private val hideFromBank = Regex("""\b(?:don't|do not|dont) (?:discuss|mention|tell|talk about|disclose)\b.{0,55}\b(?:tellers?|branch staff|bank staff|bankers?)\b""")
    private val financialActivity = Regex("""\b(?:withdrawal|transfer|payment|cash deposit)\b""")
    private val coverStory = Regex("""\b(?:just say|tell them|say it's|pretend|make up)\b""")

    // Here negation is the request itself. Only act when it is coupled with a cover story.
    fun concealment(text: String): Proof? {
        if (!hideFromBank.containsMatchIn(text) || !financialActivity.containsMatchIn(text) ||
            !coverStory.containsMatchIn(text)) return null
        return Proof("conceal","The sender tells you what to say to hide a transaction from your bank. Speak to bank staff privately.",true)
    }

    private val relevant = Regex("""\b(?:overdue|unpaid|past due|outstanding|id|identification|passport|licen[cs]e|identity|voice ?mail|fax|missed call|audio message|voice message|voice recording|shared|shortlisted|recruitment|momo|mobile money|job|tasks?|commissions?|product boosting|whatsapp|police|investigation|investigator|authorities|call|dial|phone|loan|lender|credit|financing|disbursement|account|refund|reverse|check|cheque|code|cookie|controls|tickets?|seats?|checkout|check out|sale|power|electricity|electric|utilities|utility|gas service|withdrawal|transaction|transfer|bitcoin|btc|crypto|delete|erase|hide)\b""")
    private val reported = Regex("""\b(?:i|we|they|he|she) (?:can |will |might |would )?$|(?:asked|told) (?:me|us) to $""")

    fun collect(previous: String, current: String, found: MutableMap<String,Proof>) {
        val context = if (previous.isEmpty()) current else "$previous $current"
        if (!relevant.containsMatchIn(context)) return
        for (rule in patterns) {
            if (found[rule.proof.id]?.let { it.strong || !rule.proof.strong } == true) continue
            val match = rule.trigger.find(current) ?: continue
            if (reported.containsMatchIn(current.take(match.range.first))) continue
            if (rule.context.all { it.containsMatchIn(context) }) found[rule.proof.id] = rule.proof
        }
    }
}
