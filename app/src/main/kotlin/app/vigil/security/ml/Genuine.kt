package app.vigil.security.ml

import app.vigil.security.core.Severity

/**
 * What genuine messages look like, kind by kind, and what a genuine sender never asks for. The same knowledge is used three times: a
 * message that reads like a scam and also asks for something no genuine sender asks for has two separate signs, which is enough for a
 * warning; the proof page compares each part of a message with the genuine version; and it tells the reader how to check. Collected from
 * what banks, carriers, tax offices, police and phone companies in many countries publish about their own messages. Pure Kotlin.
 */
internal object Genuine {
    /** [real]: how a genuine one looks. [never]: what a genuine one does not do. [way]: how to find out. */
    enum class Kind(val title: String, val real: String, val never: String, val way: String) {
        CODE("A one-time code", "It gives you a code, right after something you did yourself, and tells you to keep it to yourself.", "It never asks you to send, read out or forward the code.", "If you did not ask for a code, ignore it. Nobody needs it from you."),
        WALLET("A mobile money or payment app message", "It states the amount, a name, your new balance and a transaction number.", "It never asks for your PIN, never has you dial a code to receive money and never tells you to send money back.", "Look at your balance in the app or in the menu you always use."),
        BANK("A message from a bank", "It names an amount and the last digits of your card or account, and points to the bank's app or the number on your card.", "It never asks for a PIN, a password or a code, never has you move money to another account and never sends someone to collect a card.", "Open the bank's app, or call the number on the back of your card."),
        PARCEL("A delivery message", "It names the carrier, a tracking number and a time or a pickup point. Customs charges are paid at the door, at the office or on the carrier's own site.", "It never asks for a small fee or your address through an unknown link, and never has you pay a person.", "Type the tracking number on the carrier's own site."),
        ROAD("A toll, traffic fine or vehicle notice", "It comes by mail or in the official app, with your plate, the place and the date, and gives you weeks.", "It never sends a payment link with only hours left.", "Look up your plate on the official site, typed in by you."),
        AGENCY("A message from a tax office or a public agency", "It says that a letter or a message is waiting in your official account. The agency's site has an official address, such as .gov.", "It never asks for card details, a fee or a code to pay you a refund or a benefit.", "Sign in to your official account the way you always do."),
        POLICE("A message from the police, a court or a prosecutor", "They write letters or come in person, with a case number any police station can confirm.", "They never ask for money or savings, never keep you on a call and never tell you to keep it secret.", "Hang up and call the police on the public number."),
        POWER("A message from an electricity, gas or water company", "It names your account or meter number and gives you days or weeks to pay at the usual places.", "It never cuts you off within hours, never has you pay a person and never has you install an app from a link.", "Call the number on an old bill."),
        PHONE("A message from a phone company", "It is about your data, your credit or your bill, and points to the company's app, shop or short code.", "It never asks for a PIN, a code or the digits on your SIM card.", "Call the short number the company prints on its SIM card."),
        SIGNIN("An account or sign-in alert", "It comes from the company's own address, names a device or a place, and lets you check everything in the app.", "It never wants your password in a reply and does not threaten to delete everything within hours.", "Open the app yourself and look at the security page."),
        ORDER("An order, invoice or subscription message", "It names what you bought and an order number that you also find in your account.", "It never has you call a number to cancel a charge you do not know.", "Look at the orders in your own account and at your bank statement."),
        JOB("A job offer", "Real employers interview you, write from the company's own address and pay you.", "They never ask for a fee or a deposit, and never pay strangers by the day for liking videos or rating products.", "Look for the job on the company's own site."),
        FAMILY("A message from someone close to you", "Someone close can have a new number. They will not mind a call to the old one.", "They do not need money within the hour from a number you do not know and refuse a call.", "Call them on the number you already have."),
        MONEY("An offer of money", "You entered it or applied for it yourself, and it costs nothing to receive.", "Nobody honest wants a fee before paying out a prize, a grant, a loan or an inheritance.", "Ask someone you trust before you send anything."),
        INVEST("An investment offer", "A real provider is on the list of your country's financial regulator and says plainly that you can lose money.", "Nobody honest promises profits, and nobody honest finds customers in chat groups.", "Look the name up in the regulator's register."),
        MAIL("An ordinary message", "It says who writes and why, and its links go to the sender's own site.", "It does not need your passwords, codes or card details.", "Ask the sender in a way you already know."),
    }

    private fun rx(s: String) = Regex("(?i)$s")
    private const val G = """[^.!?\n]"""
    private val ABOUT: List<Pair<Kind, Regex>> = listOf(
        Kind.POLICE to rx("""\b(?:police|inspector|detective|prosecutor'?s?|sheriff|(?:arrest )?warrant|digital arrest|cyber (?:crime|cell|branch|bureau)|money laundering|investigator|public security|interpol|fbi|cbi|efcc|dci|pdrm|fia|nbi|bail|jury duty|court|gendarm\w+|central bank security)\b"""),
        Kind.CODE to rx("""\b(?:otp|one[- ]time (?:code|pass\w*|pin)|(?:verification|security|login|sign-?in|access|confirmation) code|\d{4,8} is your|your (?:\w+ ){0,2}code is)\b"""),
        Kind.PARCEL to rx("""\b(?:parcel|package|shipment|courier|deliver(?:y|ed)|redeliver\w*|customs|clearing agent|post office|letterbox|pick-?up point|tracking (?:number|app)|usps|ups|fedex|dhl|evri|dpd|royal mail|auspost|postnl|inpost|hongkong post|egypt post)\b"""),
        Kind.ROAD to rx("""\b(?:tolls?|toll road|traffic (?:fine|ticket|violation|challan)|challan|e-?zpass|sunpass|fastag|dvla|number plate|licen[cs]e (?:plate|disc)|vehicle (?:tax|registration)|speeding|parking (?:fine|ticket)|infringement|penalty charge|congestion|unpaid trip)\b"""),
        Kind.WALLET to rx("""\b(?:mo ?mo|mobile money|m-?pesa|fuliza|airtel money|orange money|ecocash|easypaisa|jazzcash|bkash|nagad|gcash|maya|paytm|phonepe|upi|google pay|gpay|telebirr|ewallet|cash ?app|venmo|zelle|paypal|pix|bizum|tikkie|paynow|promptpay|instapay|wallet|esewa|ez cash|interac|e-transfer)\b"""),
        Kind.FAMILY to rx("""^\W*(?:hi|hey|hello|hallo)?\W*(?:mum|mom|mummy|mommy|dad|daddy|papa|mama|grand(?:ma|pa|mother|father)|gran|nan)\b|\byour (?:grand)?(?:son|daughter|child|nephew|niece)\b|\bit'?s me\b"""),
        Kind.JOB to rx("""\b(?:job|hiring|hire|recruit\w*|remote work|part[- ]time|vacanc\w+|salary|per day|an? day|interview|work from home|online assistants?|resume|cv)\b"""),
        Kind.INVEST to rx("""\b(?:invest\w*|trad(?:e|er|ing)|signals|crypto\w*|bitcoin|btc|usdt|forex|profits?|returns)\b"""),
        Kind.MONEY to rx("""\b(?:won|winner|lottery|prize|grant|jackpot|inheritance|compensation|loan|reward|beneficiary|congratulations|stamp duty)\b"""),
        Kind.AGENCY to rx("""\b(?:irs|hmrc|cra|ato|sars|sassa|kra|gra|zra|fbr|iras|lhdn|tax (?:refund|agency|office|authority)|revenue|taxes|refund|benefits?|social security|medicare|ministry|government|immigration|passport|national id|ghana card|aadhaar|bvn|nin|cnic|emirates id|health (?:insurance|card)|gov\.\w+|mygov|absher|singpass|grants?|winter (?:fuel|heating))\b"""),
        Kind.POWER to rx("""\b(?:electricity|power (?:supply|officer|will)|gas (?:supply|connection)|water bill|meter|disconnect\w*|eskom|eversource|kplc|tneb|bses|meralco|utility)\b"""),
        Kind.BANK to rx("""\b(?:bank\w*|debit(?:ed)?|credited|a/c|acct|account ending|card ending|atm|credit card|debit card|statement|chase|wells fargo|barclays|hsbc|sbi|hdfc|icici|citi|santander|lloyds|natwest|sparkasse|rabobank)\b"""),
        Kind.PHONE to rx("""\b(?:sim(?: card| swap)?|airtime|data (?:bundle|pack|plan)|mobile number|your line|recharge|mtn|safaricom|airtel|vodafone|verizon|at&t|t-mobile|o2)\b"""),
        Kind.ORDER to rx("""\b(?:order|invoice|subscription|renew(?:al|ed)?|purchase|receipt|membership|charged)\b"""),
        Kind.SIGNIN to rx("""\b(?:account|password|sign(?:ed)? ?in|log ?in|mailbox|storage|verify|suspended|locked|unusual activity|new device)\b"""),
    )

    /** What kind of message this is, or claims to be. Never says that it is one. */
    fun kind(text: String): Kind {
        val t = text.take(2_500); val top = t.take(240)
        val n = ABOUT.map { (k, r) -> k to r.findAll(t).take(4).count() * 2 + r.findAll(top).take(3).count() }
        val best = n.maxBy { it.second }
        return if (best.second > 0) best.first else ScamWorld.about(Canon.plain(t)) ?: Kind.MAIL
    }

    // ------------------------------------------------------------------ what no genuine sender asks for

    /** [text]: what it does. [why]: what a genuine sender does instead. */
    class Never(val id: String, val text: String, val why: String, val rx: Regex)
    private const val PHONE = """(?:\+|00)?\d[\d ()-]{6,15}\d"""
    private const val SUM = """(?:(?:rs\.?|ksh|ghs|ugx|tsh|egp|aed|mad|rm|php|p|n|r|k|[$€£₦₹])\s?\d[\d,.]*|\d[\d,.]*\s?(?:dollars?|pounds?|euros?|cedis|naira|rand|shillings?|birr|baht|pesos?|rupees?|taka|kwacha|egp|k\b)?)"""
    private const val OFFICER = """(?:officer|agent|police(?:man)?|courier|detective|inspector|driver|colleague|investigator|someone)"""
    private const val SECRET = """(?:pin|m-?pin|otp|(?:\w+ )?codes?|passwords?|passcode|secret number|cvv|card number|(?:4|four|6|six|16|sixteen|20)[- ]?(?:digits?|numbers?|digit code))"""
    val NEVER: List<Never> = listOf(
        Never("n-secret", "Asks for a PIN, a code or card numbers", "No bank, wallet, phone company or agency ever needs these from you.",
            rx("""\b(?:tell|read|give|send|forward|reply|text|share|confirm|provide)\b$G{0,45}\b$SECRET\b|\b(?:dial|type|enter|press|put)\b$G{0,45}\b(?:your|and the|the)\b$G{0,12}\b$SECRET\b|\bread me (?:what|the)\b|\b(?:send|tell|give|forward|read)\b$G{0,20}\b(?:numbers?|code|digits) (?:you(?:'ll| will| just)?|that you|we|on your)\b|\bcall\b$G{0,40}\bwith the \d+ digits\b""")),
        Never("n-person", "Wants money sent to a person's number", "Companies and agencies are paid through their own app, a merchant number or a bill, never to a person.",
            rx("""\b(?:send|pay|deposit|transfer|return|refund)\b$G{0,60}\b(?:to|on|at|by \w+ to)\b(?: \w+){0,2} (?:mr\.? |mrs\.? |the officer (?:on )?|the (?:clearing )?agent (?:on )?(?:\w+ ){0,3})?$PHONE|\b(?:send|pay|deposit|transfer|return)\b$G{0,50}\bto (?:mr|mrs|ms)\.? \w+|\b(?:send|return|pay)\b$G{0,40}\bto this (?:number|till|account)\b""")),
        Never("n-fee", "Wants a fee before you get something", "A prize, a job, a loan, a grant or a refund never costs money first.",
            rx("""(?:\b(?:won|winn\w+|prize|lottery|promotion|loan|grant|approved|hiring|job|slot|recruitment|shortlisted|picked|chosen|selected|congratulations|release|claim|refundable|refund|in the bank for you|compensation|parcel|goods|package|box|gift|presents?)\b[^\n]{0,170}\b(?:pay|send|deposit|need|wants?)\b$G{0,15}$SUM$G{0,40}\b(?:fee|fees|tax|taxes|processing|registration|insurance|uniform|form|stamp duty|clearance|duty|certificate|visa|medical|protocol|training|activation|people only|first|release|claim|get it|interview)\b)|\b(?:pay|send|deposit)\b$G{0,12}$SUM$G{0,20}\b(?:processing|registration|insurance|clearance|activation|for the form|for tax|first for tax|for processing)\b|\brider needs $SUM""")),
        Never("n-move", "Wants you to move your money to protect it", "Your money is safe where it is. A bank or the police never have you move it, borrow it or hand it over.",
            rx("""\b(?:move|transfer|deposit|shift|take custody of)\b(?! the (?:closing|down|earnest))$G{0,50}\b(?:savings|balance|money|funds|loan|across)\b$G{0,60}\b(?:account|safe|protect\w*|reserve|while|audit|check\w*|verif\w*|government|officer|until|case)\b|\b(?:protected|safe|secure|reserve) account\b|\btake (?:the maximum |a |out a )?loans?\b$G{0,60}\b(?:first|deposit|hand)\b|\bmake (?:a )?pix to the\b|\b(?:cash send|send money)\b$G{0,40}\b(?:cancel|stop|reference|transaction)\b|\bto (?:cancel|stop) it\b$G{0,30}\b(?:do|make|send)\b$G{0,30}\b(?:send|pix|transfer|deposit)\b""")),
        Never("n-collect", "Sends someone to collect cards, cash or gold", "Nobody honest collects these at your door.",
            rx("""\b$OFFICER\b$G{0,50}\b(?:collect|pick(?:s|ed)? ?(?:them |it )?up|come (?:and|to)|fetch)\b|\b(?:put|leave|give|hand|pack)\b$G{0,30}\b(?:gold|jewel\w*|cash|cards?|savings|money)\b$G{0,50}\b(?:bag|$OFFICER)\b""")),
        Never("n-app", "Wants an app installed from a message, or your screen shared", "Apps come from Google Play. Nobody needs to see your screen to pay you or to help you.",
            rx("""\b(?:install|download)\b$G{0,60}(?:\.apk\b|\b(?:app|viewer|vneid|coretax)\b$G{0,40}\b(?:below|here|link|to (?:confirm|get|check|update|fix|view)|and (?:give|send)|i send)\b)|\badd our \w+ and install\b|\binstall\b$G{0,30}\bfrom the link\b|\binstall this app\b|\bshar(?:e|ing) (?:your|the) screen\b|\bopen the (?:remote|meeting) (?:tool|app|program)\b|\bremote tool\b""")),
        Never("n-police", "Police, a court or an agency threatens you or wants money", "They write letters or come in person. They never settle a case for money, by phone or in a chat.",
            rx("""\b(?:police|inspector|officer|prosecutor|sheriff|investigator|court(?! date|[^\n]{0,40}\bcourt date\b)|efcc|cbi|ministry|minister|central bank|bank negara|bukit aman|cyber \w+|interpol)\b[^\n]{0,190}\b(?:money laundering|laundering|drugs?|warrant|digital arrest|arrest\w*|terror\w*|illegal|clear your name|close the (?:file|case)|bond|picked up|settlement|loan is being taken|take a loan|criminal|custody of your|savings|complaint was filed|crime)\b|\b(?:crime scene|digital arrest|drugs? and money|illegal funds|illegal prescriptions|you missed jury duty)\b""")),
        Never("n-secrecy", "Tells you to keep it secret", "Only someone with something to hide needs that.",
            rx("""\b(?:tell no ?one|don'?t tell (?:any\w+|dad|mom|mum|your \w+|the (?:bank|branch|agent))|do not tell (?:any\w+|your \w+|the \w+)|not tell (?:any\w+|your family)|don'?t call the police|do not discuss|without telling|closed-door|confidential matter)\b""")),
        Never("n-family", "Someone close writes from another number and needs money", "The real person will not mind a call to the number you already have.",
            rx("""^\W*(?:hi|hey|hello|hallo)?\W*(?:(?:it'?s|its) \w+\W+)?(?:mum|mom|mummy|mommy|dad|daddy|papa|mama|grand(?:ma|pa|mother|father)|gran|nan)\b[^\n]{0,200}\b(?:(?:new|another|different|this) number|number (?:changed|is not working)|(?:mate|friend)'?s'? (?:phone|mobile)|(?:phone|mobile)(?:'s| is| fell| went| broke| screen)?\b$G{0,30}\b(?:broken?|cracked|toilet|water|washing|stolen|lost|locked)|cracked my screen|from a computer|arrested|accident|crash)\b[^\n]{0,220}\b(?:pay|send|transfer|money|bills?|rent|landlord|bail|ready|lend|card|pix|\d{3,})\b""")),
        Never("n-hostage", "Says someone you love is held or hurt and demands money", "Voices and stories are faked. Call that person first.",
            rx("""\b(?:we|i) (?:have|got|are holding) your (?:son|daughter|child|wife|husband|mother|father|family)\b|\byour (?:son|daughter|child|grandson|granddaughter|wife|husband|mother|father)\b$G{0,60}\b(?:accident|arrest\w*|caught|hospital|jail|custody|police|kidnap\w*)\b[^\n]{0,140}\b(?:send|pay|deposit|transfer|bail|need|cash|money)\b""")),
        Never("n-job", "Offers daily pay for simple tasks in a chat app", "Real employers interview people. They do not pay strangers for likes.",
            rx("""(?:\d[\d,.]*\s?(?:-|–|to|~)\s?[^\d\s]{0,3}\d[\d,.]*|\b(?:earn|make|get)\b$G{0,8}\d[\d,.]*)$G{0,25}(?:\b(?:per|a|an|each|/)\s?(?:day|hour|week)|daily)\b[^\n]{0,140}\b(?:whats ?app|telegram|viber|line|text|liking|like|likes|rate|rating|videos|group|message)\b|\b(?:lik(?:e|ing)|rat(?:e|ing)|review(?:ing|s)?)\b$G{0,30}\b(?:videos?|products?|hotels?|pages?)\b[^\n]{0,90}\b(?:earn|per day|daily|a day|pesos|\d{3,})\b""")),
        Never("n-profit", "Promises profits, or teaches trading in a chat group", "Nobody can promise a profit, and honest providers do not look for customers in chats.",
            rx("""\b(?:made|make|earned|earn|profit\w*|return\w*|gain\w*|guaranteed?|double)\b$G{0,40}(?:\d+ ?%|your money|\bsignals\b)[^\n]{0,140}|\b(?:signals|trading (?:group|class|tips)|vip group|free class)\b$G{0,60}\b(?:whats ?app|telegram|seats|join|start with)\b""")),
        Never("n-recover", "Offers to get lost money back for a fee", "This is a second scam on people who were already robbed.",
            rx("""\b(?:recover|gets? back|got back|locat\w+|found|trace\w*)\b$G{0,50}\b(?:stolen|lost|your)\b$G{0,30}(?:\b(?:crypto|btc|bitcoin|money|funds)\b)[^\n]{0,160}\b(?:tax|fee|pay|deposit|needed)\b""")),
        Never("n-shame", "Threatens to shame you in front of your contacts", "Paying only brings more demands. A real lender goes to court.",
            rx("""\b(?:post|send|share|show)\b$G{0,45}\b(?:picture|photos?|videos?|name|it)\b$G{0,30}\b(?:contacts|everyone|friends|family|facebook)\b|\b(?:recorded|filmed|watched) you\b$G{0,60}\b(?:camera|webcam|adult|pages|porn\w*)\b""")),
        Never("n-boss", "Wants an urgent payment to a new account and no questions", "Changed bank details are confirmed by a call to a number you already have.",
            rx("""\b(?:pay|transfer|wire|send)\b$G{0,60}\b(?:new|this|below) (?:supplier |bank |beneficiary )?account\b|\b(?:in a meeting|only message|can'?t talk)\b[^\n]{0,120}\b(?:pay|transfer|wire|gift cards?)\b|\bsign the (?:attached )?nda\b""")),
        Never("n-stuck", "A gift or parcel from a friend is stuck and costs money", "Nobody has to pay for a gift. The box does not exist.",
            rx("""\b(?:darling|dear|love|baby|honey|sweetheart)\b[^\n]{0,60}\b(?:box|gift|presents?|parcel|package|gold)\b[^\n]{0,100}\b(?:stuck|held|holding|customs|airport|agent|certificate|fee)\b""")),
        Never("n-return", "Says money reached you by mistake and wants it back", "Look at your real balance first. If money did come, only your bank or wallet reverses it.",
            rx("""\b(?:sent|send|transferred|recharged|credited)\b$G{0,60}\b(?:by (?:mistake|error)|mistakenly|instead of|wrong (?:number|person)|in error)\b[^\n]{0,160}\b(?:return|send|back|refund|reverse|transfer)\b|\b(?:mistakenly|by mistake)\b$G{0,60}\b(?:sent|recharged|credited)\b[^\n]{0,140}\b(?:return|send|back|refund)\b|\bthat money (?:was|is)\b$G{0,60}\bsend it back\b""")),
        Never("n-cancel", "Gives you a number to call about a payment or a card", "A real bank has you answer yes or no, or call the number on your card.",
            rx("""\b(?:did you|if not|not you|didn'?t|will be (?:deducted|charged)|to cancel|deactivated|(?:is|was|been) blocked)\b[^\n]{0,80}\b(?:call|ring|phone)\b[^\n]{0,50}$PHONE|\bwill be (?:deducted|charged)\b$G{0,60}\bunless you cancel\b""")),
        Never("n-seller", "Wants your card so that you can receive money", "Nobody needs your card to pay you.",
            rx("""\b(?:enter|put|fill in|type|give|send)\b$G{0,30}\b(?:your |the )?(?:bank )?card\b$G{0,50}\b(?:to )?(?:receive|get|claim)\b|\bcard\b$G{0,20}\bto receive\b""")),
        Never("n-computer", "Says your computer sent errors", "Microsoft and Apple never call or write about errors on a computer.",
            rx("""\byour (?:computer|pc|device|laptop)\b$G{0,40}\b(?:sent|sending|infected|virus|errors?|hacked)\b[^\n]{0,120}\b(?:call|technician|remote|support)\b""")),
        Never("n-dial", "Has you dial a code to receive or unblock money", "A code with your PIN sends money. It never brings any.",
            rx("""\b(?:dial|type)\b\s?[*#][\d*#]{2,}[^\n]{0,60}\b(?:pin|code|read me|follow|tell|direct)\b""")),
        Never("n-you", "Says you are in a photo or a video and gives a link", "Someone who knows you says who they are. The link leads to a fake sign-in page or an app.",
            rx("""\b(?:is (?:it|this|that) (?:really )?you|you (?:were|are) (?:mentioned |tagged )?in this|look what (?:happened|i found)|crazy video|your (?:photo|picture|video) is)\b[^\n]{0,80}(?:https?:|\w+\.\w{2,}/)""")),
        Never("n-gift", "Wants gift cards or their codes", "No company, agency, boss or friend in need is paid with gift cards. They are only for gifts.",
            rx("""\b(?:buy|get|purchase|pick up|grab|send|pay|settle|need|deposit|return)\b$G{0,70}\b(?:gift ?cards?|(?:itunes|steam|apple|google play|amazon|razer|vanilla|sephora|ebay|target|walmart|visa) (?:gift )?cards?|prepaid cards?|vouchers?)\b[^\n]{0,220}\b(?:codes?|scratch\w*|back|pictures?|photos?|numbers|pay you back|reimburse|pin|receipts?|fee|fine|release|bond|tax)\b|\b(?:pay|settle|paid|fine|bond|fee|difference|donat\w*|gift by)\b$G{0,60}\b(?:in|by|with|via|using|or)\b$G{0,14}\bgift ?cards?\b""")),
        Never("n-crypto", "Wants payment in cryptocurrency or at a bitcoin machine", "No agency, bank or company makes you pay in crypto. Nobody can get it back for you.",
            rx("""\b(?:pay|send|transfer|deposit|settle|withdraw|convert|put|donate|gift|rest)\b$G{0,70}\b(?:bitcoins?|btc|usdt|ethereum|eth|crypto(?:currency|currencies)?|tether|crypto kiosk|bitcoin (?:atm|machine))\b|\b(?:bitcoin|btc|usdt|crypto) (?:address|wallet address)\b""")),
        Never("n-wire", "Wants money wired, or sent through a money transfer office", "Money sent this way is gone within minutes. That is why scams ask for it.",
            rx("""\b(?:send|pay|transfer|donate|remit)\b$G{0,60}\b(?:western union|money ?gram|ria|world ?remit|cash ?app|zelle|by wire|via wire)\b|\bwire\b$G{0,14}(?:$SUM|the (?:money|funds|payment|amount|difference))|\bwire (?:today|this morning|before)\b""")),
        Never("n-inherit", "Tells you of money from someone who died, or wants you to pose as an heir", "A real estate lawyer writes by mail, can be found in the bar's directory and is paid by the estate, not by you.",
            rx("""\b(?:next of kin|unclaimed (?:funds?|deposit|estate|inheritance)|(?:only|sole|rightful) (?:beneficiary|heir)|possible heir|late (?:husband|client|uncle|father)\b$G{0,60}\b(?:left|deposit\w*|estate)|died\b$G{0,60}\bwithout a will|widow with cancer|stand as)\b|\b(?:barrister|audit department)\b[^\n]{0,240}\b(?:million|deposit|account of|estate|client)\b""")),
        Never("n-lottery", "Tells you that you won something you never entered", "You cannot win a lottery without a ticket, and real prizes cost nothing.",
            rx("""\b(?:won|winner of|winning|award(?:ed)? of|prize of|awarded)\b$G{0,60}(?:\bmillions?\b|\d[\d,.]*(?:m\b|,000,000)|\blottery\b|\bsweepstakes\b|\bjackpot\b)|\b(?:email|international|online) (?:lottery|sweepstakes)\b|\bwinnings?\b[^\n]{0,120}\b(?:claim|fee|agent|insured)\b|\byour (?:e-?mail|address|number)\b$G{0,40}\b(?:won|selected|picked|chosen)\b""")),
        Never("n-give", "Promises you a large sum of money", "Nobody gives a stranger a fortune by email.",
            rx("""\b(?:compensation|donat\w+|grant|fund|contract payment|invest|giving away|approved|cleared)\b$G{0,60}(?:[$€£]|usd|us\$)?\s?\d[\d,.]*\s?(?:m\b|million|,000,000)|\batm card\b$G{0,60}\b(?:loaded|worth|courier|million|fund|payment)\b""")),
        Never("n-check", "Has you deposit a check and pass the money on", "The check fails days later, and the money you sent was your own.",
            rx("""\bche(?:ck|que)\b[^\n]{0,80}\bdeposit it\b[^\n]{0,60}\b(?:send|forward|wire|transfer)\b|\b(?:deposit|cash)\b$G{0,20}\bche(?:ck|que)\b[^\n]{0,160}\b(?:send|rest|keep|transfer|buy)\b|\bkeep \d+ ?%$G{0,60}\b(?:send|rest|forward)\b""")),
        Never("n-papers", "Wants a copy of your ID or your bank details", "With these someone can open accounts in your name.",
            rx("""\b(?:send|reply|provide|forward|submit|contact)\b[^\n]{0,120}\b(?:copy of your (?:id|passport|driver\S*)|photo of your id|passport copy|bank (?:name|details)|account number|date of birth|occupation|social security number)\b""")),
        Never("n-press", "A recorded voice has you press a key about your benefits or your number", "Agencies write letters. A recorded call that threatens you is never genuine.",
            rx("""\bpress (?:1|one)\b""")),
    )
    /** Kinds of which the genuine one never has you pay, claim or register through a link in a message. */
    private val NO_LINK = setOf(Kind.PARCEL, Kind.ROAD, Kind.AGENCY, Kind.POWER, Kind.BANK, Kind.WALLET, Kind.POLICE, Kind.MONEY, Kind.PHONE)
    val LINKED = Never("n-link", "Has you pay, claim or confirm on a site that is not the official one", "Genuine senders of this kind point to their own site or app.", rx("$^"))
    private val WANTS = rx("""\b(?:pay(?:ment)?|fees?|fine|refund|rebate|claim|verif\w+|updat\w+|confirm|suspend\w*|block\w*|unpaid|overdue|outstanding|owed?|expir\w+|restor\w+|unlock|renew\w*|correct|register|redeem|settle|avoid|stop (?:it|this)|not you|incomplete|reschedule|rebook|reward|release|grant|discount|lodge|pick a)\b""")
    private const val SURE = 0.90f

    class Hit(val never: Never, val at: IntRange?)

    /** Everything in [text] that a genuine sender does not ask for. Advice ("never share your PIN") is no request. */
    fun hits(text: String, urls: List<UrlVerdict>): List<Hit> {
        // A warning about scams is no request. Only its own sentences are left out: a scam that begins with one still says what it wants.
        val t = asked(text.take(6_000))
        val signup = urls.isEmpty() && RoutineNotice.signupOnly(text)
        val out = NEVER.mapNotNull { n ->
            if (signup && n.id == "n-secret") return@mapNotNull null
            n.rx.find(if (n.id == "n-secret") Household.withoutOffers(t) else t)?.let { Hit(n, it.range) } }.toMutableList()
        val strange = urls.firstOrNull { it.reputationTier == "UNKNOWN" && !UrlAnalyzer.isPrivateHost(it.host) && !ScamReasoner.isGovHost(it.host) && BrandList.claimed(text)?.owns(it.host) != true }
        if (strange != null && kind(text) in NO_LINK && WANTS.containsMatchIn(t)) out += Hit(LINKED, text.indexOf(strange.url).takeIf { it >= 0 }?.let { it until it + strange.url.length })
        return out
    }

    /** [text] with its advice blanked out; every other character stays where it was. */
    fun asked(text: String): String = SENTENCE.replace(Advice.without(text.replace('’', '\''))) { m -> if (ADVISES.containsMatchIn(m.value)) " ".repeat(m.value.length) else m.value }

    /** Any concrete request at all. Honest messages have these every day, so it counts only beside a reading that is almost certain. */
    private val ANY = rx("""\b(?:pay|send|transfer|deposit|settle|return|provide|reply|respond|dial\b(?=$G{0,60}\b(?:choose|enter|follow|then|first|agent|pin)\b)|call|contact|whats ?app|telegram|message|click|visit|update|view your|view|download|install|register|apply|join|put in|save this|give|help(?: with)?|exchange|claim|speak to|fee|fees|clearance|training materials|pays?|make|turned)\b""")
    /** Something to act on: a sum, a number to call, a link, a chat app, or a person asking for help. */
    private val HOLD = rx("""\d{2}|\bhttps?:|\b[a-z0-9-]+\.(?:[a-z]{2,10})\b/?|\bwhats ?app\b|\btelegram\b|\bnew number\b|\bchanged (?:my )?number\b|\b(?:i )?need (?:your )?help\b|\bhelp me\b|\bphone (?:is )?(?:broke|died|fell|lost)""")
    /** Something that is over: paid, refunded, delivered. */
    private val SETTLED = rx("""\b(?:is|was|been) successful\b|\bhas been (?:credited|refunded|received|delivered)\b|\brefund (?:will be|has been) (?:processed|initiated)\b""")
    /**
     * What ties the request to a scammer: a site nobody knows, a private number or chat to write to, money before anything is received,
     * a code or card data to give, haste. "Your return is done: you owe $1,500" and "gotta pay a $150 fine" have none of these.
     */
    private fun linked(t: String, text: String, urls: List<UrlVerdict>): Boolean {
        if (urls.any { it.reputationTier == "UNKNOWN" && !UrlAnalyzer.isPrivateHost(it.host) }) return true
        return TIE.containsMatchIn(t) || Signs.Kind.PUSH in Signs.read(text, urls, "", "", false)
    }
    private val TIE = rx("""\bwhats ?app\b|\btelegram\b|\b(?:sms|text|call|contact|dial|number)\b$G{0,30}\+?\d[\d ()-]{6,}|\b(?:first|before|in advance|up ?front|half now|50 ?%|deposit|facilitat\w+|processing|registration|clearance|clearing|activation|file opening|fast-?track|certificate|to (?:receive|release|secure|reserve|claim|unlock|avoid|confirm) (?:it|your|the|this|a))\b|\b(?:card (?:number|details)|cvv|code|pin|otp|password|the number i|number to (?:our|my|the) agent|tan)\b|\bnew number\b|\bchanged (?:my )?number\b|\bphone (?:is )?(?:broke|died|fell|lost)|\bneed (?:your )?help\b|\b(?:tonight|today|tomorrow|now|asap|right away|before \d)\b|\bno experience\b|\bprofits?\b|\bcustoms?\b""")
    private const val CERTAIN = 0.982f

    /**
     * A message that reads like the scams Vigil learned from and asks for what no genuine sender asks for: two separate signs. How it
     * reads is judged by the reading model, so this says nothing about languages the model cannot read ([ScamWorld] does).
     */
    fun proof(text: String, read: Float?, urls: List<UrlVerdict>): Proof? {
        if (read == null || read < 0.6f || text.length > 1_500 || RECORD.containsMatchIn(text)) return null
        // A message whose only links go to sites Vigil knows leads to no scammer.
        if (urls.isNotEmpty() && urls.all { it.reputationTier != "UNKNOWN" && it.severity < Severity.MEDIUM }) return null
        val h = hits(text, urls).filter { it.never.id != "n-press" || kind(text).let { k -> k == Kind.POLICE || k == Kind.AGENCY || k == Kind.PHONE } }
        if (h.isEmpty()) {
            val t = asked(text)
            return if (read >= CERTAIN && text.trim().length >= 40 && ANY.containsMatchIn(t) && HOLD.containsMatchIn(t) && !SETTLED.containsMatchIn(text) && linked(t, text, urls) && t.count { it.isLetter() } * 2 > text.count { it.isLetter() } && !CODE_ONLY.containsMatchIn(text)) Proof("asks", ASKS, true) else null
        }
        return Proof("never-" + h.first().never.id.removePrefix("n-"), h.first().never.text, read >= SURE || h.size >= 2 && read >= 0.8f)
    }
    const val ASKS = "Reads almost exactly like known scams, and wants something from you"
    /** A one-time code the way services send it. */
    private val CODE_ONLY = rx("""\b(?:otp|code|pin)\b[^.\n]{0,24}\b\d{3}[ -]?\d{1,5}\b|\b\d{3}[ -]?\d{1,5}\b[^.\n]{0,24}\b(?:is (?:your|the)|otp|code)\b""")
    /** A record of a payment that was made, the way banks and wallets write it, and nothing asked after it. */
    private val RECORD = Regex("""(?i)^[^\n]{0,200}\b(?:new|current|available|avail\.?|avl\.?|closing) (?:\S+ )?(?:balance|bal)\b[^\n]{0,60}[\d.,]{3,}[^\n]{0,60}$""")
    /** The police, a bank or a friend telling people about scams. Not when it goes on to ask for something. */
    private val SENTENCE = Regex("[^.!?\\n]+[.!?\\n]*")
    private val ADVISES = Regex("""(?i)\bno such thing as\b|\b(?:scam|fraud) (?:alert|warning|tip|advice)\b|\bbeware of\b|\b(?:we|they|staff|officers?|police|bank|irs|ato|hmrc|[a-z]{2,12}) (?:will |would )?never (?:asks?|calls?|requests?|keeps?|comes?|sends?|texts?|threatens?)\b|\bif (?:anyone|someone|somebody|a (?:caller|friend|stranger))\b[^.\n]{0,40}\b(?:asks?|calls?|says?|claims?|tells?|threatens?|pretends?|offers?|wants?|texts?)\b[^.\n]{0,90}\b(?:hang up|disconnect|call|report|end the call|do not|don'?t|tell us)\b|\breport (?:such|suspicious|these) (?:calls|messages|texts)|\b(?:criminals|scammers|fraudsters|thieves) (?:pretend|pose|are|will|may|might|often|try|use|claim|send|call)\b|\b(?:ring|call|phone) (?:them|him|her|us|the bank)?\s?(?:back )?on (?:the|a) number (?:that )?you (?:already )?(?:have|had|know)\b""")
    fun of(id: String): Never? = NEVER.firstOrNull { "never-" + it.id.removePrefix("n-") == id } ?: LINKED.takeIf { id == "never-link" }
}
