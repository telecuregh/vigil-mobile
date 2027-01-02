package app.vigil.security.ml

import app.vigil.security.core.Severity
import java.util.Locale

/** One finding that proves a message is a scam. Strong proof alone is enough to warn you; weak proof only marks it "check this". */
data class Proof(val id: String, val text: String, val strong: Boolean)

/**
 * Where the text came from. [senderTrusted] is a verified company mail domain (its own template can still carry scam text,
 * like a PayPal invoice note); [forDocument] is text read from a file, where real letters and statements must not be flagged.
 */
data class ReasonContext(val senderDomain: String? = null, val senderTrusted: Boolean = false, val forDocument: Boolean = false)

/**
 * Rewrites a message into plain lowercase words before it is read, so the same scam is caught however it is typed:
 * look-alike letters and invisible characters, "I.R.S" / "I R S" / "1RS", in-word symbols ("p@y", "0we"),
 * texting shorthand ("u owe", "ur acct", "fom irs", "im"), curly quotes, and one-letter typos in agency names.
 */
internal object Canon {
    private val QUOTE = Regex("[‘’‚‛′`´]")
    private val DQUOTE = Regex("[“”„‟″]")
    private val DASH = Regex("[‐-―−]")
    private val DOTTED = Regex("""(?<![\p{L}\p{N}.])\p{L}(?:[.\-_*·•]\p{L}){1,5}\.?(?![\p{L}\p{N}])""")
    private val SPACED = Regex("""(?<![\p{L}\p{N}])\p{L}(?: \p{L}){2,4}(?![\p{L}\p{N}])""")
    private val ACRONYMS = setOf("irs", "fbi", "ssa", "ssn", "dhs", "dea", "doj", "ftc", "dmv", "cra", "kra", "gra", "hmrc", "uscis", "cbp",
        "usps", "ups", "dhl", "usa", "us", "atm", "otp", "pin", "cvv", "ice", "rmv", "bmv", "mva", "dps")
    private val AM_START = Regex("""(^|[.!?\n]\s*)am\s+""")
    private val TOKEN = Regex("""[\p{L}\p{N}@$!|]+""")
    private val LEET = mapOf('0' to "o", '1' to "il", '3' to "e", '4' to "a", '5' to "s", '7' to "t", '8' to "b", '@' to "a", '$' to "s", '!' to "i", '|' to "l")
    private val KEYWORDS = setOf("irs", "fbi", "ssa", "ssn", "dhs", "dmv", "tax", "taxes", "owe", "owed", "pay", "paid", "payment", "police", "sheriff",
        "court", "warrant", "arrest", "arrested", "jail", "refund", "social", "security", "medicare", "treasury", "revenue", "internal", "federal",
        "government", "agent", "officer", "debt", "balance", "gift", "card", "cards", "bitcoin", "crypto", "code", "codes", "pin", "password",
        "account", "bank", "verify", "suspend", "suspended", "legal", "lawsuit", "deport", "penalty", "toll", "tolls", "unpaid", "overdue", "prize",
        "winner", "claim", "reward", "link", "click", "urgent", "login", "paypal", "amazon", "apple", "chase", "netflix", "usps", "fedex", "ups",
        "dhl", "venmo", "zelle", "cashapp", "coinbase", "microsoft", "google", "walmart", "ezpass", "locked", "blocked", "fine", "fee", "fees")
    private val SHORT = mapOf("u" to "you", "ur" to "your", "urs" to "yours", "r" to "are", "im" to "i am", "pls" to "please", "plz" to "please",
        "plez" to "please", "msg" to "message", "msgs" to "messages", "txt" to "text", "acct" to "account", "accnt" to "account", "acnt" to "account",
        "govt" to "government", "gvt" to "government", "dept" to "department", "amt" to "amount", "bal" to "balance", "pmt" to "payment",
        "pymt" to "payment", "paymt" to "payment", "b4" to "before", "2day" to "today", "2nite" to "tonight", "tmrw" to "tomorrow", "2moro" to "tomorrow",
        "rn" to "right now", "frm" to "from", "fom" to "from", "fron" to "from", "thru" to "through", "ofc" to "office", "offc" to "office",
        "ofcr" to "officer", "lrs" to "irs", "oweing" to "owing", "ow3" to "owe")
    /** Agency and account words that are worth repairing when one letter is off ("Internal Revenu Service", "Socail Security"). */
    private val FUZZY = listOf("internal", "revenue", "service", "medicare", "medicaid", "treasury", "sheriff", "homeland", "immigration",
        "administration", "security", "social", "federal", "government", "department", "suspended", "penalty", "outstanding", "overdue")
    private val FUZZY_SKIP = setOf("warranty", "revenge", "treasure", "treasures", "securely", "medical", "medicate", "medicated", "services", "serviced", "servicer",
        "socials", "departments", "governments", "federally", "penalize")

    private val REPEAT_LETTERS = Regex("(\\p{L})\\1{2,}")

    /** Compatibility forms, invisible characters and look-alike letters, and padding like "urgentttt". Digits are never touched,
     *  so "555-0199" stays a phone number. */
    private fun base(text: String): String {
        val t = java.text.Normalizer.normalize(text, java.text.Normalizer.Form.NFKC)
        val sb = StringBuilder(t.length)
        for (c in t) {
            if (Character.getType(c) == Character.FORMAT.toInt()) continue
            val m = if (c == '€' || c == '£') null else TextNormalizer.CONFUSABLES[c]
            if (m != null) sb.append(m) else sb.append(c)
        }
        return REPEAT_LETTERS.replace(sb.toString(), "$1$1")
    }

    /** Lowercase text with compatibility forms and invisible characters removed but every script left as written, for reading
     *  Cyrillic, Greek, Arabic, Asian scripts and currency signs (see [ScamWorld]). */
    fun plain(text: String): String {
        val t = java.text.Normalizer.normalize(text, java.text.Normalizer.Form.NFKC)
        val sb = StringBuilder(t.length)
        for (c in t) if (Character.getType(c) != Character.FORMAT.toInt()) sb.append(c)
        return DASH.replace(DQUOTE.replace(QUOTE.replace(sb.toString(), "'"), "\""), "-").lowercase(Locale.ROOT).replace(Regex("[ \\t]+"), " ")
    }

    fun of(text: String): String {
        var t = base(text)
        t = QUOTE.replace(t, "'"); t = DQUOTE.replace(t, "\""); t = DASH.replace(t, "-")
        // Normalize again after lowercasing: some look-alike capitals (Cyrillic "І", Greek "Μ") only map once lowercased.
        t = base(t.lowercase(Locale.ROOT)).lowercase(Locale.ROOT).replace("gov't", "government").replace("w/ ", "with ")
            .replace("h&r", "hr").replace("h & r", "hr")
        t = DOTTED.replace(t) { m -> val j = m.value.filter { it.isLetter() }; if (j in ACRONYMS) j else m.value }
        t = SPACED.replace(t) { m -> val j = m.value.filter { it.isLetter() }; if (j in ACRONYMS) j else m.value }
        t = TOKEN.replace(t) { m -> fix(m.value) }
        // "am from irs ..." with the "I" dropped reads as "i am from irs ..."
        t = AM_START.replace(t) { it.groupValues[1] + "i am " }
        return t.replace(Regex("[ \\t]+"), " ")
    }

    private fun fix(tok: String): String {
        SHORT[tok]?.let { return it }
        if (tok.length in 2..24 && tok.any { it.isLetter() } && tok.any { it in LEET }) deleet(tok)?.let { return it }
        if (tok.length >= 6 && tok.all { it.isLetter() } && tok !in FUZZY_SKIP && tok !in FUZZY) {
            for (w in FUZZY) if (near(tok, w)) return w
        }
        return tok
    }

    private fun deleet(tok: String): String? {
        var vs = listOf("")
        for (c in tok) {
            val subs = LEET[c]
            vs = if (subs == null) vs.map { it + c } else vs.flatMap { v -> subs.map { v + it } }
            if (vs.size > 32) return null
        }
        return vs.firstOrNull { it in KEYWORDS }
    }

    /** Edit distance of at most one (one letter changed, added, dropped, or two neighbors swapped). */
    internal fun near(a: String, b: String): Boolean {
        if (kotlin.math.abs(a.length - b.length) > 1 || a == b) return false
        if (a.length == b.length) {
            val diff = a.indices.filter { a[it] != b[it] }
            return diff.size == 1 || (diff.size == 2 && diff[1] == diff[0] + 1 && a[diff[0]] == b[diff[1]] && a[diff[1]] == b[diff[0]])
        }
        val (s, l) = if (a.length < b.length) a to b else b to a
        var i = 0; var j = 0; var skipped = false
        while (i < s.length && j < l.length) {
            if (s[i] == l[j]) { i++; j++ } else { if (skipped) return false; skipped = true; j++ }
        }
        return true
    }
}

/** A company scammers pretend to be, with the web domains it really uses. */
internal class Brand(val label: String, names: String, val domains: Set<String>, private val native: List<String> = emptyList()) {
    private val any = Regex("""\b(?:$names)\b""")
    private val claims = listOf(
        // "Amazon: ...", "[Chase] ...", "USPS Alert ...", "PayPal Security ..."
        Regex("""^\W*(?:the\W+)?(?:$names)\b(?:\W*[:\-|>\])!]|\W*\n|\W+(?:alerts?|notice|notification|security|support|team|fraud|billing|account|services?|customer|update|reminder|message|here|express|pay|bank|card|delivery|shipping|tracking|courier|logistics|post|rewards?|prime|id|online|mobile|wallet|helpdesk|help desk)\b)"""),
        Regex("""\b(?:this is|we are|i am|calling from|writing from|message from|notice from|alert from|notification from|on behalf of)\W+(?:the\W+)?(?:$names)\b"""),
        Regex("""\b(?:from|by|via)\W+(?:the\W+)?(?:$names)\W+(?:support|security|team|customer (?:service|care|support)|fraud|billing|help ?desk|account|services|delivery|notifications?|alerts?)\b"""),
        Regex("""\b(?:your|ur)\W+(?:$names)\W+(?:[a-z]+\W+)?(?:account|id|order|package|parcel|shipment|delivery|card|subscription|membership|payment|wallet|profile|purchase|refund|balance|points|rewards?|plan|service|bill|invoice|transaction|transfer|login|password|storage|device|tag|pass)\b"""),
        Regex("""\b(?:$names)\W+(?:has|have|had|is|will)\W+(?:[a-z]+\W+)?(?:detected|noticed|locked|suspended|limited|restricted|flagged|blocked|disabled|charged|declined|paused|held|cancell?ed|terminated|frozen|deactivated|unable)\b"""),
        Regex("""\bdear\W+(?:$names)\W+(?:customer|user|member|client|subscriber|account holder|driver)\b"""),
    )
    /** [c] with this company's own name taken out. */
    fun without(c: String) = any.replace(c, " ")
    fun mentioned(c: String, p: String = c) = any.containsMatchIn(c) || (native.isNotEmpty() && ScamWorld.has(p, native))
    /** Claims to be the brand: an English claim form, or the brand's name in its own script at the start ("【佐川急便】", "[우체국]"). */
    fun claimed(c: String, p: String = c) = claims.any { it.containsMatchIn(c) } ||
        (native.isNotEmpty() && ScamWorld.hits(p.take(40), native).isNotEmpty()) || START.find(c)?.let { any.containsMatchIn(it.value) } == true
    private companion object { val START = Regex("""^\W*[^\n:]{0,40}?[:\]】]""") }
    fun owns(host: String): Boolean {
        val h = host.lowercase(Locale.ROOT).removePrefix("www.")
        return domains.any { h == it || h.endsWith(".$it") }
    }
}

/**
 * Reads a message the way a careful person would before calling it a scam: who it claims to be, what it wants you to do,
 * how it wants you to do it, and whether that fits the real sender. Real agencies, banks and companies have rules they never
 * break by text (the IRS never texts to demand payment, Social Security never suspends your number, a real company's link goes
 * to its own site, PayPal never puts a support number in an invoice note). Breaking one of those rules is proof.
 */
internal object ScamReasoner {
    /** Proof kinds a real friend or relative could plausibly send ("send me the code", "buy gift cards for Christmas"). */
    val PERSONAL = setOf("code", "giftpay", "reversal", "family", "remote", "secret", "bankchange", "payroll", "ssn", "bankinfo", "romance", "boss", "wording")

    /** Proof that stands even when the message really came through a trusted company's mail system. */
    val OVERRIDES_SENDER = setOf(DirectedRequest.SECRET, "prizecharge", "prizecode", "session", "conceal", "reroute", "qrlogin", "advancefee", "callback", "code", "remote", "blackmail", "gov", "ssnsuspend", "replyy", "safeacct", "cashcourier",
        "techsupport", "kidnap", "hitman", "verifyreal", "digitalarrest", "ussdpin", "walletprompt", "apk", "invitelink", "devicecode")

    /** True when every proof is one a real contact might send, so a message from a saved contact is only marked "check this". */
    fun personalOnly(ids: Collection<String>) = ids.isNotEmpty() && ids.all { it in PERSONAL }

    // ------------------------------------------------------------------ phone numbers
    /** Published customer-service numbers of big US companies and agencies. Any other number next to a "call us about this charge"
     *  story is the call-back scam, even inside a real PayPal or QuickBooks invoice. */
    private val OFFICIAL_NUMBERS = setOf(
        "8004321000", "8009359935", "8008693557", "8009505114", "8002274825", "8005284800", "8003472683", "8008722657", "8887622265",
        "8888426328", "8005318722", "8882211161", "8558124430", "8009691940", "8882804331", "8002752273", "8006927753", "8006427676",
        "8665797172", "8002758777", "8007425877", "8004633339", "8002255345", "8008291040", "8008294933", "8007721213", "8006334227",
        "8882378289", "8004335778", "8009220204", "8003310500", "8009378997", "8009346489", "8889087930", "8009256278", "8005913869",
        "8003338655",
        // chase.com, "Report fraud", December 2026
        "8009559060", "8665642262", "8007040285", "8003925749", "8008489136", "8003366675", "8002275151",
    )
    private val PHONE = Regex("""(?<![\d$])(?:\+?1[\s.\-]?)?\(?([2-9]\d{2})\)?[\s.\-]?(\d{3})[\s.\-]?(\d{4})(?!\d)""")
    private val LOOKALIKE_DIGIT = mapOf('o' to '0', 'i' to '1', 'l' to '1', '|' to '1', 's' to '5', 'b' to '8', 'z' to '2')

    /** 10-digit US numbers in the text, including ones disguised with letters ("1-8O8-5S5-0199"). */
    internal fun phones(c: String): Set<String> =
        PHONE.findAll(digitsFixed(c)).map { it.groupValues[1] + it.groupValues[2] + it.groupValues[3] }.toSet()

    /** Turns letters used as digits inside a number back into digits ("8O8" -> "808", "5S5" -> "555"). */
    private fun digitsFixed(c: String): String {
        val sb = StringBuilder(c)
        for (i in sb.indices) {
            val d = LOOKALIKE_DIGIT[sb[i]] ?: continue
            val prev = if (i > 0) sb[i - 1] else ' '
            val next = if (i + 1 < sb.length) sb[i + 1] else ' '
            val sep = "-.() "
            if ((prev.isDigit() && (next.isDigit() || next in sep || next in LOOKALIKE_DIGIT)) || (next.isDigit() && (prev.isDigit() || prev in sep))) sb.setCharAt(i, d)
        }
        return sb.toString()
    }
    internal fun unofficialPhones(c: String) = phones(c) - OFFICIAL_NUMBERS

    /** Numbers the message tells you to call (within a few words of "call", "dial", "contact"), minus real support lines. */
    internal fun calledUnofficial(c: String): Set<String> =
        CALLED_NUMBER.findAll(digitsFixed(c)).map { it.groupValues[1].filter(Char::isDigit).let { d -> if (d.length == 11) d.substring(1) else d } }
            .filter { it.length == 10 && it !in OFFICIAL_NUMBERS }.toSet()

    // ------------------------------------------------------------------ links
    private val SMISH_TLDS = setOf("xin", "cyou", "lat", "win", "today", "life", "info", "digital", "center", "support", "help", "run", "mom",
        "beauty", "hair", "skin", "makeup", "autos", "boats", "yachts", "homes", "motorcycles", "cn", "ru", "us.com", "su", "ink", "wang", "kim",
        "loan", "men", "date", "racing", "review", "stream", "download", "trade", "party", "science", "accountant", "faith", "cricket", "pro")
    /** Places where anyone can publish a page (and phishing kits often do). */
    private val USER_CONTENT = setOf("sites.google.com", "docs.google.com", "drive.google.com", "forms.gle", "storage.googleapis.com",
        "firebasestorage.googleapis.com", "notion.site", "wixsite.com", "weebly.com", "godaddysites.com", "webflow.io", "framer.website",
        "framer.app", "linktr.ee", "beacons.ai", "carrd.co", "typedream.app", "glitch.me", "replit.app", "000webhostapp.com", "blogspot.com",
        "canva.site", "tiiny.site", "ipfs.io", "dweb.link", "r2.dev", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "vercel.app",
        "netlify.app", "github.io", "herokuapp.com", "onrender.com", "fly.dev", "azurewebsites.net", "blob.core.windows.net", "s3.amazonaws.com",
        "cloudfront.net", "square.site", "myshopify.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "jotform.com", "typeform.com")
    private val IPV4 = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

    private fun userContent(host: String) = USER_CONTENT.any { host == it || host.endsWith(".$it") }
    internal fun isGovHost(host: String): Boolean {
        val h = host.lowercase(Locale.ROOT)
        val reg = UrlFeaturizer.registeredDomain(h)
        return reg.endsWith(".gov") || reg.endsWith(".mil") || GOV_SUFFIXES.any { h.endsWith(it) } || OFFICIAL_AGENCY_SITES.any { h == it || h.endsWith(".$it") }
    }
    /** Government domain endings around the world (only governments can register these). */
    private val GOV_SUFFIXES = listOf(".gov.uk", ".gc.ca", ".gouv.qc.ca", ".gov.au", ".govt.nz", ".gov.ie", ".gov.in", ".nic.in", ".gov.br", ".gob.mx", ".gob.es",
        ".gob.ar", ".gob.pe", ".gob.cl", ".gov.co", ".gob.ec", ".gouv.fr", ".gov.it", ".gov.pt", ".gv.at", ".admin.ch", ".bund.de", ".gov.pl", ".gov.za", ".gov.sg",
        ".gov.my", ".gov.ph", ".go.id", ".go.th", ".gov.vn", ".go.jp", ".go.kr", ".gov.cn", ".gov.hk", ".gov.tw", ".gov.ae", ".gov.sa", ".gov.qa", ".gov.kw",
        ".gov.bh", ".gov.om", ".gov.eg", ".gov.tr", ".gov.pk", ".gov.bd", ".gov.lk", ".gov.np", ".go.tz", ".go.ug", ".gov.rw", ".gov.zm", ".gov.zw", ".gov.et",
        ".gov.ma", ".gov.dz", ".gov.ng", ".gov.gh", ".go.ke", ".gov.jm", ".gov.tt", ".gov.il", ".gov.ru", ".gov.ua", ".gob.do", ".gob.gt", ".gob.hn", ".gob.sv")
    /** Official agency sites that don't use a government ending. */
    private val OFFICIAL_AGENCY_SITES = setOf("canada.ca", "tvlicensing.co.uk", "nhs.uk", "ameli.fr", "belastingdienst.nl", "overheid.nl", "digid.nl",
        "mijnoverheid.nl", "cjib.nl", "dgt.es", "agenciatributaria.es", "seg-social.es", "absher.sa", "rta.ae", "npci.org.in", "rbi.org.in", "revenuquebec.ca",
        "gosuslugi.ru", "nalog.ru", "turkiye.gov.tr", "elster.de", "bzst.de", "europa.eu", "service-public.fr", "impots.gouv.fr", "antai.gouv.fr")

    private fun allowlisted(u: UrlVerdict) = UrlFeaturizer.parse(u.finalUrl).let { UrlFeaturizer.isAllowlisted(it) && !userContent(it.host) }
    /** A link with something structurally wrong: flagged by the link check, a throwaway domain ending, a shortener, a free page host,
     *  a raw IP, punycode, a heavily hyphenated name, or a brand name inside a domain that isn't the brand's. */
    internal fun risky(u: UrlVerdict): Boolean {
        val p = UrlFeaturizer.parse(u.finalUrl)
        return u.severity >= Severity.MEDIUM || p.tld in UrlFeaturizer.BAD_TLDS || p.tld in SMISH_TLDS || p.host in UrlFeaturizer.SHORTENERS ||
            userContent(p.host) || HostNames.display(p.host).let { d -> d.count { it == '-' } >= 2 || HostNames.trick(d) != null } || IPV4.matches(p.host) ||
            BrandNames.imitated(p)
    }

    // ------------------------------------------------------------------ who it claims to be
    internal val BRANDS = listOf(
        Brand("Amazon", "amazon|amzn|prime video|amazon prime", setOf("amazon.com", "amazon.co.uk", "amazon.ca", "amazon.de", "amazon.in", "amzn.to", "a.co", "amazon.jobs", "aboutamazon.com", "primevideo.com", "amazonpay.com", "amzn.com")),
        Brand("Apple", "apple|apple id|icloud|itunes|apple pay|app store|imessage", setOf("apple.com", "icloud.com", "apple.co", "itunes.com")),
        Brand("PayPal", "paypal|pay pal", setOf("paypal.com", "paypal.me", "paypalobjects.com")),
        Brand("Venmo", "venmo", setOf("venmo.com")),
        Brand("Cash App", "cash app|cashapp|square cash", setOf("cash.app", "cash.me", "square.com", "squareup.com")),
        Brand("Zelle", "zelle", setOf("zellepay.com", "zelle.com")),
        Brand("Coinbase", "coinbase", setOf("coinbase.com")),
        Brand("Netflix", "netflix", setOf("netflix.com")),
        Brand("Microsoft", "microsoft|outlook|office 365|office365|microsoft 365|onedrive|sharepoint|hotmail|xbox|microsoft teams|windows defender|microsoft defender", setOf("microsoft.com", "live.com", "outlook.com", "office.com", "office365.com", "microsoftonline.com", "aka.ms", "onedrive.com", "1drv.ms", "sharepoint.com", "microsoft365.com", "xbox.com", "skype.com", "bing.com", "cloud.microsoft", "windows.com", "msn.com", "hotmail.com")),
        Brand("Google", "google|gmail|google pay|youtube|google play", setOf("google.com", "g.co", "goo.gl", "goo.gle", "gmail.com", "youtube.com", "youtu.be", "google.co.uk")),
        Brand("Facebook", "facebook|meta|instagram|whatsapp|messenger", setOf("facebook.com", "fb.com", "fb.me", "instagram.com", "whatsapp.com", "wa.me", "meta.com", "messenger.com", "facebookmail.com", "threads.net", "m.me")),
        Brand("USPS", "usps|us postal service|united states postal service|postal service|us post", setOf("usps.com")),
        Brand("UPS", "ups", setOf("ups.com")),
        Brand("FedEx", "fedex|fed ex", setOf("fedex.com")),
        Brand("DHL", "dhl", setOf("dhl.com", "dhl.de")),
        Brand("Chase", "chase|jpmorgan|jp morgan", setOf("chase.com", "jpmorganchase.com", "jpmorgan.com")),
        Brand("Wells Fargo", "wells fargo|wellsfargo", setOf("wellsfargo.com", "wf.com")),
        Brand("Bank of America", "bank of america|bofa", setOf("bankofamerica.com", "bofa.com", "ml.com")),
        Brand("Citi", "citi|citibank|citicards", setOf("citi.com", "citibank.com", "citicards.com")),
        Brand("Capital One", "capital one|capitalone", setOf("capitalone.com")),
        Brand("American Express", "american express|amex", setOf("americanexpress.com", "aexp.com")),
        Brand("Discover", "discover card|discover bank|discover", setOf("discover.com", "discovercard.com")),
        Brand("U.S. Bank", "us bank|usbank", setOf("usbank.com")),
        Brand("PNC", "pnc", setOf("pnc.com")),
        Brand("TD Bank", "td bank", setOf("td.com", "tdbank.com")),
        Brand("Navy Federal", "navy federal", setOf("navyfederal.org")),
        Brand("USAA", "usaa", setOf("usaa.com")),
        Brand("Truist", "truist", setOf("truist.com")),
        Brand("Chime", "chime", setOf("chime.com")),
        Brand("Walmart", "walmart|wal-mart", setOf("walmart.com", "wal-mart.com")),
        Brand("Costco", "costco", setOf("costco.com")),
        Brand("Target", "target", setOf("target.com")),
        Brand("Best Buy", "best buy|bestbuy|geek squad|geeksquad", setOf("bestbuy.com", "geeksquad.com")),
        Brand("eBay", "ebay", setOf("ebay.com")),
        Brand("Norton", "norton|nortonlifelock|lifelock", setOf("norton.com", "nortonlifelock.com", "lifelock.com")),
        Brand("McAfee", "mcafee", setOf("mcafee.com")),
        Brand("AT&T", "at&t|at & t|at and t", setOf("att.com", "att.net")),
        Brand("Verizon", "verizon", setOf("verizon.com", "vzw.com", "verizonwireless.com")),
        Brand("T-Mobile", "t-mobile|tmobile", setOf("t-mobile.com")),
        Brand("Xfinity", "xfinity|comcast", setOf("xfinity.com", "comcast.com", "comcast.net")),
        Brand("Spectrum", "spectrum", setOf("spectrum.com", "spectrum.net", "charter.com")),
        Brand("DoorDash", "doordash", setOf("doordash.com")),
        Brand("Uber", "uber|uber eats", setOf("uber.com", "ubereats.com")),
        Brand("Lyft", "lyft", setOf("lyft.com")),
        Brand("Airbnb", "airbnb", setOf("airbnb.com")),
        Brand("Booking.com", "booking com|booking", setOf("booking.com")),
        Brand("LinkedIn", "linkedin", setOf("linkedin.com", "lnkd.in")),
        Brand("Indeed", "indeed", setOf("indeed.com")),
        Brand("DocuSign", "docusign", setOf("docusign.com", "docusign.net")),
        Brand("Dropbox", "dropbox", setOf("dropbox.com")),
        Brand("Adobe", "adobe", setOf("adobe.com")),
        Brand("Intuit", "intuit|turbotax|turbo tax|quickbooks", setOf("intuit.com", "turbotax.com", "quickbooks.com")),
        Brand("Steam", "steam", setOf("steampowered.com", "steamcommunity.com")),
        Brand("Roblox", "roblox", setOf("roblox.com")),
        Brand("E-ZPass", "e-zpass|ezpass|ez pass|e zpass", setOf("e-zpassny.com", "ezpassnj.com", "ezpassva.com", "ezpassmd.com", "ezpassde.com", "e-zpassiag.com", "ezdrivema.com", "paturnpike.com", "ezpassme.com", "ohioturnpike.org", "riverlink.com", "getipass.com", "illinoistollway.com")),
        Brand("SunPass", "sunpass", setOf("sunpass.com")),
        Brand("FasTrak", "fastrak|fas trak", setOf("bayareafastrak.org", "thetollroads.com")),
        Brand("TxTag", "txtag", setOf("txtag.org")),
        Brand("NTTA", "ntta|tolltag", setOf("ntta.org")),
        Brand("Peach Pass", "peach pass|peachpass", setOf("peachpass.com")),
        Brand("I-PASS", "i-pass|ipass", setOf("getipass.com", "illinoistollway.com")),
        Brand("Home Depot", "home depot", setOf("homedepot.com")),
        Brand("Lowe's", "lowe's|lowes", setOf("lowes.com")),
        Brand("Disney+", "disney plus|disney", setOf("disneyplus.com", "disney.com")),
        Brand("Hulu", "hulu", setOf("hulu.com")),
        Brand("Spotify", "spotify", setOf("spotify.com")),
        Brand("Instacart", "instacart", setOf("instacart.com")),
        Brand("Robinhood", "robinhood", setOf("robinhood.com")),
        Brand("Binance", "binance", setOf("binance.com", "binance.us")),
        Brand("Kraken", "kraken", setOf("kraken.com")),
        Brand("MetaMask", "metamask", setOf("metamask.io")),
        Brand("Ledger", "ledger", setOf("ledger.com")),
        Brand("Trust Wallet", "trust wallet", setOf("trustwallet.com")),
        Brand("TikTok", "tiktok", setOf("tiktok.com")),
        Brand("Snapchat", "snapchat", setOf("snapchat.com")),
        Brand("X", "twitter", setOf("twitter.com", "x.com", "t.co")),
        Brand("Western Union", "western union", setOf("westernunion.com")),
        Brand("MoneyGram", "moneygram", setOf("moneygram.com")),
        Brand("Experian", "experian", setOf("experian.com")),
        Brand("Equifax", "equifax", setOf("equifax.com")),
        Brand("TransUnion", "transunion", setOf("transunion.com")),
        Brand("Ticketmaster", "ticketmaster", setOf("ticketmaster.com")),
        Brand("Temu", "temu", setOf("temu.com")),
        Brand("SoFi", "sofi", setOf("sofi.com")),
        Brand("Ally", "ally bank", setOf("ally.com")),
        // ---- outside the US: couriers, banks, wallets, telcos and services most used in scam texts ----
        Brand("Royal Mail", "royal mail|royalmail", setOf("royalmail.com", "royalmail.co.uk")),
        Brand("Evri", "evri|hermes", setOf("evri.com", "hermesworld.com", "myhermes.de", "hermes-europe.com")),
        Brand("DPD", "dpd", setOf("dpd.co.uk", "dpd.com", "dpd.de", "dpd.fr", "dpd.ie")),
        Brand("Parcelforce", "parcelforce", setOf("parcelforce.com")),
        Brand("GLS", "gls", setOf("gls-group.eu", "gls-group.com", "gls-us.com")),
        Brand("Canada Post", "canada post|postes canada", setOf("canadapost-postescanada.ca", "canadapost.ca", "postescanada.ca")),
        Brand("Purolator", "purolator", setOf("purolator.com")),
        Brand("Interac", "interac|e-transfer|etransfer", setOf("interac.ca")),
        Brand("Australia Post", "australia post|auspost", setOf("auspost.com.au")),
        Brand("Linkt", "linkt", setOf("linkt.com.au")),
        Brand("NZ Post", "nz post", setOf("nzpost.co.nz")),
        Brand("An Post", "an post", setOf("anpost.com", "anpost.ie")),
        Brand("India Post", "india post|indiapost", setOf("indiapost.gov.in")),
        Brand("Delhivery", "delhivery", setOf("delhivery.com")),
        Brand("Blue Dart", "blue dart|bluedart", setOf("bluedart.com")),
        Brand("SBI", "sbi|state bank of india|yono", setOf("sbi.co.in", "onlinesbi.sbi", "sbi", "onlinesbi.com", "sbicard.com")),
        Brand("HDFC Bank", "hdfc", setOf("hdfcbank.com", "hdfc.com")),
        Brand("ICICI Bank", "icici", setOf("icicibank.com")),
        Brand("Axis Bank", "axis bank", setOf("axisbank.com")),
        Brand("Kotak", "kotak", setOf("kotak.com")),
        Brand("Paytm", "paytm", setOf("paytm.com")),
        Brand("PhonePe", "phonepe", setOf("phonepe.com")),
        Brand("Airtel", "airtel", setOf("airtel.in", "airtel.com", "airtel.africa", "airtel.com.ng", "airtelkenya.com")),
        Brand("Jio", "jio", setOf("jio.com")),
        Brand("Correos", "correos", setOf("correos.es", "correosexpress.com", "correosdemexico.gob.mx")),
        Brand("CTT", "ctt", setOf("ctt.pt")),
        Brand("Poste Italiane", "poste italiane|posteitaliane|postepay|bancoposta", setOf("poste.it", "posteitaliane.it")),
        Brand("La Poste", "la poste|colissimo", setOf("laposte.fr", "laposte.net", "colissimo.fr", "labanquepostale.fr")),
        Brand("Chronopost", "chronopost", setOf("chronopost.fr")),
        Brand("Mondial Relay", "mondial relay", setOf("mondialrelay.fr", "mondialrelay.com")),
        Brand("Ameli", "ameli|carte vitale|assurance maladie", setOf("ameli.fr")),
        Brand("PostNL", "postnl", setOf("postnl.nl")),
        Brand("bpost", "bpost", setOf("bpost.be")),
        Brand("InPost", "inpost", setOf("inpost.pl", "inpost.eu", "inpost.co.uk")),
        Brand("Poczta Polska", "poczta polska", setOf("poczta-polska.pl", "pocztapolska.pl")),
        Brand("Correios", "correios", setOf("correios.com.br")),
        Brand("Nubank", "nubank", setOf("nubank.com.br", "nu.com.mx")),
        Brand("Itaú", "itaú|itau", setOf("itau.com.br")),
        Brand("Bradesco", "bradesco", setOf("bradesco.com.br")),
        Brand("Banco do Brasil", "banco do brasil", setOf("bb.com.br")),
        Brand("Caixa", "caixa", setOf("caixa.gov.br", "caixa.pt")),
        Brand("Mercado Libre", "mercado libre|mercado livre|mercado pago|mercadopago", setOf("mercadolibre.com.mx", "mercadolibre.com.ar", "mercadolibre.com", "mercadolivre.com.br", "mercadopago.com", "mercadopago.com.mx", "mercadopago.com.br")),
        Brand("CFE", "cfe", setOf("cfe.mx", "cfe.gob.mx")),
        Brand("Telcel", "telcel", setOf("telcel.com")),
        Brand("BBVA", "bbva", setOf("bbva.com", "bbva.mx", "bbva.es", "bbva.com.co", "garantibbva.com.tr")),
        Brand("Sparkasse", "sparkasse", setOf("sparkasse.de", "sparkasse.at")),
        Brand("Commerzbank", "commerzbank", setOf("commerzbank.de")),
        Brand("Postbank", "postbank", setOf("postbank.de")),
        Brand("Volksbank", "volksbank|raiffeisenbank", setOf("vr.de", "volksbank.de")),
        Brand("N26", "n26", setOf("n26.com")),
        Brand("Société Générale", "société générale|societe generale", setOf("societegenerale.fr", "sg.fr")),
        Brand("Crédit Agricole", "crédit agricole|credit agricole", setOf("credit-agricole.fr", "ca-paris.fr")),
        Brand("BNP Paribas", "bnp", setOf("bnpparibas.com", "mabanque.bnpparibas", "bnpparibas.fr")),
        Brand("HSBC", "hsbc", setOf("hsbc.co.uk", "hsbc.com", "hsbc.com.hk", "hsbc.com.mx")),
        Brand("Barclays", "barclays", setOf("barclays.co.uk", "barclays.com")),
        Brand("Lloyds", "lloyds", setOf("lloydsbank.co.uk", "lloydsbank.com")),
        Brand("NatWest", "natwest", setOf("natwest.com")),
        Brand("Halifax", "halifax", setOf("halifax.co.uk")),
        Brand("Santander", "santander", setOf("santander.co.uk", "santander.com", "santander.com.br", "santander.com.mx", "santander.es")),
        Brand("Monzo", "monzo", setOf("monzo.com")),
        Brand("Revolut", "revolut", setOf("revolut.com")),
        Brand("Wise", "wise|transferwise", setOf("wise.com")),
        Brand("TV Licensing", "tv licensing|tv licence", setOf("tvlicensing.co.uk")),
        Brand("NHS", "nhs", setOf("nhs.uk", "nhs.net")),
        Brand("O2", "o2", setOf("o2.co.uk")),
        Brand("Vodafone", "vodafone|telecel", setOf("vodafone.com", "vodafone.co.uk", "vodafone.de", "vodafone.es", "vodafone.it", "telecel.com.gh", "vodafone.com.gh")),
        Brand("RBC", "rbc|royal bank", setOf("rbc.com", "rbcroyalbank.com")),
        Brand("TD", "td canada|td bank", setOf("td.com", "tdbank.com")),
        Brand("Scotiabank", "scotiabank|scotia", setOf("scotiabank.com")),
        Brand("BMO", "bmo", setOf("bmo.com")),
        Brand("CIBC", "cibc", setOf("cibc.com")),
        Brand("CommBank", "commbank|commonwealth bank", setOf("commbank.com.au", "netbank.com.au")),
        Brand("ANZ", "anz", setOf("anz.com", "anz.com.au", "anz.co.nz")),
        Brand("NAB", "nab", setOf("nab.com.au")),
        Brand("Westpac", "westpac", setOf("westpac.com.au", "westpac.co.nz")),
        Brand("Telstra", "telstra", setOf("telstra.com.au", "telstra.com")),
        Brand("Optus", "optus", setOf("optus.com.au")),
        Brand("GCash", "gcash", setOf("gcash.com")),
        Brand("Maya", "maya app|maya account|maya wallet|paymaya", setOf("maya.ph", "paymaya.com")),
        Brand("BDO", "bdo", setOf("bdo.com.ph")),
        Brand("BPI", "bpi", setOf("bpi.com.ph")),
        Brand("LBC", "lbc", setOf("lbcexpress.com")),
        Brand("J&T", "j&t|j&t express|jnt", setOf("jtexpress.ph", "jet.co.id", "jtexpress.my", "jtexpress.sg", "jtexpress.vn")),
        Brand("Ninja Van", "ninja van|ninjavan", setOf("ninjavan.co")),
        Brand("Shopee", "shopee", setOf("shopee.com", "shopee.ph", "shopee.co.id", "shopee.com.my", "shopee.sg", "shopee.vn", "shopee.co.th", "shopee.tw", "shopee.com.br")),
        Brand("Lazada", "lazada", setOf("lazada.com", "lazada.com.ph", "lazada.co.id", "lazada.com.my", "lazada.sg", "lazada.vn", "lazada.co.th")),
        Brand("Tokopedia", "tokopedia", setOf("tokopedia.com")),
        Brand("Grab", "grab", setOf("grab.com")),
        Brand("Gojek", "gojek|gopay", setOf("gojek.com", "gopay.co.id")),
        Brand("SingPost", "singpost", setOf("singpost.com")),
        Brand("DBS", "dbs|posb|paylah", setOf("dbs.com.sg", "dbs.com", "posb.com.sg")),
        Brand("OCBC", "ocbc", setOf("ocbc.com")),
        Brand("UOB", "uob", setOf("uob.com.sg", "uobgroup.com")),
        Brand("Pos Malaysia", "pos malaysia|poslaju|pos laju", setOf("pos.com.my")),
        Brand("Maybank", "maybank", setOf("maybank2u.com.my", "maybank.com", "maybank.co.id")),
        Brand("CIMB", "cimb", setOf("cimb.com.my", "cimbclicks.com.my", "cimbniaga.co.id")),
        Brand("Japan Post", "japan post", setOf("japanpost.jp", "post.japanpost.jp", "jp-bank.japanpost.jp"), listOf("日本郵便", "郵便局", "ゆうちょ")),
        Brand("Sagawa", "sagawa", setOf("sagawa-exp.co.jp"), listOf("佐川急便", "佐川")),
        Brand("Yamato", "yamato|kuroneko", setOf("kuronekoyamato.co.jp", "yamato-hd.co.jp"), listOf("ヤマト運輸", "クロネコヤマト", "ヤマト")),
        Brand("Rakuten", "rakuten", setOf("rakuten.co.jp", "rakuten.com", "rakuten-card.co.jp"), listOf("楽天")),
        Brand("PayPay", "paypay", setOf("paypay.ne.jp")),
        Brand("Korea Post", "korea post|epost", setOf("epost.go.kr", "koreapost.go.kr"), listOf("우체국")),
        Brand("Coupang", "coupang", setOf("coupang.com"), listOf("쿠팡")),
        Brand("Kakao", "kakao|kakaotalk", setOf("kakao.com", "kakaocorp.com", "kakaobank.com"), listOf("카카오")),
        Brand("Naver", "naver", setOf("naver.com"), listOf("네이버")),
        Brand("KB Kookmin", "kb kookmin|kbstar", setOf("kbstar.com"), listOf("국민은행", "kb국민")),
        Brand("Shinhan", "shinhan", setOf("shinhan.com", "shinhancard.com"), listOf("신한")),
        Brand("SF Express", "sf express", setOf("sf-express.com", "sf-international.com"), listOf("顺丰", "順豐")),
        Brand("China Post", "china post", setOf("chinapost.com.cn", "ems.com.cn"), listOf("中国邮政", "中國郵政")),
        Brand("Alipay", "alipay", setOf("alipay.com", "alipay.hk"), listOf("支付宝", "支付寶")),
        Brand("WeChat", "wechat|weixin", setOf("wechat.com", "qq.com", "weixin.qq.com", "tenpay.com"), listOf("微信")),
        Brand("JD", "jd.com|jingdong", setOf("jd.com"), listOf("京东", "京東")),
        Brand("Taobao", "taobao", setOf("taobao.com", "tmall.com"), listOf("淘宝", "淘寶")),
        Brand("Sber", "sberbank|sber", setOf("sberbank.ru", "sber.ru", "sberbank.com"), listOf("сбербанк", "сбер")),
        Brand("T-Bank", "tinkoff|t-bank", setOf("tbank.ru", "tinkoff.ru"), listOf("тинькофф", "т-банк")),
        Brand("Gosuslugi", "gosuslugi", setOf("gosuslugi.ru"), listOf("госуслуги")),
        Brand("Russian Post", "pochta", setOf("pochta.ru"), listOf("почта россии")),
        Brand("Emirates Post", "emirates post", setOf("emiratespost.ae", "epg.gov.ae"), listOf("بريد الإمارات")),
        Brand("Aramex", "aramex", setOf("aramex.com"), listOf("أرامكس", "ارامكس")),
        Brand("Etisalat", "etisalat|e&", setOf("etisalat.ae", "eand.com", "eand.ae"), listOf("اتصالات")),
        Brand("Emirates NBD", "emirates nbd", setOf("emiratesnbd.com")),
        Brand("Saudi Post", "saudi post|spl", setOf("splonline.com.sa", "sp.com.sa"), listOf("البريد السعودي", "سبل")),
        Brand("STC", "stc pay|stc", setOf("stc.com.sa", "stcpay.com.sa")),
        Brand("Al Rajhi", "al rajhi|alrajhi", setOf("alrajhibank.com.sa"), listOf("الراجحي")),
        Brand("Absher", "absher", setOf("absher.sa", "moi.gov.sa"), listOf("أبشر", "ابشر")),
        Brand("PTT", "ptt kargo|ptt", setOf("ptt.gov.tr")),
        Brand("Yurtiçi Kargo", "yurtiçi|yurtici", setOf("yurticikargo.com")),
        Brand("Aras Kargo", "aras kargo", setOf("araskargo.com.tr")),
        Brand("Turkcell", "turkcell", setOf("turkcell.com.tr")),
        Brand("Ziraat", "ziraat", setOf("ziraatbank.com.tr")),
        Brand("MTN", "mtn|mtn momo|momo", setOf("mtn.com", "mtn.com.gh", "mtn.ng", "mtnonline.com", "mtn.co.ug", "mtn.co.za", "mtn.cm", "momo.mtn.com")),
        Brand("AirtelTigo", "airteltigo|at money", setOf("at.com.gh", "airteltigo.com.gh")),
        Brand("Safaricom", "safaricom|m-pesa|mpesa", setOf("safaricom.co.ke", "safaricom.com")),
        Brand("OPay", "opay", setOf("opayweb.com", "opay-inc.com")),
        Brand("PalmPay", "palmpay", setOf("palmpay.com")),
        Brand("Moniepoint", "moniepoint", setOf("moniepoint.com")),
        Brand("GTBank", "gtbank|gtco|guaranty trust", setOf("gtbank.com", "gtco.com")),
        Brand("Access Bank", "access bank", setOf("accessbankplc.com", "accessbank.com")),
        Brand("Zenith Bank", "zenith bank|zenith", setOf("zenithbank.com")),
        Brand("First Bank", "firstbank|first bank of nigeria", setOf("firstbanknigeria.com", "firstbank.com.ng")),
        Brand("UBA", "uba", setOf("ubagroup.com")),
        Brand("Ecobank", "ecobank", setOf("ecobank.com")),
        Brand("GCB Bank", "gcb", setOf("gcbbank.com.gh")),
        Brand("Equity Bank", "equity bank|equitel", setOf("equitybankgroup.com", "equitybank.co.ke")),
        Brand("KCB", "kcb", setOf("kcbgroup.com", "ke.kcbgroup.com")),
        Brand("Capitec", "capitec", setOf("capitecbank.co.za")),
        Brand("FNB", "fnb", setOf("fnb.co.za")),
        Brand("Standard Bank", "standard bank", setOf("standardbank.co.za", "standardbank.com")),
        Brand("Absa", "absa", setOf("absa.co.za")),
        Brand("Nedbank", "nedbank", setOf("nedbank.co.za")),
    )

    // Government. FED never contacts people by text to demand money; LOCAL (police, courts, DMV, toll agencies) sometimes texts reminders.
    private const val Q = """(?:(?:the|u\.?s\.?|us|usa|united states|federal|national|state|county|city|local|district|municipal|superior|regional|metro(?:politan)?|[a-z]{3,15} (?:county|state|city))\W+){0,3}"""
    private const val FED = """irs|internal revenue(?: service)?|(?:department of (?:the )?)?treasury(?: department| office)?|tax (?:office|department|authority|agency|bureau|board|collector|collections?(?: agency| department| unit)?|division|enforcement|administration|commission|police)|revenue (?:service|agency|department|office|authority|administration)|franchise tax board|social security(?! (?:number|numbers|no\b|#|card))(?: administration| office| department)?|ssa|medicare|medicaid|centers for medicare|fbi|federal bureau(?: of investigation)?|dea|drug enforcement(?: administration)?|homeland security|dhs|immigration and customs enforcement|ice (?:agents?|officers?|office|department)|immigration (?:office|department|services?|officers?|agents?|authority|authorities)|uscis|citizenship and immigration(?: services)?|border patrol|customs and border(?: protection)?|cbp|department of justice|justice department|doj|federal trade commission|ftc|(?:office of (?:the )?)?attorney general|u\.?s\.? marshals?(?: service)?|us marshals?(?: service)?|federal marshals?|department of education|federal student aid|student aid office|department of labor|unemployment (?:office|department|agency|commission)|hmrc|canada revenue(?: agency)?|cra|ghana revenue authority|gra|kenya revenue authority|kra|federal reserve|federal government|government (?:agency|office|department|official|grant|program|benefits?|relief)|federal (?:agency|agents?|grant|program|office|officials?|benefits?)"""
    private const val LOCAL = """police(?: department| dept| station| office| headquarters| officers?| unit)?|sheriff'?s?(?: office| department| dept)?|deputy|constable|state troopers?|highway patrol|marshal'?s? office|(?:district|county|superior|municipal|traffic|circuit|magistrate'?s?|family|small claims|state|city|federal|supreme|justice) court|court (?:clerk|office|house|system|services)|clerk of (?:the )?court|jury (?:duty|service|summons|commissioner|office)|dmv|bmv|mva|rmv|department of motor vehicles|motor vehicles? (?:department|division|agency|commission|services)|department of (?:public )?safety|department of transportation|dps|toll (?:authority|agency|enforcement|services?|department|road services?|collection|notice|payment)|tolling (?:authority|agency|services?)|parking (?:enforcement|authority|services|violations? (?:bureau|office|department))|(?:administrative )?penalty notice|(?:traffic|parking|toll) (?:tickets?|violations?|citations?) (?:notice|department|office|unit)|violation notice|road toll (?:notice|services?)"""
    private val FED_RX = Regex("""\b(?:$FED)\b""")
    private val LOCAL_RX = Regex("""\b(?:$LOCAL)\b""")

    private const val NOTICE = """(?:notice|alert|warning|message|notification|reminder|update|announcement)"""
    /** Each self-introduction form, and whether the words it spans must not be about a document ("this is the letter from the IRS"). */
    private fun selfRx(a: String) = listOf(
        // Opens with the agency's name: "IRS: ...", "Final notice from the IRS", "Dear taxpayer, the IRS has ...", "IRS you owe ..."
        false to Regex("""^\W*(?:(?:hello|hi|hey|greetings|attention|good (?:morning|afternoon|evening)|dear(?: [a-z]+){0,2})\W+)?(?:(?:final|official|urgent|important|last|formal|second|2nd|third|3rd)\W+)?(?:$NOTICE\W+)?(?:from\W+)?(?:[a-z]{2,15}\W+){0,2}?$Q(?:$a)\b(?=\W*(?:[:\-|>\])!]|\n|$)|\W+(?:(?:final|official|urgent|important|last|formal|penalty|violation|payment|collections?|tax|toll)\W+)?(?:$NOTICE|here|department|dept|office|agents?|officers?|division|unit|team|services?|system|portal|online|records?|has|have|is|will|requires|informs|confirms)\b|\W+(?:you|your|u|ur)\b)"""),
        // Opens as a notice from the agency: "This message is from the IRS", "The following notice is from Social Security"
        false to Regex("""^\W*(?:this|the following|this official|this is an? official)\W+(?:message|notice|text|notification|alert|communication|reminder)\W+(?:is\W+)?(?:from|by|on behalf of)\W+$Q(?:$a)\b"""),
        // Introduces itself: "this is (the) IRS", "I am IRS", "we are the Social Security office"
        false to Regex("""\b(?:this is|i am|we are|you are (?:speaking|chatting|talking|dealing) (?:with|to))\W+(?:(?:an?|the)\W+)?$Q(?:$a)\b"""),
        // ... or with a name or role in between: "this is Agent Brown with the FBI", "I am from IRS", "my name is John and I work for Medicare"
        true to Regex("""\b(?:this is|i am|we are|i work|we work|i'm calling|my name is(?: [a-z.'-]+){1,3},?(?: and)?(?: i am| i work)?)\W+(?:[a-z.'-]+ ){0,4}?(?:from|with|of|for|on behalf of|representing|working for|calling from)\W+$Q(?:$a)\b"""),
        // Agency name with a role: "IRS agent", "Social Security officer", "police officer Brown"
        false to Regex("""\b(?:$a)\W+(?:here|calling|speaking|writing|texting|agents?|officers?|officials?|representatives?|reps?|investigators?|inspectors?|special agents?|enforcement (?:officers?|agents?|unit|division|department)|collections?(?: department| unit| division| agents?| officers?)?|compliance (?:unit|division|department|officers?)|fraud (?:unit|team|department|division)|case (?:officers?|managers?|agents?|workers?)|criminal investigation(?: division| unit)?|legal (?:department|division|team))\b"""),
        // The agency acting on you: "the IRS has issued a warrant", "Social Security has suspended your number"
        false to Regex("""\b(?:$a)\W+(?:(?:has|have|had|is|are|will|would|just|now|already|officially|hereby|recently)\W+){1,3}(?:issued|filed|opened|flagged|frozen|froze|suspended|blocked|locked|seized|placed|selected you|chosen you|scheduled|initiated|assigned|trying to (?:reach|contact) you|contacting you|investigating you|suing you|charging you|looking for you|coming for you|requir(?:es|ing) you|notif(?:y|ies|ying) you|inform(?:s|ing)? you|reach(?:ed|ing)? out to you|sent you|attempt(?:ed|ing) to (?:reach|contact) you|unable to (?:reach|contact) you|approved (?:your|you)|determined (?:that )?you)\b"""),
    )
    private val FED_SELF = selfRx(FED)
    private val LOCAL_SELF = selfRx(LOCAL)
    private val YOUR_FED = Regex("""\b(?:your|ur)\W+(?:$FED)\W+(?:[a-z]+\W+)?(?:account|case|file|records?|number|balance|debt|bill|refund|benefits?|payment|profile|status|id|card|license|registration|claim|application|return|stimulus|taxes)\b""")
    private val THIS_IS_FROM = Regex("""^this is\W+(?:from|with|of)\b""")
    private val DEAR = Regex("""\b(?:dear|attention|attn)\W+(?:valued\W+)?(?:taxpayers?|citizens?|beneficiar(?:y|ies)|recipients?|claimants?|residents?|motorists?|drivers?|vehicle owners?|account holders?)\b""")
    private val DOC_WORDS = Regex("""\b(?:letter|notice|bill|mail|envelope|form|paper|paperwork|document|statement|check|screenshot|picture|photo|pic)\b""")

    // ------------------------------------------------------------------ what it asks for
    private val OWE = Regex("""\b(?:you|your (?:household|business|company|family|account))\W+(?:(?:still|now|currently|also|really|legally)\W+)?(?:owe|owes|owed|owing|have to pay|need to pay|must pay|are required to pay|are liable|are delinquent|have (?:an? )?(?:unpaid|outstanding|overdue|pending|past[- ]due|delinquent|remaining|unsettled))\b|\b(?:balance|amount|debt|tax(?:es)?|payment|sum|bill|penalt(?:y|ies)|fines?|fees?|tickets?|citations?|violations?|tolls?|dues|arrears|charges?)\W+(?:of\W+)?(?:[$]\s?[\d,.]+\W+)?(?:(?:is|are|was|were|remains?|still|now|currently)\W+){0,3}(?:owed|due|outstanding|overdue|unpaid|pending|past[- ]due|delinquent|in arrears|unsettled|not paid)\b|\b(?:unpaid|outstanding|overdue|delinquent|back|past[- ]due|owed|pending|remaining|unsettled)\W+(?:federal\W+|state\W+|income\W+|property\W+|toll\W+|traffic\W+|parking\W+)?(?:tax(?:es)?|balance|debt|amount|bill|payment|fines?|penalt(?:y|ies)|fees?|dues|arrears|tickets?|citations?|violations?|tolls?|charges?|invoice)\b|\btax\W+(?:debt|bill|balance|liability|lien|levy|arrears|owed|due|penalt(?:y|ies)|fraud|evasion|violations?|offen[cs]es?)\b|[$]\s?\d[\d,]*(?:\.\d+)?\W+(?:usd\W+)?(?:in\W+|of\W+)?(?:back\W+|unpaid\W+|overdue\W+)?(?:tax(?:es)?|debt|penalt(?:y|ies)|fines?)\b""")
    /** Money owed, said to the reader ("you owe", "you have unpaid taxes", "your tax balance is overdue"). */
    private val OWE_YOU = Regex("""\b(?:you|your (?:household|business|company|family|account))\W+(?:(?:still|now|currently|also|really|legally)\W+)?(?:owe|owes|owed|owing|have to pay|need to pay|must pay|are required to pay|are liable|are delinquent|have (?:an? )?(?:unpaid|outstanding|overdue|pending|past[- ]due|delinquent|remaining|unsettled|back))\b|\b(?:your|ur)\W+(?:(?:tax|taxes|irs|federal|state|account|toll|traffic)\W+){0,2}(?:balance|debt|bill|taxes|payment|amount|fine|penalty|ticket)\W+(?:[a-z$\d,.]+\W+){0,4}?(?:is|are|was|remains)\W+(?:now\W+|still\W+)?(?:due|overdue|past due|unpaid|outstanding|delinquent|in arrears)\b""")
    /** Someone passing on what the agency said ("the IRS says you owe..."), not the agency speaking. */
    private val RELAY = Regex("""\b(?:says|said|claims|claimed|told (?:me|us|him|her)|thinks|wrote|mentioned)\b""")
    private val AMOUNT = Regex("""[$]\s?\d|\b\d[\d,.]*\s?(?:k|dollars|usd|bucks)\b""")
    private val PAY = Regex("""\b(?:pay|send|settle|clear|resolve|wire|transfer|deposit|remit)\W+(?:(?:it|this|that|them|the|your|full|in full|amount|balance|money|fine|penalty|debt|bill|sum|fee|fees|dues|payment|taxes|tax|toll|tolls|ticket|now)\W+){0,4}(?:now|today|tonight|immediately|asap|right away|at once|within|before|by|or|to avoid|to (?:stop|prevent|cancel|clear|lift|remove|resolve|settle|release|unlock|reactivate|restore))\b|\bpayment\W+(?:is\W+|was\W+)?(?:required|due|needed|overdue|past due|expected|mandatory|must be made)\b|\bmake\W+(?:an?\W+|the\W+|your\W+)?(?:immediate\W+|full\W+)?(?:payment|pay)\b|\b(?:pay|send)\W+(?:[a-z]+\W+){0,3}?[$]\s?\d""")
    private val PAY_NOW = Regex("""\b(?:pay|send|settle|clear|resolve|post|wire|transfer)\b[^.\n]{0,40}\b(?:now|today|tonight|immediately|asap|right away|at once|within \d+ ?(?:hours?|hrs?|h|minutes?|mins?|days?)|before (?:midnight|tomorrow|the end of (?:the )?day|end of day|5 ?pm|noon))\b|\bto (?:avoid|prevent|stop)\W+(?:(?:an?|the|your|being|any|further|additional|immediate)\W+){0,3}(?:arrest|jail|prison|warrant|prosecution|charges|detention|deportation|suspension|license suspension|legal action|court|penalt(?:y|ies)|late fees?|additional fees?|collections?|towing|impound|booting)\b|\b(?:clear|cancel|lift|remove|resolve|drop|recall|quash|dismiss)\W+(?:(?:the|your|this|an?|any)\W+)?(?:arrest\W+|bench\W+)?warrants?\b|\b(?:pay|post)\W+(?:(?:the|your|his|her|their|a)\W+)?(?:bail|bond)\b""")
    private val THREAT = Regex("""\b(?:warrants?|arrest(?:ed)?|jail|prison|custody|handcuff\w*|deport\w*|prosecut\w*|indict\w*|lawsuits?|law suits?|sue you|suing you|legal action|legal proceedings?|court action|criminal (?:case|charges?|complaint|investigation|proceedings|record)|police (?:will|are|is|have been|has been) (?:\w+\W+)?(?:come|coming|sent|dispatched|on (?:the|their) way|notified|informed)|seiz(?:e|ed|ure)|confiscat\w*|garnish\w*|levy|liens?|credit (?:score|rating|report) (?:damage|impact|drop|will be)|collection agency|sent to collections)\b|\bwill\W+be\W+(?:(?:immediately|permanently|automatically|temporarily)\W+)?(?:suspended|revoked|frozen|terminated|cancell?ed|blocked|seized|garnished|arrested|sued|prosecuted|deported|detained|charged|locked|closed|disabled|deactivated|impounded|towed)\b|\b(?:your|ur)\W+(?:[a-z]+\W+){0,3}?(?:account|ssn|social security number|number|benefits?|licen[cs]e|driving privileges?|registration|passport|visa|green card|status|refund|bank account|assets|property|wages?|salary|card|vehicle|car|plates?)\W+(?:[a-z]+\W+){0,2}?(?:(?:has|have|had)\W+been|was|were|is|are|will be|has|have)\W+(?:[a-z]+\W+)?(?:suspend\w*|revok\w*|terminat\w*|cancel\w*|block\w*|disabl\w*|frozen|freez\w*|seiz\w*|garnish\w*|lock\w*|clos(?:ed|ing)|flag\w*|deactivat\w*|impound\w*)|\bsuspension of (?:your|ur)\b""")
    private val LURE = Regex("""\b(?:refunds?|rebates?|stimulus|relief(?: payment| fund| check)?|grants?|benefits?|reimbursements?|compensation|settlements?|unclaimed (?:funds|money|property|refunds?|payments?)|tax credits?|economic impact payments?|cash award|payout)\b[^.\n]{0,60}\b(?:pending|approved|available|waiting|ready|on hold|issued|unclaimed|eligible|qualif\w*|due to you|in your name|been (?:approved|issued|processed|released|credited)|expires?|will expire|awaiting)\b|\b(?:claim|receive|get|collect|redeem|release|accept|apply for)\W+(?:your\W+|the\W+|an?\W+)?(?:[a-z]+\W+)?(?:refunds?|rebates?|stimulus|grants?|benefits?|money|payments?|funds|compensation|reimbursements?|tax credits?|cash)\b|\b(?:you|u)\W+(?:are|have been|were|r|'re)\W+(?:[a-z]+\W+)?(?:eligible|qualified|approved|selected|chosen)\W+(?:for|to receive|to get)\b|\b(?:you (?:are due|have|are owed|are entitled to)|there is)\W+(?:an?\W+)?(?:[a-z]+\W+)?(?:tax\W+)?(?:refunds?|rebates?|reimbursements?|stimulus|grants?)\b|\b(?:refunds?|rebates?)\W+of\W+(?:[$£€]|r\$|rs|ghs|kes|ksh|cad|aud)""")
    private val ACTION = Regex("""\b(?:claim|click|tap|verify|confirm|update|provide|submit|apply|reply|respond|call|dial|visit|go to|open|log ?in|sign ?in|fill|complete|enter|download|register|contact)\b""")
    private val INFO = Regex("""\b(?:verify|confirm|update|provide|send|share|give|reply with|enter|submit|re-?enter|validate|send us|text us|tell us)\W+(?:us\W+|me\W+)?(?:your\W+|ur\W+|the\W+)?(?:full\W+)?(?:ssn|social security (?:number|no|#)|social|identity|personal (?:info|information|details|data)|bank(?:ing)? (?:details|info|information|account|login|card)|card (?:number|details|info)|date of birth|dob|birth ?date|tax id|itin|ein|account (?:number|details|info)|routing (?:number|no)|medicare (?:number|card|id)|driver'?s licen[cs]e|passport|security code|pin|password|login)\b""")
    private val METHOD = Regex("""\b(?:gift ?cards?|itunes|google play|steam (?:card|wallet)|apple (?:gift )?cards?|amazon cards?|bitcoin|btc|crypto\w*|usdt|usdc|wire transfer|western union|moneygram|zelle|cash ?app|venmo|apple pay|prepaid (?:card|debit|visa|mastercard)|money orders?|cashier'?s checks?|bitcoin atm|crypto atm|courier|send cash|cash (?:in|by) (?:an? )?(?:envelope|mail|box))\b""")
    private val PAY_VERB = Regex("""\b(?:pay|paid|send|buy|purchase|load|deposit|transfer|wire|settle)\b""")
    private val CONTACT = Regex("""\b(?:call|dial|contact|phone|ring|text|reply|respond|click|tap|visit|go to|open|log ?in|sign ?in)\b""")
    /** Real conversation or a real tax preparer: first person about one's own taxes, family words, preparer names, laughter. */
    private val CONV = Regex("""\b(?:i|we)\W+(?:(?:still|also|just|might|may|probably|finally|already|actually)\W+)?(?:owe|owed|owes|owing|have to pay|need to pay|filed|paid|did (?:my|our) taxes)\b|\b(?:i|we)\W+(?:(?:just|finally)\W+)?(?:got|received)\W+(?:a|an|the|my|our)\W+(?:letter|notice|bill|refund|check|stimulus)\b|\b(?:my|our|his|her|their)\W+(?:[a-z]+\W+)?(?:accountant|cpa|tax (?:guy|lady|person|preparer|pro|man|woman)|preparer|bookkeeper|lawyer|attorney|uncle|aunt|friend|cousin|brother|sister|dad|mom|father|mother|husband|wife|son|daughter|neighbou?r|coworker|boss|letter|notice|bill|mail|refund|return|taxes|tax bill|tax return|paperwork|forms?|account|bank account|wages|paycheck|house|car)\b|\b(?:turbo ?tax|intuit|h ?& ?r block|hr ?block|taxact|tax act|jackson hewitt|liberty tax|taxslayer|freetaxusa|credit karma|cash app taxes|tax ?(?:prep|preparation|services?|pros?|preparers?)|cpa|enrolled agent|return is ready|your return (?:is|was|has)|e-?filed|refund status|where'?s my refund)\b|\bthe (?:letter|notice|envelope|mail|bill|paperwork) (?:came|arrived|says|said|shows)\b|\b(?:lol|lmao|lmfao|rofl|haha\w*|hehe|ugh|smh|omg|bruh|bro|sis|babe|honey|hun|grandma|grandpa)\b""")

    private fun labelFed(m: String) = when {
        "irs" in m || "internal revenue" in m -> "the IRS"
        "treasury" in m -> "the Treasury"
        "social security" in m || m == "ssa" -> "Social Security"
        "medicare" in m || "medicaid" in m -> "Medicare"
        "fbi" in m || "federal bureau" in m -> "the FBI"
        "dea" == m || "drug enforcement" in m -> "the DEA"
        "homeland" in m || m == "dhs" || "ice " in m || "immigration" in m || "uscis" in m || "border" in m || m == "cbp" -> "immigration authorities"
        "ftc" == m || "trade commission" in m -> "the FTC"
        "justice" in m || m == "doj" || "attorney general" in m || "marshal" in m -> "federal law enforcement"
        "education" in m || "student aid" in m -> "the Department of Education"
        "labor" in m || "unemployment" in m -> "an unemployment office"
        "hmrc" in m -> "HMRC"
        "canada revenue" in m || m == "cra" -> "the Canada Revenue Agency"
        "ghana revenue" in m || m == "gra" -> "the Ghana Revenue Authority"
        "kenya revenue" in m || m == "kra" -> "the Kenya Revenue Authority"
        "tax" in m || "revenue" in m -> "a tax agency"
        else -> "a government agency"
    }
    private fun labelLocal(m: String) = when {
        "sheriff" in m || "deputy" in m || "constable" in m -> "the sheriff's office"
        "police" in m || "trooper" in m || "patrol" in m || "marshal" in m -> "the police"
        "court" in m || "jury" in m -> "a court"
        "toll" in m -> "a toll agency"
        "parking" in m -> "parking enforcement"
        "dmv" in m || "motor vehicle" in m || m in setOf("bmv", "mva", "rmv") -> "the DMV"
        else -> "a state agency"
    }

    /** Claims to be the government and demands money, threatens you, asks for your details, or dangles money through a non-.gov link. */
    private fun government(c: String, urls: List<UrlVerdict>, ctx: ReasonContext): Proof? {
        val fed = FED_RX.find(c)?.value
        val local = LOCAL_RX.find(c)?.value
        if (fed == null && local == null) return null
        val phones = phones(c)
        val hasUrl = urls.isNotEmpty()
        val govLink = urls.any { isGovHost(it.host) }
        val offLink = urls.any { !isGovHost(it.host) && (!allowlisted(it) || risky(it)) }
        val owe = OWE.containsMatchIn(c); val pay = PAY.containsMatchIn(c); val payNow = PAY_NOW.containsMatchIn(c)
        val threat = THREAT.containsMatchIn(c)
        val lure = LURE.containsMatchIn(c) && (ACTION.containsMatchIn(c) || hasUrl || phones.isNotEmpty())
        val info = INFO.containsMatchIn(c)
        val method = METHOD.containsMatchIn(c) && (pay || owe || payNow || PAY_VERB.containsMatchIn(c))
        val contact = CONTACT.containsMatchIn(c) && (hasUrl || phones.isNotEmpty())
        val conv = CONV.containsMatchIn(c)
        val dear = DEAR.containsMatchIn(c)
        fun self(rx: List<Pair<Boolean, Regex>>) = rx.any { (guarded, r) ->
            r.findAll(c).any { m -> !guarded || (!THIS_IS_FROM.containsMatchIn(m.value) && !DOC_WORDS.containsMatchIn(m.value)) }
        }
        val what = when {
            method -> "asks for gift cards, crypto, a wire or cash"
            info -> "asks for your personal details"
            threat && (owe || pay || payNow) -> "demands payment and threatens you"
            threat -> "threatens you"
            lure -> "offers you money if you click, call or reply"
            else -> "claims you owe money"
        }
        if (fed != null) {
            val who = labelFed(fed)
            val s = self(FED_SELF) || dear
            val a3 = YOUR_FED.containsMatchIn(c)
            val demand = owe || pay || threat || lure || info || method
            // A real .gov link with nothing but a notice about money is how the IRS, Social Security or the FTC really do it.
            val officialOnly = govLink && !offLink && !method && !info && !threat
            if (ctx.forDocument) {
                if ((s || a3) && method) return Proof("gov", "Says it's from $who and $what. Government agencies never ask for payment that way.", true)
            } else if (!officialOnly) {
                val strong = (s && (method || info)) ||
                    (s && demand && !conv) ||
                    (a3 && (threat || method || info || ((owe || pay || lure) && contact)) && !conv) ||
                    ((owe || pay) && (threat || method) && (contact || method) && !conv) ||
                    ((s || a3 || dear) && offLink && !govLink && (owe || pay || lure || info || threat) && !conv) ||
                    // "u have unpaid taxes $1500 irs": the agency, an amount, and money owed said to you, with nothing conversational
                    (OWE_YOU.containsMatchIn(c) && AMOUNT.containsMatchIn(c) && !conv && '?' !in c && !RELAY.containsMatchIn(c))
                if (strong) return if (offLink && !govLink && (lure || owe || pay) && !method && !info)
                    Proof("gov", "Says it's from $who and $what, but the link isn't a .gov site. Real US government sites end in .gov, and agencies don't demand payment by text.", true)
                else Proof("gov", "Says it's from $who and $what. Government agencies don't do that by text or chat.", true)
                if (demand && !conv && (s || a3 || contact || dear))
                    return Proof("gov", "Mentions $who and money or a threat. Check with them directly on their official .gov website, not through this message.", false)
            }
        }
        if (local != null && !ctx.forDocument) {
            val who = labelLocal(local)
            val s = self(LOCAL_SELF) || dear
            val strong = (s && threat && (payNow || method)) ||
                (s && (owe || payNow) && offLink && !govLink && !conv) ||
                (s && method && (pay || owe || payNow || threat))
            if (strong) return if (offLink && !govLink && !method)
                Proof("gov", "Says it's from $who and demands payment through a link that isn't an official site. Real agencies don't send payment links like this by text.", true)
            else Proof("gov", "Says it's from $who and $what. Police, courts and the DMV never take payment by text to stop an arrest or a suspension.", true)
            if (s && !conv && ((threat && (owe || pay || contact)) || ((owe || pay) && contact)))
                return Proof("gov", "Says it's from $who about money or a penalty. Check on the agency's official website, not through this message.", false)
        }
        return null
    }

    // ------------------------------------------------------------------ companies
    private val PRESSURE = Regex("""\b(?:lock(?:ed)?|suspend\w*|limit(?:ed)?|restrict\w*|disabl\w*|deactivat\w*|on hold|frozen|freez\w*|block(?:ed)?|clos(?:ed|ure)|terminat\w*|unusual (?:activity|sign-?in|login|access)|suspicious (?:activity|sign-?in|login|access|transaction)|unauthori[sz]ed|compromised|security (?:alert|notice|warning|check)|verif(?:y|ication)|confirm (?:your )?(?:identity|account|details|information|info|address|payment)|update (?:your )?(?:payment|billing|card|details|information|info|address|account)|payment (?:failed|declined|unsuccessful|issue|problem|error|pending)|card (?:declined|expired|was declined)|billing (?:problem|issue|error|failure)|incomplete (?:address|information)|unable to deliver|could not be delivered|couldn't be delivered|undeliverable|delivery (?:failed|attempt|exception|suspended|failure|problem|issue)|(?:package|parcel|shipment) (?:is |has been )?(?:on hold|held|pending|returned|suspended|stopped)|redeliver\w*|reschedul\w*|customs (?:fee|charge|duty)|unpaid|outstanding|overdue|past due|penalt\w*|late fees?|expir(?:e|es|ed|ing)|final (?:notice|warning|reminder)|last (?:chance|warning|notice|reminder)|within \d+ ?(?:hours?|hrs?|h|minutes?|mins?)|immediately|right away|refund\w*|reimburse\w*|prize|you(?:'ve| have)? won|winner|reward|claim|points? (?:expire|expiring|will expire)|mailbox (?:is )?(?:full|almost full)|storage (?:is )?(?:full|almost full)|password (?:expir\w*|reset|change required)|quota|re-?activate|reinstate|restore (?:your )?(?:access|account)|avoid (?:suspension|closure|penalt\w*|charges?|fees?)|deposit (?:your )?(?:funds|money|transfer|payment)|accept (?:the |your )?(?:transfer|payment|funds)|(?:you'?ve|you have) received [$£€])\b""")
    private val BRAND_ACTION = Regex("""\b(?:verify|confirm|update|unlock|restore|reactivate|pay|settle|reschedule|redeliver|claim|log ?in|sign ?in|review|cancel|dispute|secure|validate|submit|complete|click|tap)\b""")

    private val foundDevice = Regex("""\b(?:your (?:lost )?(?:iphone|ipad|macbook)\b[^.!?\n]{0,36}\b(?:was|has been|is) (?:found|located)|we (?:found|located) your (?:lost )?(?:iphone|ipad|macbook))\b""")
    private val locationPrompt = Regex("""\b(?:see|view|check|track|show|verify) (?:(?:the|its|your|last|current|live|device's) ){0,3}location\b""")

    /** Claims to be a company, but the link goes somewhere that isn't that company's site. */
    private fun brandLink(c: String, p: String, urls: List<UrlVerdict>, ctx: ReasonContext): Proof? {
        if (urls.isEmpty()) return null
        // The recovery message can name only the device and never the manufacturer.
        if (p.length <= 700 && foundDevice.containsMatchIn(p) && locationPrompt.containsMatchIn(p)) {
            val apple = BRANDS.first { it.label == "Apple" }
            if (urls.none { apple.owns(it.host) } && urls.any { !allowlisted(it) && it.reputationTier == "UNKNOWN" }) {
                return Proof("brandlink", "A device recovery message links outside Apple. Check the location in Find My instead.", false)
            }
        }
        val mentioned = BRANDS.filter { it.mentioned(c, p) }
        val claimed = mentioned.firstOrNull { it.claimed(c, p) } ?: return null
        val off = urls.filter { u -> mentioned.none { it.owns(u.host) && !userContent(u.host) } && !isGovHost(u.host) }
        if (off.isEmpty()) return null
        val pressure = PRESSURE.containsMatchIn(c) || ScamWorld.pressure(p)
        if (!pressure && !BRAND_ACTION.containsMatchIn(c)) return null
        val unknown = off.filter { !allowlisted(it) }
        val bad = off.firstOrNull { risky(it) } ?: unknown.firstOrNull()
        val fromBrand = ctx.senderDomain?.let { claimed.owns(it) } == true
        val host = (bad ?: off.first()).displayHost
        return when {
            fromBrand -> if (pressure && off.any { risky(it) }) Proof("brandlink", "Uses ${claimed.label}'s name, but its link goes to $host. Open ${claimed.label}'s app or type its address yourself instead.", false) else null
            pressure && unknown.isNotEmpty() -> Proof("brandlink", "Says it's from ${claimed.label}, but the link goes to $host, which isn't a ${claimed.label} site.", true)
            pressure || bad != null -> Proof("brandlink", "Uses ${claimed.label}'s name, but its link goes to $host. Open ${claimed.label}'s app or type its address yourself instead.", false)
            else -> null
        }
    }

    // ------------------------------------------------------------------ call-back and tech support
    private val CALL_VERB = Regex("""\b(?:call|dial|contact|reach|phone|ring)\b""")
    private const val CONDITIONAL_CANCEL = """\bif you (?:wish|want|would like) to cancel\b"""
    private val renewalChoice = Regex("""$CONDITIONAL_CANCEL.{0,50}\bbefore (?:your |the )?(?:renewal|next billing) date\b""")
    private val optionalCall = Regex("""\bcall (?:me|us) (?:on |at )?\+?\d[\d ().-]{7,24}\d if (?:that|it|this) is (?:easier|more convenient)\b""")
    /** Keep every intervening instruction. Only the explicitly optional verbs have already been assessed. */
    internal fun optionalRenewalRemainder(raw: String): String? {
        val text = Canon.plain(raw)
        if (!renewalChoice.containsMatchIn(text) || !optionalCall.containsMatchIn(text) ||
            billingPressure.containsMatchIn(text)) return null
        return Regex(CONDITIONAL_CANCEL).replaceFirst(optionalCall.replaceFirst(text, " "), " ")
    }
    private val billingPressure = Regex("""[$£€]|\b(?:usd|ghs|gbp|eur|charges?|charged|debit\w*|payments?|paid|invoice|refund|dispute|order|purchase|fraud|immediately|urgent\w*|today|now|within|hours?|minutes?|must|avoid|only)\b""")
    private val CHARGE = Regex("""(?:didn'?t|did not) (?:authori[sz]e|make|order|place|request|recogni[sz]e)|unauthori[sz]ed|will be (?:charged|debited|deducted|billed)|has been (?:charged|debited|renewed|billed|deducted)|auto-?renew|to cancel|to dispute|for a refund|cancel (?:this|the) (?:order|subscription|charge|transaction|renewal|payment)|if (?:this|it) (?:was|is) not you|if (?:you )?(?:did not|didn'?t|don'?t|do not) (?:recogni[sz]e|authori[sz]e|make|place|want|initiate)|not you\?|wasn'?t you|was not you|(?:order|purchase|payment|subscription|invoice|renewal|transaction|charge|membership)\W+(?:[a-z#\d-]+\W+){0,3}?(?:of|for)?\W*[$]\s?[\d,]+(?:\.\d\d)?\W+(?:[a-z]+\W+){0,3}?(?:has been|was|is being|will be|is)\W+(?:successfully\W+)?(?:processed|approved|completed|placed|confirmed|charged|debited|renewed|deducted|billed|initiated)""")
    private val MONEY_CTX = Regex("""[$]\s?\d|\b(?:charg\w*|payments?|purchase\w*|orders?|subscriptions?|renew\w*|invoices?|transactions?|debit\w*|billing|bill|refund\w*|withdrawals?|transfers?|membership)\b""")
    private val CALLED_NUMBER = Regex("""\b(?:call|dial|contact|reach|phone|ring)\b[^\n]{0,60}?(?<![\d$])((?:\+?1[\s.\-]?)?\(?[2-9]\d{2}\)?[\s.\-]?\d{3}[\s.\-]?\d{4})(?!\d)""")
    private val INVOICE_ABUSE = Regex("""\b(?:invoice|money request|payment request|request for money|request for payment|note from (?:the )?seller|seller'?s? note|message from (?:the )?seller|note to customer|billing department|renewal notice)\b""")
    private val DEVICE_THREAT = Regex("""\b(?:computer|device|phone|pc|laptop|mac|iphone|android|ip address|network|router|windows|microsoft account|apple id|icloud|system|browser|firewall)\b[^.\n]{0,50}\b(?:infected|virus(?:es)?|malware|spyware|trojan|hacked|compromised|breached|pornographic|illegal activity|blocked|locked)\b|\b(?:virus(?:es)?|malware|spyware|trojan|hackers?|ransomware)\b[^.\n]{0,40}\b(?:detected|found|in|on|accessing|installed|attacking)\b""")

    // ------------------------------------------------------------------ other scam scripts
    private val REPLY_Y = Regex("""\b(?:reply|respond|text|answer)\W+(?:with\W+)?["'(]?(?:y|yes|1|a|ok)["')]?\W+(?:[a-z]+\W+){0,8}?(?:re-?open|exit|close|copy|paste|restart)\b[^\n]{0,80}\b(?:link|message|text|sms|browser|safari|chrome|activate|access)\b|\bcopy (?:the|this) (?:link|url|address)\W+(?:[a-z]+\W+){0,3}?(?:to|into|in)\W+(?:your\W+)?(?:safari|chrome|browser)\b|\b(?:to )?(?:activate|enable) (?:the|this) link\b""")
    private val SAFE_ACCOUNT = Regex("""\b(?:move|transfer|wire|withdraw|send|deposit|put)\W+(?:[a-z]+\W+){0,3}?(?:money|funds|savings|balance|cash|it)\W+(?:[a-z]+\W+){0,3}?(?:to|into|in)\W+(?:an?\W+|the\W+|our\W+)?(?:new\W+)?(?:safe|secure|protected|temporary|government|federal|fdic)\W+(?:bank\W+)?(?:account|wallet|vault)\b|\bsafe account\b""")
    private val CASH_COURIER = Regex("""\b(?:courier|driver|agent|officer|someone)\b[^.\n]{0,40}\b(?:pick up|collect|come (?:to|by) your (?:house|home|door))\b[^.\n]{0,40}\b(?:cash|money|gold|funds|payment)\b|\b(?:cash|money|gold|funds)\b[^.\n]{0,40}\b(?:courier|driver|agent|officer)\b[^.\n]{0,40}\b(?:pick up|collect)\b|\b(?:bitcoin|crypto(?:currency)?) atm\b|\bwithdraw\W+(?:[a-z$\d,.]+\W+){0,4}?(?:cash|money)\b[^.\n]{0,60}\b(?:gold|bitcoin|crypto|courier|atm|package|box|envelope|gift cards?)\b|\bsend (?:the )?cash\W+(?:[a-z]+\W+){0,3}?(?:by|in|via|through)\W+(?:mail|fedex|ups|overnight|a box|an envelope)\b""")
    private val KIDNAP = Regex("""\b(?:we|i)\W+(?:have|got|took|kidnapped|are holding|holding)\W+(?:[a-z]+\W+){0,2}?(?:your|ur)\W+(?:son|daughter|child|kid|baby|wife|husband|mother|mom|mum|father|dad|grand(?:son|daughter|child)|brother|sister|family)\b|\bkidnapp?ed\b|\b(?:pay|send|want|demand)\b[^.\n]{0,40}\bransom\b|\bransom\b[^.\n]{0,60}\b(?:or (?:we|you|else)|of [$]|by (?:tonight|tomorrow))""")
    private val HITMAN = Regex("""\b(?:paid|hired|contracted|sent)\W+(?:[a-z]+\W+){0,2}?to\W+(?:kill|hurt|harm|eliminate|murder|kidnap)\W+(?:you|your)\b|\bhit ?man\b""")
    private val MONEY_DEMAND = Regex("""\b(?:pay|send|transfer|wire|money|cash|ransom|bitcoin|btc|crypto|zelle|venmo|cash ?app|western union|gift ?cards?)\b|[$]\s?\d""")
    private val JOB = Regex("""\b(?:job|jobs|position|role|vacanc(?:y|ies)|opening|hiring|recruit\w*|hr|human resources|employ\w*|work from home|remote work|part[- ]time|full[- ]time|online work|side (?:job|gig|hustle)|career|interview|onboarding|resume|salary)\b""")
    private val DAILY_PAY = Regex("""[$]\s?\d[\d,]*\s*(?:-|to|~)\s*[$]?\s?\d[\d,]*\s*(?:usd\s*)?(?:daily|a day|per day|/day|weekly|a week|per week)\b|[$]\s?\d[\d,]*\s*(?:usd\s*)?(?:daily|a day|per day|weekly|a week|per week)\b|[$]\s?\d[\d,]*(?:\.\d+)?\s*(?:-|to|~)?\s*(?:[$]?\s?\d[\d,]*)?\s*(?:usd\s*)?(?:/|per|a|an|each|every)\s*(?:day|task|order|review|like)\b|\b\d{2,5}\s*(?:usd|dollars)\s*(?:/|per|a|an|each)\s*(?:day|task)\b|\b(?:daily|weekly) (?:pay|salary|income|earnings|wages?|commission)\b|\b(?:earn|make)\W+(?:up to\W+)?[$]\s?\d[\d,]*\W+(?:[a-z]+\W+){0,3}?(?:daily|a day|per day|each day|weekly|a week)\b""")
    private val APP_REDIRECT = Regex("""\b(?:whatsapp|telegram|signal|wechat|line app|viber|kakao|imo)\b""")
    private val REPLY_ASK = Regex("""\b(?:reply|text|respond)\W+["'(]?(?:yes|y|1|more info|info|interested|ok|start|join)["')]?\b|\badd me\b|\bcontact (?:me|us|our (?:hr|team|manager|recruiter|supervisor))\b""")
    private val EASY_WORK = Regex("""\b(?:simple|easy|flexible hours|no experience|from home|from your phone|\d+ ?(?:-|to) ?\d+ hours? (?:a|per) day|minutes a day|liking|likes|ratings|boost(?:ing)? (?:apps?|products?|sales)|optimi[sz]e (?:apps?|products?|data)|online tasks|app optimization|data optimization)\b""")
    private val MONEY_WORDS = Regex("""\b(?:earn\w*|income|commission|paid|salary|profits?|pay)\b|[$]\s?\d""")
    // PDF leaders and punctuation are separators, never words. Consume each run
    // once, while keeping a formatted amount such as 1,500.00 together.
    private val JOB_FEE = Regex("""\b(?:pay|send|deposit|purchase|buy|transfer|top[- ]?up|recharge)\W++(?:[a-z\d]++(?:[.,]\d++)*+\W++){0,5}?(?:fee|cost|deposit|training|equipment|starter kit|background check|onboarding|uniform|laptop|supplies|software|kit|registration|activation|unlock|withdraw)\b|\b(?:training|equipment|starter|onboarding|background check|uniform|laptop|software|registration|application|activation|processing|certification|kit|supplies|security deposit)\W+(?:fee|cost|deposit|charge)\W+(?:of\W+|is\W+)?[$]\s?\d""")
    private val NO_COST = Regex("""\b(?:reimburs\w*|covered|free of charge|at no cost|no cost|no fee|we (?:pay|cover)|company (?:pays|covers)|paid by (?:us|the company))\b""")
    private val FAKE_CHECK = Regex("""\b(?:deposit|cash|mobile deposit)\W+(?:(?:the|this|a|my)\W+)?(?:check|cheque)\b[^.\n]{0,120}\b(?:send|wire|transfer|return|refund|forward|pay)\W+(?:[a-z]+\W+){0,3}?(?:the\W+)?(?:rest|remaining|difference|extra|balance|excess|money|funds|amount|[$]\s?\d)|\b(?:deposit|cash|mobile deposit)\W+(?:(?:the|this|a|my)\W+)?(?:check|cheque)\b[^.\n]{0,120}\b(?:buy|purchase)\W+(?:[a-z]+\W+){0,2}?(?:gift ?cards?|bitcoin|crypto|equipment|supplies)\b|\b(?:check|cheque|payment)\b[^.\n]{0,40}\b(?:more than|extra|over ?payment|overpaid|too much)\b[^.\n]{0,80}\b(?:send|refund|return|wire|transfer)\b|\brefund (?:the|me the|back the) (?:difference|extra|balance|excess|overpayment)\b""")
    private val RESHIP = Regex("""\b(?:receive|reship|re-ship|forward|repackage|relabel|ship out)\W+(?:[a-z]+\W+){0,3}?(?:packages|parcels|items|products|merchandise)\b""")
    private val INVEST = Regex("""\b(?:whatsapp|telegram|signal|discord)\W+(?:[a-z]+\W+){0,3}?(?:group|channel|community|club)\b[^.\n]{0,80}\b(?:stocks?|crypto|bitcoin|trading|investment|invest|signals|picks|tips|profits?)\b|\b(?:stocks?|crypto|bitcoin|trading|investment) (?:tips|picks|signals|mentor|teacher|professor|analyst|insider|group)\b[^.\n]{0,80}\b(?:join|add|whatsapp|telegram|free|guaranteed|profits?|returns?|earn)\b|\b(?:my|our)\W+(?:uncle|aunt|mentor|teacher|professor|analyst|friend|cousin|father|dad)\W+(?:[a-z]+\W+){0,3}?(?:insider|inside information|works at|knows|analyst|trader|expert)\b[^.\n]{0,80}\b(?:crypto|bitcoin|stocks?|trading|platform|invest\w*|profits?|returns?)\b""")
    private val RECOVERY = Regex("""\b(?:recover|get back|retrieve|reclaim)\W+(?:[a-z]+\W+){0,3}?(?:lost|stolen|scammed|frozen|missing)\W+(?:[a-z]+\W+)?(?:funds|money|crypto|bitcoin|investments?|assets|usdt|coins)\b|\b(?:recover|get back|retrieve|reclaim)\W+(?:[a-z]+\W+){0,3}?(?:funds|money|crypto|bitcoin|investments?|assets|usdt|coins)\W+(?:[a-z]+\W+){0,4}?(?:lost|stolen|scam\w*|fraud\w*|frozen)\b|\b(?:funds?|crypto|assets?|scam|money) recovery\b""")
    private val RECOVERY_ASK = Regex("""\b(?:fee|retainer|upfront|deposit|our (?:team|agency|firm|lawyers|experts|specialists|hackers)|we (?:can|will|guarantee)|guarantee\w*|100 ?%)\b""")
    private val PRIZE = Regex("""\b(?:you(?:'ve| have)?\W+(?:just\W+)?(?:won|been selected|been chosen|been picked)|you are (?:a |the |our )?(?:lucky )?winner|congratulations?\W+(?:[a-z]+\W+){0,4}?(?:won|selected|chosen|winner|prize|reward|lucky)|claim (?:your|the) (?:prize|reward|winnings|gift|jackpot|cash)|(?:lottery|sweepstakes?|jackpot|lucky draw|grand prize)\b[^.\n]{0,40}\b(?:won|winner|claim|selected))\b""")
    private val ANY_FEE = Regex("""\b(?:shipping|handling|processing|delivery|release|tax(?:es)?|customs|clearance|small|activation|registration|insurance|transfer|redemption|upfront|origination|security|approval|application) (?:fee|charge|cost|payment|deposit)\b|\bpay (?:only |just )?(?:a )?[$]\s?\d|\bcover (?:the )?(?:shipping|fees?|taxes|cost)\b""")
    private val UPFRONT = Regex("""\b(?:pay|send|deposit|transfer)\W+(?:[a-z$\d,.]+\W+){0,6}?(?:fee|deposit|payment|charge)\b[^.\n]{0,40}\b(?:before|to (?:release|receive|get|activate|unlock|process|finalize|complete|approve|disburse))\b|\b(?:fee|deposit|payment|charge)\b[^.\n]{0,30}\bto (?:release|receive|get|activate|unlock|process|finalize|complete|disburse)\b""")
    private val LOAN = Regex("""\b(?:pre-?approved|approved|qualif(?:ied|y)|eligible|guaranteed)\b[^.\n]{0,40}\b(?:loan|grant|credit line|line of credit|funding|cash advance|financing|debt relief|forgiveness)\b""")
    private val UTILITY = Regex("""\b(?:power|electric(?:ity)?|gas|water|utility|utilities|energy|light)\b[^.\n]{0,60}\b(?:disconnect\w*|shut ?off|shut down|cut off|turned off|terminat\w*)\b""")
    private val SOON_STRICT = Regex("""\b(?:within \d+ ?(?:minutes?|mins?|hours?|hrs?)|in \d+ ?(?:minutes?|mins?|hours?|hrs?)|tonight|immediately|right away|at \d{1,2}(?::\d\d)? ?(?:pm|am))\b""")
    private val SOON = Regex("""\b(?:within \d+ ?(?:minutes?|mins?|hours?|hrs?)|in \d+ ?(?:minutes?|mins?|hours?|hrs?)|today|tonight|immediately|right away)\b""")
    private val VERIFY_REAL = Regex("""\b(?:verify|make sure|prove|confirm|check)\W+(?:that\W+)?(?:you(?:'re| are)|you r)\W+(?:a\W+)?(?:real|legit|legitimate|human|not a (?:scammer|bot|robot|fake))\b""")
    private val CODE = Regex("""\bcodes?\b""")
    private val SSN_SUSPEND = Regex("""\b(?:ssn|social security (?:number|no|#))\W+(?:[a-z]+\W+){0,4}?(?:has been|was|is|will be|have been|got)\W+(?:[a-z]+\W+)?(?:suspend\w*|block\w*|cancel\w*|frozen|deactivat\w*|revok\w*|terminat\w*)\b|\b(?:ssn|social security (?:number|no|#))\W+(?:[a-z]+\W+){0,4}?(?:used in|linked to|associated with|involved in|connected to|tied to)\W+(?:[a-z]+\W+){0,3}?(?:crimes?|criminal|illegal|fraud\w*|money laundering|drugs?|trafficking|cartel|investigation)\b""")
    private val SSN_ASK = Regex("""\b(?:send|share|give|text|provide|confirm|verify|reply with|enter|update|tell)\W+(?:us\W+|me\W+)?(?:with\W+)?(?:your\W+|ur\W+)?(?:full\W+|complete\W+)?(?:ssn|social security (?:number|no|#))\b""")
    private val BANK_ASK = Regex("""\b(?:send|share|give|text|provide|confirm|reply with|enter|tell)\W+(?:us\W+|me\W+)?(?:your\W+|ur\W+)?(?:full\W+)?(?:bank (?:account|login|details|info|username)|account and routing|routing (?:and account )?number|online banking (?:login|password|details))\b""")
    private val NEGATED = Regex("""\b(?:never|not|don'?t|won'?t|will not|no one|nobody)\b""")
    private val PAYROLL = Regex("""\b(?:change|update|switch|redirect|modify)\W+(?:my|our|the)\W+(?:direct deposit|payroll|paycheck|salary)\W+(?:[a-z]+\W+){0,3}?(?:details|info|information|account|bank|to)\b""")
    private val WRONG_NUMBER = Regex("""\b(?:sorry|oops|apologies|my bad)\b[^.\n]{0,40}\b(?:wrong (?:number|person)|texted the wrong|sent (?:this|it) to the wrong)\b[^\n]{0,120}\b(?:but|anyway|nice to meet|be friends|where are you from|what do you do|fate|destiny|get to know)\b|\bmy (?:assistant|secretary|manager) (?:gave|sent|shared|added) (?:me )?(?:your|this) (?:number|contact)\b""")
    /** The pages where a code signs in ANOTHER device. The page is real, which is what makes this work. */
    private val DEVICE_PAGE = Regex("""\b(?:microsoft\.com/devicelogin|aka\.ms/devicelogin|login\.microsoftonline\.com/common/oauth2/deviceauth|google\.com/device|github\.com/login/device|device\W?login)\b""")
    private val DEVICE_CODE = Regex("""\b(?:enter|use|type|input|copy|paste)\W+(?:[a-z]+\W+){0,4}?(?:code|pin)\b|\bcode\W+(?:is\W+|below\W+)?[a-z0-9]{3,5}-?[a-z0-9]{3,5}\b""")
    /** A real Google or Microsoft address that gives an app the run of an account. */
    private val APP_GRANT = Regex("""\b(?:accounts\.google\.com/(?:o/oauth2|signin/oauth)|login\.(?:microsoftonline|live)\.com/\S*oauth2?\S*authorize)\S*""")
    private val QR = Regex("""\b(?:scan|use)\b[^.\n]{0,40}\b(?:qr|barcode)\b(?:\W+code)?""")
    private val OWN_QR = Regex("""\bscan the qr code (?:shown |displayed )?on your own (?:screen|device)\b""")
    private val QR_FOR = Regex("""\b(?:sign ?in|log ?in|verify|verification|authenticat\w*|two[- ]factor|2fa|mfa|password|mail ?box|(?:view|review|access|sign) (?:the |your |this )?(?:document|file|statement|message))\b""")
    private val QR_RUSH = Regex("""\b(?:expir\w*|within \d+|immediately|suspend\w*|lose access|avoid|disabled?|deactivat\w*|required|final)\b""")

    private val INTEREST = Regex("""\b(?:lower|reduce|cut)\W+(?:your\W+)?(?:credit card\W+)?(?:interest rates?|apr)\b""")
    private val DELIVERY = Regex("""\b(?:package|parcel|shipment|delivery|item|order)\b[^.\n]{0,60}\b(?:on hold|held|could not be delivered|couldn't be delivered|undeliverable|failed|unsuccessful|returned|suspended|incomplete|invalid|missing)\b""")
    private val DELIVERY_ASK = Regex("""\b(?:address|redeliver\w*|reschedul\w*|confirm|update|fee|pay)\b""")

    private fun asked(rx: Regex, c: String) = rx.findAll(c).any { m -> !NEGATED.containsMatchIn(c.substring(maxOf(0, m.range.first - 40), m.range.first)) }

    // The catalogue's sales line and its mailing preferences are unrelated.
    // Only discount the footer when every call instruction precedes it and
    // there is no billing language elsewhere.
    private val newsletterChoice = Regex("""\bif you (?:want|wish|would like) to cancel (?:your |a )?subscription to (?:this|our|the) newsletter\b""")
    private val salesCopy = Regex("""\b(?:to order (?:your |a )?copy|sample chapter|table of contents)\b""")
    private val billing = Regex("""\b(?:charg\w*|debit\w*|payment\w*|invoice\w*|renew\w*|refund\w*|bill\w*|dispute|urgent\w*|immediately|unauthori[sz]ed|transaction\w*|avoid|fraud|purchase\w*)\b""")
    private fun catalogue(c: String): Boolean {
        val footer = newsletterChoice.find(c) ?: return false
        val before = c.substring(0, footer.range.first)
        val after = c.substring(footer.range.last + 1)
        val sales = salesCopy.find(before) ?: return false
        return calledUnofficial(before.substring(sales.range.last + 1)).isNotEmpty() &&
            !CALLED_NUMBER.containsMatchIn(digitsFixed(before.takeLast(100))) &&
            !billing.containsMatchIn(c) && !CHARGE.containsMatchIn(before) &&
            !CHARGE.containsMatchIn(after) && unofficialPhones(after).isEmpty() &&
            !Regex("""\b(?:call|dial|phone|contact)\b""").containsMatchIn(after)
    }

    /** Every proof found in the message (already canonical: see [Canon]). */
    fun reason(c: String, urls: List<UrlVerdict>, ctx: ReasonContext = ReasonContext(), p: String = c): List<Proof> {
        val out = ArrayList<Proof>()
        val doc = ctx.forDocument
        val alert = ScamWorld.aware(p)
        val unofficial = unofficialPhones(c)
        val called = calledUnofficial(c)
        if (!doc) government(c, urls, ctx)?.let { out += it }
        if (!doc) brandLink(c, p, urls, ctx)?.let { out += it }
        if (called.isNotEmpty() && CHARGE.containsMatchIn(c) && MONEY_CTX.containsMatchIn(c) && !catalogue(c)) {
            // In a verified company email the charge text is only proof when it sits in a field anyone can write (an invoice note).
            val strong = !ctx.senderTrusted || INVOICE_ABUSE.containsMatchIn(c)
            // A cancellation policy and an optional contact do not establish a disputed charge.
            val optional = !ctx.forDocument && urls.isEmpty() && called.size == 1 &&
                renewalChoice.containsMatchIn(p) && optionalCall.containsMatchIn(p) &&
                !billingPressure.containsMatchIn(p) && !CHARGE.containsMatchIn(renewalChoice.replace(c, " "))
            val reason = if (optional) "This renewal notice offers a phone number. Check it against your usual account before calling."
                else "A billing message asks you to call a supplied number. Verify the charge and number independently."
            out += Proof("callback", reason, strong && !optional)
        }
        if (DEVICE_THREAT.containsMatchIn(c) && called.isNotEmpty())
            out += Proof("techsupport", "Says your device or account is infected or hacked and gives a number to call. Real companies don't ask you to call about viruses.", true)
        if (!doc && REPLY_Y.containsMatchIn(c))
            out += Proof("replyy", "Asks you to reply \"Y\" or copy the link into your browser. Scammers use that trick to get around your phone's link protection.", true)
        if (!alert && SAFE_ACCOUNT.containsMatchIn(c))
            out += Proof("safeacct", "Tells you to move your money to a \"safe\" account. Real banks and agencies never ask you to move money to protect it.", true)
        if (!alert && CASH_COURIER.containsMatchIn(c))
            out += Proof("cashcourier", "Asks you to hand over cash, gold or crypto through a courier or a Bitcoin ATM. Real agencies and companies never do this.", true)
        if (!doc && !alert && KIDNAP.containsMatchIn(c) && MONEY_DEMAND.containsMatchIn(c))
            out += Proof("kidnap", "Says someone you love is being held and demands money. Call that person, or someone with them, directly before doing anything.", true)
        if (!doc && HITMAN.containsMatchIn(c) && MONEY_DEMAND.containsMatchIn(c))
            out += Proof("hitman", "Threatens to hurt you unless you pay. This is a known extortion script; don't reply and report it to police.", true)
        if (!doc && !alert && SSN_SUSPEND.containsMatchIn(c))
            out += Proof("ssnsuspend", "Says your Social Security number is suspended or tied to a crime. Social Security never suspends numbers or threatens you.", true)
        if (!doc && asked(SSN_ASK, c))
            out += Proof("ssn", "Asks for your Social Security number by message. Real companies and agencies don't ask for it this way.", true)
        if (!doc && asked(BANK_ASK, c) && !RoutineNotice.orientationOnly(p))
            out += Proof("bankinfo", "Asks for your bank login or account and routing numbers by message.", true)
        if (!doc && VERIFY_REAL.containsMatchIn(c) && CODE.containsMatchIn(c))
            out += Proof("verifyreal", "Wants to \"verify you're real\" with a code. That code lets them take over your number or an account.", true)
        val job = JOB.containsMatchIn(c)
        if (job && (DAILY_PAY.containsMatchIn(c) && (REPLY_ASK.containsMatchIn(c) || APP_REDIRECT.containsMatchIn(c) || urls.any { !allowlisted(it) })) ||
            job && APP_REDIRECT.containsMatchIn(c) && EASY_WORK.containsMatchIn(c) && MONEY_WORDS.containsMatchIn(c))
            out += Proof("jobpay", "Unexpected job offer with easy work or daily pay that wants a reply or a move to WhatsApp or Telegram. Real employers don't recruit like this.", true)
        if (job && !NO_COST.containsMatchIn(c) && asked(JOB_FEE, c))
            out += Proof("jobfee", "Asks you to pay to get or start a job. Real employers never charge you to work.", true)
        if (FAKE_CHECK.containsMatchIn(c))
            out += Proof("fakecheck", "Asks you to deposit a check and send part of the money on. The check will bounce and you'll lose what you sent.", true)
        if (job && RESHIP.containsMatchIn(c))
            out += Proof("reship", "A job receiving and reshipping packages. That's a reshipping scam that can make you part of a crime.", true)
        if (INVEST.containsMatchIn(c))
            out += Proof("invest", "Pushes a trading tip group or an \"insider\" contact. That's how most investment scams start.", true)
        if (RECOVERY.containsMatchIn(c) && RECOVERY_ASK.containsMatchIn(c) && !CONV.containsMatchIn(c))
            out += Proof("recovery", "Offers to get back money you lost, usually for a fee. That's a recovery scam aimed at people who were already scammed.", true)
        if (PRIZE.containsMatchIn(c) && ANY_FEE.containsMatchIn(c))
            out += Proof("prizefee", "Says you won something but wants you to pay first. Real prizes never cost money to claim.", true)
        if (LOAN.containsMatchIn(c) && (UPFRONT.containsMatchIn(c) || (METHOD.containsMatchIn(c) && PAY_VERB.containsMatchIn(c))))
            out += Proof("loanfee", "Offers a loan or grant but wants a fee first. Real lenders don't charge upfront fees by text.", true)
        if (!doc && !alert && UTILITY.containsMatchIn(c) && SOON_STRICT.containsMatchIn(c) && (called.isNotEmpty() || (METHOD.containsMatchIn(c) && PAY_VERB.containsMatchIn(c))))
            out += Proof("utility", "Threatens to shut off your utilities within hours unless you pay now. Utilities send written notice first.", true)
        if (!doc && PAYROLL.containsMatchIn(c))
            out += Proof("payroll", "Asks to change where a paycheck goes. Confirm with the person by phone before changing anything.", true)
        if (!doc && urls.isNotEmpty() && out.none { it.id == "brandlink" } && DELIVERY.containsMatchIn(c) && DELIVERY_ASK.containsMatchIn(c)) {
            val bad = urls.firstOrNull { !allowlisted(it) && risky(it) }
            if (bad != null) out += Proof("delivery", "Says a delivery has a problem and sends you to ${bad.displayHost}, which isn't a delivery company's site.", true)
            else if (urls.any { !allowlisted(it) }) out += Proof("delivery", "Says a delivery has a problem and links to a site that isn't a known delivery company. Track it in the carrier's own app instead.", false)
        }
        if (!doc && PRIZE.containsMatchIn(c) && urls.any { !allowlisted(it) } && out.none { it.id == "prizefee" || it.id == "brandlink" })
            out += Proof("prize", "Says you won something and wants you to open a link to claim it.", false)
        if (!alert && DEVICE_PAGE.containsMatchIn(c) && DEVICE_CODE.containsMatchIn(c))
            out += Proof("devicecode", "Gives you a code to type in on a sign-in page. That signs in the sender's device, not yours.", true)
        if (!doc && !ctx.senderTrusted && APP_GRANT.containsMatchIn(c))
            out += Proof("appgrant", "Its link asks you to let an app into your Google or Microsoft account.", false)
        if (!alert && QR.containsMatchIn(c) && QR_FOR.containsMatchIn(c) && !ctx.senderTrusted &&
            !(urls.isEmpty() && "authenticator" in c && OWN_QR.containsMatchIn(c) && !QR.containsMatchIn(OWN_QR.replace(c, " "))))
            out += Proof("qrlogin", "Wants you to scan a QR code to sign in, verify or open a document.", !doc && QR_RUSH.containsMatchIn(c))
        if (!doc && WRONG_NUMBER.containsMatchIn(c))
            out += Proof("wrongnum", "Looks like a \"wrong number\" opener. These often turn into romance or investment scams; don't keep chatting with a stranger.", false)
        if (!doc && INTEREST.containsMatchIn(c) && (CONTACT.containsMatchIn(c) || unofficial.isNotEmpty()))
            out += Proof("interest", "Offers to lower your credit card interest rate. Offers like this by text or call are almost always scams.", false)
        return out.distinctBy { it.id }
    }
}
