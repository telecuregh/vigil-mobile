package app.vigil.security.scamintel

/**
 * Database of weighted regex patterns across the scam categories below (see TOTAL_PATTERNS for the exact count),
 * plus universal patterns and whitelist rules.
 *
 * Each category defines:
 *   - Patterns with signal types (keyword, phrase, urgency, financial, contact, action)
 *   - Combo multipliers: when multiple signal types co-occur, confidence goes up
 *   - Minimum signal count: prevents single-keyword false positives
 *   - Base threshold: minimum score to trigger detection
 */
object ScamPatternDatabase {

    const val VERSION = "1.0"
    /** Real count of compiled-in patterns (category patterns + universal patterns). */
    val TOTAL_PATTERNS: Int get() = ALL_CATEGORIES.sumOf { it.patterns.size } + EXTRA_UNIVERSAL_PATTERNS.size

    // ── Scam categories ────────────────────────────────────────────────────

    enum class ScamCategory(
        val label: String,
        val icon: String,
        val riskTier: String,   // CRITICAL, HIGH, MEDIUM
        val description: String,
    ) {
        GIFT_CARD("Gift Card Scam", "🎴", "CRITICAL", "Demands payment via gift cards"),
        CRYPTO("Crypto Scam", "₿", "CRITICAL", "Fraudulent cryptocurrency schemes"),
        ROMANCE("Romance Scam", "❤️", "HIGH", "Fake romantic interest for money"),
        INHERITANCE("Inheritance Scam", "📜", "HIGH", "Fake inheritance or windfall"),
        GOLD("Gold/Commodity Scam", "🥇", "HIGH", "Fake gold or commodity deals"),
        TECH_SUPPORT("Tech Support Scam", "💻", "MEDIUM", "Fake technical support"),
        LOTTERY("Lottery/Prize Scam", "🎰", "HIGH", "Fake lottery or prize winnings"),
        EMPLOYMENT("Employment Scam", "💼", "MEDIUM", "Fake job offers"),
        RENTAL("Rental Scam", "🏠", "MEDIUM", "Fake rental or property listings"),
        INVESTMENT("Investment Scam", "📈", "CRITICAL", "Fraudulent investment opportunities"),
        IMPERSONATION("Impersonation Scam", "🎭", "CRITICAL", "Impersonating authority figures"),
        CHARITY("Charity Scam", "💚", "MEDIUM", "Fake charitable organizations"),
        ADVANCE_FEE("Advance Fee Scam", "💸", "HIGH", "Requires upfront payment for promised returns"),
        PHISHING("Phishing", "🎣", "CRITICAL", "Stealing credentials or personal info"),
        SOCIAL_MEDIA("Social Media Scam", "📱", "MEDIUM", "Scams via social media platforms"),
        MONEY_MULE("Money Mule", "💰", "CRITICAL", "Recruiting for money laundering"),
    }

    // ── Pattern and category data classes ──────────────────────────────────

    data class ScamPattern(
        val regex: Regex,
        val category: ScamCategory,
        val weight: Float,
        val description: String,
        val signalType: String = "keyword",   // keyword, phrase, urgency, financial, contact, action
    )

    data class ComboRule(
        val requiredTypes: Set<String>,
        val multiplier: Float,
    )

    data class CategoryDef(
        val category: ScamCategory,
        val patterns: List<ScamPattern>,
        val combos: List<ComboRule>,
        val minSignals: Int = 2,
        val baseThreshold: Float = 0.5f,
    )

    data class UniversalPattern(
        val regex: Regex,
        val signalType: String,
        val weight: Float,
        val description: String,
    )

    // ── Helper to build regex (case insensitive) ───────────────────────────

    private fun ri(pattern: String) = Regex(pattern, RegexOption.IGNORE_CASE)

    // ── GIFT_CARD patterns ─────────────────────────────────────────────────

    private val GIFT_CARD_PATTERNS = listOf(
        ScamPattern(ri("buy\\s*(?:some|me)?\\s*gift\\s*cards?"), ScamCategory.GIFT_CARD, 0.9f, "Request to buy gift cards", "action"),
        ScamPattern(ri("itunes\\s*cards?"), ScamCategory.GIFT_CARD, 0.8f, "iTunes gift card mention", "keyword"),
        ScamPattern(ri("google\\s*play\\s*cards?"), ScamCategory.GIFT_CARD, 0.8f, "Google Play card mention", "keyword"),
        ScamPattern(ri("steam\\s*(?:wallet|cards?)"), ScamCategory.GIFT_CARD, 0.8f, "Steam wallet/card mention", "keyword"),
        ScamPattern(ri("amazon\\s*gift\\s*cards?"), ScamCategory.GIFT_CARD, 0.8f, "Amazon gift card mention", "keyword"),
        ScamPattern(ri("redeem\\s*(?:the\\s*)?codes?"), ScamCategory.GIFT_CARD, 0.7f, "Redeem code instruction", "action"),
        ScamPattern(ri("scratch\\s*(?:off|the)\\s*(?:back|card)"), ScamCategory.GIFT_CARD, 0.85f, "Instruction to scratch card", "action"),
        ScamPattern(ri("send\\s*(?:me\\s*)?(?:the\\s*)?(?:code|pin|number)s?"), ScamCategory.GIFT_CARD, 0.7f, "Request to send codes", "action"),
        ScamPattern(ri("(?:take|send)\\s*(?:a\\s*)?(?:picture|photo|pic)\\s*(?:of)?\\s*(?:the)?\\s*(?:back|card|receipt)"), ScamCategory.GIFT_CARD, 0.85f, "Request for photo of card", "action"),
        ScamPattern(ri("(?:payment|pay)\\s*(?:in|via|with|by|using)\\s*gift\\s*cards?"), ScamCategory.GIFT_CARD, 0.9f, "Payment via gift cards", "financial"),
        ScamPattern(ri("(?:need|get|purchase)\\s*\\$?\\d+\\s*(?:worth|in)\\s*(?:of\\s*)?gift\\s*cards?"), ScamCategory.GIFT_CARD, 0.9f, "Specific gift card amount request", "financial"),
        ScamPattern(ri("(?:ebay|target|walmart|best\\s*buy)\\s*gift\\s*cards?"), ScamCategory.GIFT_CARD, 0.75f, "Retail gift card mention", "keyword"),
        ScamPattern(ri("don'?t\\s*tell\\s*(?:anyone|the\\s*cashier|them)"), ScamCategory.GIFT_CARD, 0.8f, "Secrecy instruction", "urgency"),
        ScamPattern(ri("keep\\s*(?:this|it)\\s*(?:between|private|secret|confidential)"), ScamCategory.GIFT_CARD, 0.7f, "Secrecy demand", "urgency"),
        ScamPattern(ri("gift\\s*cards?\\s*(?:is|are)\\s*(?:the\\s*)?(?:only|safest|fastest)\\s*(?:way|method|option)"), ScamCategory.GIFT_CARD, 0.9f, "Claims gift cards are only payment method", "phrase"),
        ScamPattern(ri("go\\s*to\\s*(?:walgreens|cvs|target|walmart|best\\s*buy|dollar)"), ScamCategory.GIFT_CARD, 0.6f, "Instruction to visit specific store", "action"),
    )

    // ── CRYPTO patterns ────────────────────────────────────────────────────

    private val CRYPTO_PATTERNS = listOf(
        ScamPattern(ri("guaranteed\\s*(?:daily\\s*)?returns?"), ScamCategory.CRYPTO, 0.9f, "Guaranteed returns promise", "financial"),
        ScamPattern(ri("bitcoin\\s*(?:investment|trading|opportunity)"), ScamCategory.CRYPTO, 0.8f, "Bitcoin investment pitch", "keyword"),
        ScamPattern(ri("crypto\\s*(?:investment|opportunity|trading)"), ScamCategory.CRYPTO, 0.8f, "Crypto investment pitch", "keyword"),
        ScamPattern(ri("double\\s*your\\s*(?:money|bitcoin|crypto|investment)"), ScamCategory.CRYPTO, 0.95f, "Double your money promise", "financial"),
        ScamPattern(ri("(?:earn|make|profit)\\s*\\$?\\d+[kK]?\\s*(?:daily|weekly|monthly|per\\s*(?:day|week|month))"), ScamCategory.CRYPTO, 0.85f, "Specific profit promise", "financial"),
        ScamPattern(ri("(?:send|deposit|invest)\\s*(?:your)?\\s*(?:bitcoin|btc|eth|crypto|usdt)"), ScamCategory.CRYPTO, 0.8f, "Request to send crypto", "action"),
        ScamPattern(ri("mining\\s*(?:contract|pool|opportunity|investment)"), ScamCategory.CRYPTO, 0.7f, "Mining investment", "keyword"),
        ScamPattern(ri("(?:forex|binary\\s*options?)\\s*(?:trading|signal|robot)"), ScamCategory.CRYPTO, 0.75f, "Forex/binary options", "keyword"),
        ScamPattern(ri("(?:100|200|300|500|1000)%\\s*(?:return|profit|roi|gain)"), ScamCategory.CRYPTO, 0.9f, "Extreme return promise", "financial"),
        ScamPattern(ri("nft\\s*(?:investment|opportunity|drop|mint|giveaway)"), ScamCategory.CRYPTO, 0.7f, "NFT investment pitch", "keyword"),
        ScamPattern(ri("(?:connect|verify|validate)\\s*(?:your\\s*)?wallet"), ScamCategory.CRYPTO, 0.85f, "Wallet connection request", "action"),
        ScamPattern(ri("(?:defi|yield\\s*farm|staking)\\s*(?:opportunity|platform|returns)"), ScamCategory.CRYPTO, 0.7f, "DeFi/yield farming pitch", "keyword"),
        ScamPattern(ri("(?:airdrop|free\\s*(?:bitcoin|crypto|tokens?))"), ScamCategory.CRYPTO, 0.65f, "Free crypto/airdrop offer", "keyword"),
        ScamPattern(ri("limited\\s*(?:time|spots?)\\s*(?:offer|available|remaining|left)"), ScamCategory.CRYPTO, 0.6f, "Artificial scarcity", "urgency"),
        ScamPattern(ri("seed\\s*phrase\\s*(?:verify|enter|provide|share)"), ScamCategory.CRYPTO, 0.95f, "Seed phrase request", "action"),
        ScamPattern(ri("private\\s*(?:key|keys)\\s*(?:share|enter|provide|send)"), ScamCategory.CRYPTO, 0.95f, "Private key request", "action"),
        ScamPattern(ri("risk[- ]?free\\s*(?:invest|trad|profit|return)"), ScamCategory.CRYPTO, 0.85f, "Risk-free investment claim", "financial"),
    )

    // ── ROMANCE patterns ───────────────────────────────────────────────────

    private val ROMANCE_PATTERNS = listOf(
        ScamPattern(ri("deployed\\s*(?:overseas|abroad|military)"), ScamCategory.ROMANCE, 0.85f, "Deployed overseas claim", "phrase"),
        ScamPattern(ri("send\\s*(?:me\\s*)?money\\s*(?:for\\s*)?(?:travel|flight|ticket|visa)"), ScamCategory.ROMANCE, 0.9f, "Money for travel request", "financial"),
        ScamPattern(ri("stuck\\s*(?:at\\s*)?(?:the\\s*)?(?:airport|customs|border)"), ScamCategory.ROMANCE, 0.8f, "Stuck at airport/customs", "phrase"),
        ScamPattern(ri("need\\s*(?:your\\s*)?help\\s*urgently"), ScamCategory.ROMANCE, 0.7f, "Urgent help request", "urgency"),
        ScamPattern(ri("(?:my\\s*)?(?:wife|husband|spouse)\\s*(?:died|passed|deceased)"), ScamCategory.ROMANCE, 0.7f, "Deceased spouse story", "phrase"),
        ScamPattern(ri("(?:oil\\s*rig|offshore|platform|ship|vessel)\\s*(?:worker|engineer|contractor)"), ScamCategory.ROMANCE, 0.8f, "Oil rig/offshore worker", "phrase"),
        ScamPattern(ri("(?:un|united\\s*nations|peacekeep|nato)\\s*(?:mission|soldier|officer|worker)"), ScamCategory.ROMANCE, 0.8f, "UN/peacekeeping mission claim", "phrase"),
        ScamPattern(ri("(?:leave|retirement|vacation)\\s*(?:approval|form|papers?|documents?)\\s*(?:fee|cost|charge)"), ScamCategory.ROMANCE, 0.85f, "Leave/retirement fee request", "financial"),
        ScamPattern(ri("(?:customs|shipping|clearance|release)\\s*fee"), ScamCategory.ROMANCE, 0.8f, "Customs/shipping fee", "financial"),
        ScamPattern(ri("(?:fell|falling)\\s*in\\s*love\\s*with\\s*(?:you|your)"), ScamCategory.ROMANCE, 0.5f, "Declaration of love", "phrase"),
        ScamPattern(ri("(?:doctor|surgeon|nurse|medical)\\s*(?:in\\s*)?(?:syria|afghanistan|iraq|yemen|ukraine)"), ScamCategory.ROMANCE, 0.75f, "Doctor in war zone claim", "phrase"),
        ScamPattern(ri("(?:gold|diamond|treasure)\\s*(?:bars?|mine|shipment)"), ScamCategory.ROMANCE, 0.7f, "Gold/diamond shipment claim", "phrase"),
        ScamPattern(ri("can'?t\\s*(?:access|reach|use)\\s*(?:my\\s*)?(?:bank|account|money|funds)"), ScamCategory.ROMANCE, 0.65f, "Cannot access funds claim", "financial"),
        ScamPattern(ri("(?:can'?t|cannot|unable\\s*to)\\s*(?:do\\s*)?(?:video|facetime|skype)\\s*call"), ScamCategory.ROMANCE, 0.7f, "Refuses video calls", "phrase"),
        ScamPattern(ri("(?:send|wire)\\s*(?:money\\s*)?(?:through|via)\\s*(?:western\\s*union|moneygram|zelle|wire)"), ScamCategory.ROMANCE, 0.85f, "Wire transfer request", "action"),
    )

    // ── INHERITANCE patterns ───────────────────────────────────────────────

    private val INHERITANCE_PATTERNS = listOf(
        ScamPattern(ri("(?:next\\s*of\\s*kin|beneficiary|heir)"), ScamCategory.INHERITANCE, 0.8f, "Next of kin/beneficiary mention", "keyword"),
        ScamPattern(ri("(?:deceased|late)\\s*(?:client|customer|relative|father|mother)"), ScamCategory.INHERITANCE, 0.75f, "Deceased person reference", "phrase"),
        ScamPattern(ri("\\$\\s*\\d+(?:\\.\\d+)?\\s*(?:million|billion|USD|usd)"), ScamCategory.INHERITANCE, 0.7f, "Large sum of money", "financial"),
        ScamPattern(ri("(?:unclaimed|dormant|abandoned)\\s*(?:funds?|money|account|deposit|inheritance)"), ScamCategory.INHERITANCE, 0.85f, "Unclaimed funds mention", "keyword"),
        ScamPattern(ri("(?:bank|barrister|solicitor|attorney|lawyer)\\s*(?:in\\s*)?(?:london|uk|switzerland|dubai)"), ScamCategory.INHERITANCE, 0.7f, "Foreign financial professional", "phrase"),
        ScamPattern(ri("(?:share|split|divide)\\s*(?:the\\s*)?(?:funds?|money|proceeds)\\s*(?:with\\s*(?:you|me))?"), ScamCategory.INHERITANCE, 0.85f, "Share money proposal", "financial"),
        ScamPattern(ri("(?:transfer|move|deposit)\\s*(?:the\\s*)?(?:funds?|money)\\s*(?:to|into)\\s*(?:your|an?)\\s*account"), ScamCategory.INHERITANCE, 0.8f, "Transfer money to your account", "action"),
        ScamPattern(ri("(?:processing|transfer|legal|handling|administrative)\\s*fees?"), ScamCategory.INHERITANCE, 0.75f, "Processing/transfer fee request", "financial"),
        ScamPattern(ri("(?:confidential|strictly\\s*private|do\\s*not\\s*disclose)"), ScamCategory.INHERITANCE, 0.6f, "Confidentiality demand", "urgency"),
        ScamPattern(ri("(?:will|testament|estate)\\s*(?:of\\s*the\\s*)?(?:late|deceased)"), ScamCategory.INHERITANCE, 0.7f, "Will/estate of deceased", "phrase"),
        ScamPattern(ri("(?:central\\s*bank|reserve\\s*bank|treasury)\\s*(?:of\\s*)?(?:nigeria|ghana|south\\s*africa|kenya)"), ScamCategory.INHERITANCE, 0.8f, "Foreign central bank reference", "phrase"),
        ScamPattern(ri("(?:trunk|box|consignment)\\s*(?:containing|with|of)\\s*(?:money|cash|gold|diamonds?)"), ScamCategory.INHERITANCE, 0.85f, "Physical package of money claim", "phrase"),
        ScamPattern(ri("(?:anti[- ]?money\\s*laundering|kyc|compliance)\\s*(?:fee|certificate)"), ScamCategory.INHERITANCE, 0.75f, "AML/KYC fee demand", "financial"),
    )

    // ── GOLD patterns ──────────────────────────────────────────────────────

    private val GOLD_PATTERNS = listOf(
        ScamPattern(ri("gold\\s*(?:dust|bars?|nuggets?|bullion)"), ScamCategory.GOLD, 0.75f, "Gold product mention", "keyword"),
        ScamPattern(ri("(?:alluvial|raw|unrefined)\\s*gold"), ScamCategory.GOLD, 0.8f, "Raw gold offer", "keyword"),
        ScamPattern(ri("(?:assay|purity)\\s*(?:report|certificate|test)"), ScamCategory.GOLD, 0.7f, "Assay/purity documentation", "keyword"),
        ScamPattern(ri("(?:kg|kilos?|kilogram|ounce|oz)\\s*(?:of\\s*)?gold"), ScamCategory.GOLD, 0.75f, "Gold quantity mention", "keyword"),
        ScamPattern(ri("gold\\s*(?:mine|mining|dealer|trader|supplier)"), ScamCategory.GOLD, 0.65f, "Gold business mention", "keyword"),
        ScamPattern(ri("(?:below|under)\\s*(?:market|spot)\\s*(?:price|value|rate)"), ScamCategory.GOLD, 0.85f, "Below market price offer", "financial"),
        ScamPattern(ri("(?:diplomatic|security|customs)\\s*(?:bag|pouch|box|consignment)"), ScamCategory.GOLD, 0.8f, "Diplomatic shipment claim", "phrase"),
        ScamPattern(ri("(?:refinery|smelting)\\s*(?:fee|cost|charge)"), ScamCategory.GOLD, 0.75f, "Refinery fee request", "financial"),
        ScamPattern(ri("(?:conflict|blood)\\s*(?:free|zone)\\s*(?:gold|mineral)"), ScamCategory.GOLD, 0.5f, "Conflict-free gold claim", "keyword"),
        ScamPattern(ri("(?:24\\s*karat|24k|999\\.9|99\\.99%)\\s*(?:pure|gold)?"), ScamCategory.GOLD, 0.6f, "Purity claim", "keyword"),
        ScamPattern(ri("(?:gold|mineral)\\s*(?:export|import)\\s*(?:license|permit|certificate)"), ScamCategory.GOLD, 0.7f, "Export license document", "keyword"),
        ScamPattern(ri("(?:storage|warehouse|vault)\\s*(?:fee|charge|cost)\\s*(?:for|to\\s*release)"), ScamCategory.GOLD, 0.75f, "Storage fee demand", "financial"),
    )

    // ── TECH_SUPPORT patterns ──────────────────────────────────────────────

    private val TECH_SUPPORT_PATTERNS = listOf(
        ScamPattern(ri("(?:your\\s*)?(?:computer|device|pc|mac)\\s*(?:is|has\\s*been)\\s*(?:infected|compromised|hacked)"), ScamCategory.TECH_SUPPORT, 0.9f, "Device infected claim", "phrase"),
        ScamPattern(ri("(?:virus|malware|trojan|ransomware)\\s*(?:detected|found|alert)"), ScamCategory.TECH_SUPPORT, 0.8f, "Virus detected alert", "keyword"),
        ScamPattern(ri("(?:call|contact)\\s*(?:us\\s*)?(?:immediately|now|urgently|right\\s*away)\\s*(?:at\\s*)?(?:\\+?\\d[\\d-\\s]{6,})"), ScamCategory.TECH_SUPPORT, 0.85f, "Call now with phone number", "contact"),
        ScamPattern(ri("(?:microsoft|apple|google|windows)\\s*(?:support|security|tech|help\\s*desk)"), ScamCategory.TECH_SUPPORT, 0.75f, "Tech company support impersonation", "keyword"),
        ScamPattern(ri("(?:remote\\s*access|teamviewer|anydesk|logmein)"), ScamCategory.TECH_SUPPORT, 0.8f, "Remote access software mention", "action"),
        ScamPattern(ri("(?:your\\s*)?(?:license|subscription|warranty)\\s*(?:has\\s*)?(?:expired|expiring)"), ScamCategory.TECH_SUPPORT, 0.65f, "Expired license claim", "phrase"),
        ScamPattern(ri("(?:refund|overpay|overcharg)\\s*(?:of\\s*)?\\$?\\d+"), ScamCategory.TECH_SUPPORT, 0.75f, "Refund/overpayment claim", "financial"),
        ScamPattern(ri("(?:install|download)\\s*(?:this|our|the)\\s*(?:software|app|tool|program|update)"), ScamCategory.TECH_SUPPORT, 0.7f, "Software install instruction", "action"),
        ScamPattern(ri("(?:firewall|security|protection)\\s*(?:has\\s*been\\s*)?(?:disabled|turned\\s*off|deactivated)"), ScamCategory.TECH_SUPPORT, 0.75f, "Security disabled claim", "phrase"),
        ScamPattern(ri("(?:one\\s*time|annual|lifetime)\\s*(?:fee|charge|subscription)\\s*(?:of\\s*)?\\$?\\d+"), ScamCategory.TECH_SUPPORT, 0.7f, "Service fee demand", "financial"),
        ScamPattern(ri("(?:show|see|view)\\s*(?:your\\s*)?(?:bank|account)\\s*(?:balance|statement)"), ScamCategory.TECH_SUPPORT, 0.85f, "Request to view bank balance", "action"),
        ScamPattern(ri("(?:call|phone|dial)\\s*(?:us|this\\s*number|back)?\\s*(?:at\\s*)?\\+?1?[- ]?\\(?\\d{3}\\)?[- ]?\\d{3}[- ]?\\d{4}"), ScamCategory.TECH_SUPPORT, 0.5f, "Call-back phone number in message", "contact"),
    )

    // ── LOTTERY patterns ───────────────────────────────────────────────────

    private val LOTTERY_PATTERNS = listOf(
        ScamPattern(ri("(?:you(?:'ve)?\\s*)?(?:won|winner|winning|selected|chosen)\\s*(?:a\\s*)?(?:prize|lottery|sweepstakes|jackpot|raffle)"), ScamCategory.LOTTERY, 0.9f, "Prize/lottery winning claim", "phrase"),
        ScamPattern(ri("(?:claim|collect|receive)\\s*(?:your\\s*)?(?:prize|winnings?|reward|award)"), ScamCategory.LOTTERY, 0.85f, "Claim your prize instruction", "action"),
        ScamPattern(ri("(?:lucky\\s*)?(?:number|ticket|email|draw)\\s*(?:was\\s*)?(?:selected|picked|chosen|drawn)"), ScamCategory.LOTTERY, 0.8f, "Lucky selection claim", "phrase"),
        ScamPattern(ri("(?:processing|handling|tax|insurance|delivery)\\s*fee\\s*(?:of\\s*)?\\$?\\d+"), ScamCategory.LOTTERY, 0.8f, "Upfront fee for prize", "financial"),
        ScamPattern(ri("(?:euro\\s*millions?|mega\\s*millions?|powerball|national\\s*lottery|lotto)"), ScamCategory.LOTTERY, 0.6f, "Major lottery name", "keyword"),
        ScamPattern(ri("(?:random\\s*(?:email\\s*)?selection|computer\\s*ballot|online\\s*(?:draw|selection))"), ScamCategory.LOTTERY, 0.75f, "Random selection process claim", "phrase"),
        ScamPattern(ri("(?:\\d+(?:,\\d{3})*(?:\\.\\d{2})?)\\s*(?:pounds?|euros?|dollars?)"), ScamCategory.LOTTERY, 0.5f, "Prize amount in words", "financial"),
        ScamPattern(ri("(?:ref(?:erence)?|batch|ticket|claim)\\s*(?:no|number|#|code)[:\\s]*[A-Z0-9/-]+"), ScamCategory.LOTTERY, 0.55f, "Claim reference number", "keyword"),
        ScamPattern(ri("(?:agent|claims?\\s*officer|fiduciary|coordinator)\\s*(?:name|contact|email)"), ScamCategory.LOTTERY, 0.65f, "Claims agent reference", "contact"),
        ScamPattern(ri("(?:keep\\s*(?:this\\s*)?)?(?:strictly\\s*)?confidential\\s*(?:until|do\\s*not)"), ScamCategory.LOTTERY, 0.6f, "Confidentiality instruction", "urgency"),
        ScamPattern(ri("(?:reply|respond)\\s*(?:with\\s*)?(?:your\\s*)?(?:full\\s*name|address|bank|details?)"), ScamCategory.LOTTERY, 0.75f, "Personal info request for claim", "action"),
    )

    // ── EMPLOYMENT patterns ────────────────────────────────────────────────

    private val EMPLOYMENT_PATTERNS = listOf(
        ScamPattern(ri("(?:work\\s*from\\s*home|remote\\s*(?:job|work|position|opportunity))"), ScamCategory.EMPLOYMENT, 0.5f, "Work from home offer", "keyword"),
        ScamPattern(ri("(?:no\\s*experience|no\\s*skills?)\\s*(?:needed|required|necessary)"), ScamCategory.EMPLOYMENT, 0.7f, "No experience needed claim", "phrase"),
        ScamPattern(ri("(?:earn|make)\\s*\\$?\\d+[kK]?\\s*(?:per|a|each|every)\\s*(?:week|month|day|hour)"), ScamCategory.EMPLOYMENT, 0.75f, "High earnings promise", "financial"),
        ScamPattern(ri("(?:pay|send|wire|transfer)\\s*(?:a\\s*)?(?:registration|training|equipment|materials?)\\s*fee"), ScamCategory.EMPLOYMENT, 0.9f, "Upfront job fee", "financial"),
        ScamPattern(ri("(?:data\\s*entry|(?:envelope|package)\\s*stuffing|survey\\s*(?:job|work))"), ScamCategory.EMPLOYMENT, 0.55f, "Typical scam job type", "keyword"),
        ScamPattern(ri("(?:hired|accepted|congratulations).*(?:immediately|right\\s*away|today)"), ScamCategory.EMPLOYMENT, 0.8f, "Instant hiring claim", "phrase"),
        ScamPattern(ri("(?:send|provide|share)\\s*(?:your\\s*)?(?:bank|account|routing)\\s*(?:details?|number|info)"), ScamCategory.EMPLOYMENT, 0.85f, "Request for bank details", "action"),
        ScamPattern(ri("(?:check|cashier'?s?\\s*check|money\\s*order).*(?:deposit|cash).*(?:send|transfer|wire)\\s*(?:back|remainder|rest|difference)"), ScamCategory.EMPLOYMENT, 0.95f, "Check deposit and send back", "financial"),
        ScamPattern(ri("(?:reshipping|package\\s*(?:forwarding|receiving)|receive\\s*(?:packages?|shipments?))"), ScamCategory.EMPLOYMENT, 0.8f, "Reshipping/forwarding job", "keyword"),
        ScamPattern(ri("(?:secret|mystery)\\s*(?:shopper|shopping)\\s*(?:job|opportunity|position)"), ScamCategory.EMPLOYMENT, 0.7f, "Mystery shopper job", "keyword"),
        ScamPattern(ri("(?:interview|hiring)\\s*(?:via|through|on)\\s*(?:hangouts|telegram|whatsapp|text)"), ScamCategory.EMPLOYMENT, 0.75f, "Interview via messaging app", "phrase"),
        ScamPattern(ri("(?:buy|purchase)\\s*(?:supplies|equipment|materials)\\s*(?:and|then)\\s*(?:we'?ll|company)\\s*reimburse"), ScamCategory.EMPLOYMENT, 0.85f, "Buy and reimburse scam", "financial"),
    )

    // ── RENTAL patterns ────────────────────────────────────────────────────

    private val RENTAL_PATTERNS = listOf(
        ScamPattern(ri("(?:below|under|cheaper\\s*than)\\s*(?:market|average|normal)\\s*(?:price|rate|rent|value)"), ScamCategory.RENTAL, 0.75f, "Below market price claim", "financial"),
        ScamPattern(ri("(?:deposit|first\\s*(?:month|and\\s*last))\\s*(?:before|to\\s*(?:secure|reserve|hold))"), ScamCategory.RENTAL, 0.7f, "Advance deposit demand", "financial"),
        ScamPattern(ri("(?:out\\s*of\\s*(?:town|state|country)|(?:overseas|abroad|traveling|relocated))"), ScamCategory.RENTAL, 0.65f, "Owner unavailable to show", "phrase"),
        ScamPattern(ri("(?:can'?t|unable\\s*to)\\s*(?:show|view|tour|visit)\\s*(?:the\\s*)?(?:property|apartment|house|unit)"), ScamCategory.RENTAL, 0.75f, "Cannot show property", "phrase"),
        ScamPattern(ri("(?:wire|transfer|send)\\s*(?:the\\s*)?(?:deposit|rent|money|payment)"), ScamCategory.RENTAL, 0.7f, "Wire deposit request", "action"),
        ScamPattern(ri("(?:key|keys?)\\s*(?:will\\s*be)?\\s*(?:mailed|shipped|sent|delivered)"), ScamCategory.RENTAL, 0.8f, "Keys to be mailed", "phrase"),
        ScamPattern(ri("(?:airbnb|vrbo)\\s*(?:verification|protection|guarantee)\\s*(?:fee|deposit)"), ScamCategory.RENTAL, 0.85f, "Fake platform fee", "financial"),
        ScamPattern(ri("(?:craigslist|facebook)\\s*(?:is\\s*)?(?:not\\s*)?(?:safe|secure|reliable).*(?:pay|send|transfer)\\s*(?:directly|outside)"), ScamCategory.RENTAL, 0.8f, "Off-platform payment push", "action"),
        ScamPattern(ri("(?:church|mission|missionary|ministry).*(?:(?:moved|relocated|transferred).*(?:abroad|overseas))"), ScamCategory.RENTAL, 0.7f, "Religious mission relocation story", "phrase"),
        ScamPattern(ri("(?:application|background\\s*check)\\s*fee\\s*(?:of\\s*)?\\$?\\d+"), ScamCategory.RENTAL, 0.6f, "Application fee request", "financial"),
        ScamPattern(ri("(?:first\\s*(?:come|person)|act\\s*(?:fast|now|quickly)|many\\s*(?:applicants|interested))"), ScamCategory.RENTAL, 0.6f, "Urgency pressure on rental", "urgency"),
    )

    // ── INVESTMENT patterns ────────────────────────────────────────────────

    private val INVESTMENT_PATTERNS = listOf(
        ScamPattern(ri("(?:guaranteed|risk\\s*free|no\\s*risk)\\s*(?:returns?|profit|income|gains?)"), ScamCategory.INVESTMENT, 0.9f, "Guaranteed/risk-free returns", "financial"),
        ScamPattern(ri("(?:insider|exclusive|private|vip)\\s*(?:information|tip|opportunity|access|deal)"), ScamCategory.INVESTMENT, 0.75f, "Insider/exclusive opportunity", "phrase"),
        ScamPattern(ri("(?:act|invest|join|sign\\s*up)\\s*(?:now|today|immediately|before\\s*(?:it'?s|too)\\s*(?:late|gone))"), ScamCategory.INVESTMENT, 0.7f, "Urgency to invest", "urgency"),
        ScamPattern(ri("(?:ponzi|pyramid|mlm|multi\\s*level|network\\s*marketing)"), ScamCategory.INVESTMENT, 0.6f, "MLM/pyramid scheme keyword", "keyword"),
        ScamPattern(ri("(?:passive|residual)\\s*income\\s*(?:stream|opportunity|system)"), ScamCategory.INVESTMENT, 0.6f, "Passive income promise", "keyword"),
        ScamPattern(ri("(?:only|just)\\s*\\$?\\d+\\s*(?:to\\s*)?(?:start|begin|get\\s*started|join|invest)"), ScamCategory.INVESTMENT, 0.65f, "Low entry investment", "financial"),
        ScamPattern(ri("(?:recruit|refer|invite)\\s*(?:\\d+\\s*)?(?:people|members|friends|others)"), ScamCategory.INVESTMENT, 0.8f, "Recruitment requirement", "action"),
        ScamPattern(ri("(?:compounding|compound)\\s*(?:interest|returns?|growth|profits?)"), ScamCategory.INVESTMENT, 0.5f, "Compounding returns claim", "financial"),
        ScamPattern(ri("(?:licensed|regulated|registered)\\s*(?:broker|advisor|platform|company)"), ScamCategory.INVESTMENT, 0.4f, "Legitimacy claim", "keyword"),
        ScamPattern(ri("(?:withdraw|withdrawal)\\s*(?:fee|tax|charge|penalty)\\s*(?:of\\s*)?\\$?\\d+"), ScamCategory.INVESTMENT, 0.85f, "Withdrawal fee demand", "financial"),
        ScamPattern(ri("(?:minimum|initial)\\s*(?:deposit|investment)\\s*(?:of\\s*)?\\$?\\d+"), ScamCategory.INVESTMENT, 0.5f, "Minimum deposit mention", "financial"),
        ScamPattern(ri("(?:get\\s*)?(?:rich|wealthy)\\s*(?:quick(?:ly)?|fast|overnight)"), ScamCategory.INVESTMENT, 0.8f, "Get rich quick claim", "phrase"),
    )

    // ── IMPERSONATION patterns ─────────────────────────────────────────────

    private val IMPERSONATION_PATTERNS = listOf(
        ScamPattern(ri("(?:this\\s*is|i\\s*am|calling\\s*from)\\s*(?:the\\s*)?(?:irs|internal\\s*revenue|tax\\s*(?:office|authority))"), ScamCategory.IMPERSONATION, 0.9f, "IRS/tax authority impersonation", "phrase"),
        ScamPattern(ri("(?:this\\s*is|i\\s*am|calling\\s*from)\\s*(?:the\\s*)?(?:fbi|cia|dea|dhs|customs|ice|police|sheriff)"), ScamCategory.IMPERSONATION, 0.9f, "Law enforcement impersonation", "phrase"),
        ScamPattern(ri("(?:arrest\\s*)?warrant\\s*(?:has\\s*been\\s*)?(?:issued|filed|pending)"), ScamCategory.IMPERSONATION, 0.85f, "Arrest warrant threat", "urgency"),
        ScamPattern(ri("(?:your\\s*)?(?:social\\s*security|ssn|identity)\\s*(?:has\\s*been\\s*)?(?:compromised|suspended|stolen|used)"), ScamCategory.IMPERSONATION, 0.85f, "SSN/identity compromised claim", "phrase"),
        ScamPattern(ri("(?:legal\\s*action|lawsuit|court\\s*(?:action|proceedings?))\\s*(?:will\\s*be\\s*)?(?:taken|filed|initiated)"), ScamCategory.IMPERSONATION, 0.75f, "Legal action threat", "urgency"),
        ScamPattern(ri("(?:pay|settle|resolve)\\s*(?:this\\s*)?(?:immediately|now|today)\\s*(?:or\\s*(?:you\\s*will\\s*)?(?:be\\s*arrested|face\\s*charges))"), ScamCategory.IMPERSONATION, 0.9f, "Pay or be arrested", "urgency"),
        ScamPattern(ri("(?:do\\s*not\\s*(?:hang\\s*up|call\\s*anyone|tell|inform|contact))"), ScamCategory.IMPERSONATION, 0.8f, "Isolation instruction", "urgency"),
        ScamPattern(ri("(?:verify|confirm)\\s*(?:your\\s*)?(?:social\\s*security|account|identity)\\s*(?:number|details?)"), ScamCategory.IMPERSONATION, 0.8f, "Identity verification demand", "action"),
        ScamPattern(ri("(?:this\\s*is|from)\\s*(?:your\\s*)?(?:bank|credit\\s*union|financial\\s*institution)"), ScamCategory.IMPERSONATION, 0.65f, "Bank impersonation", "phrase"),
        ScamPattern(ri("(?:ceo|boss|manager|director|executive).*(?:need|transfer|wire|send|buy)"), ScamCategory.IMPERSONATION, 0.8f, "CEO/boss impersonation request", "phrase"),
        ScamPattern(ri("(?:utility|electric|gas|water)\\s*(?:company|service|provider).*(?:disconnect|shut\\s*off|termination)"), ScamCategory.IMPERSONATION, 0.75f, "Utility shutoff threat", "phrase"),
        ScamPattern(ri("badge\\s*number\\s*(?:is\\s*)?\\d+"), ScamCategory.IMPERSONATION, 0.55f, "Fake badge number citation", "phrase"),
    )

    // ── CHARITY patterns ───────────────────────────────────────────────────

    private val CHARITY_PATTERNS = listOf(
        ScamPattern(ri("(?:donate|donation|contribute|give)\\s*(?:now|today|immediately|urgently)"), ScamCategory.CHARITY, 0.6f, "Urgent donation request", "urgency"),
        ScamPattern(ri("(?:disaster|hurricane|earthquake|flood|tsunami|wildfire)\\s*(?:relief|fund|victim|aid)"), ScamCategory.CHARITY, 0.5f, "Disaster relief appeal", "keyword"),
        ScamPattern(ri("(?:orphan|children|starving|homeless|refugee)\\s*(?:need|dying|suffering|desperate)"), ScamCategory.CHARITY, 0.55f, "Emotional appeal for children/vulnerable", "phrase"),
        ScamPattern(ri("(?:100|all)\\s*(?:percent|%)\\s*(?:of\\s*)?(?:donation|proceeds)\\s*(?:go|goes)\\s*(?:to|directly)"), ScamCategory.CHARITY, 0.7f, "100% donation claim", "phrase"),
        ScamPattern(ri("(?:wire|western\\s*union|moneygram|bitcoin|gift\\s*card)\\s*(?:donation|contribution|transfer)"), ScamCategory.CHARITY, 0.85f, "Unusual donation method", "financial"),
        ScamPattern(ri("(?:tax\\s*(?:deductible|receipt|write\\s*off)).*(?:guaranteed|promise|immediately)"), ScamCategory.CHARITY, 0.7f, "Tax deduction promise", "financial"),
        ScamPattern(ri("(?:thank\\s*(?:you|god)|bless\\s*you|god\\s*bless).*(?:send|donate|contribute|wire)"), ScamCategory.CHARITY, 0.5f, "Religious appeal with donation request", "phrase"),
        ScamPattern(ri("(?:cancer|veteran|police|firefighter)\\s*(?:fund|foundation|charity|benefit)"), ScamCategory.CHARITY, 0.4f, "Cause-specific charity name", "keyword"),
        ScamPattern(ri("(?:match(?:ing)?\\s*(?:your\\s*)?donation|double\\s*(?:your\\s*)?(?:impact|donation|contribution))"), ScamCategory.CHARITY, 0.55f, "Donation matching promise", "financial"),
        ScamPattern(ri("(?:every\\s*)?(?:dollar|penny|cent)\\s*(?:counts?|matters?|helps?).*(?:act\\s*now|donate\\s*now|today)"), ScamCategory.CHARITY, 0.6f, "Urgency in donation request", "urgency"),
        ScamPattern(ri("(?:cash\\s*only|gift\\s*cards?\\s*only|crypto\\s*only|bitcoin\\s*only)\\s*(?:donation|accepted)"), ScamCategory.CHARITY, 0.8f, "Cash-only donation requirement", "financial"),
    )

    // ── ADVANCE_FEE patterns ───────────────────────────────────────────────

    private val ADVANCE_FEE_PATTERNS = listOf(
        ScamPattern(ri("(?:pay|send|wire|transfer)\\s*(?:a\\s*)?(?:small\\s*)?(?:fee|charge|amount|deposit)\\s*(?:of\\s*)?\\$?\\d+\\s*(?:to\\s*)?(?:receive|claim|unlock|release)"), ScamCategory.ADVANCE_FEE, 0.9f, "Pay fee to receive money", "financial"),
        ScamPattern(ri("(?:loan|grant|funds?)\\s*(?:has\\s*been\\s*)?(?:approved|granted|ready)"), ScamCategory.ADVANCE_FEE, 0.7f, "Loan/grant approved claim", "phrase"),
        ScamPattern(ri("(?:processing|activation|insurance|certificate|notary|anti\\s*terrorism)\\s*fee"), ScamCategory.ADVANCE_FEE, 0.8f, "Advance processing fee", "financial"),
        ScamPattern(ri("(?:diplomat|courier|agent|representative)\\s*(?:will\\s*)?(?:deliver|bring|carry)\\s*(?:the\\s*)?(?:funds?|money|package|consignment)"), ScamCategory.ADVANCE_FEE, 0.8f, "Courier delivery claim", "phrase"),
        ScamPattern(ri("(?:trunk|box|consignment|package)\\s*(?:containing|with|of)\\s*(?:\\$?\\d+|money|cash|funds)"), ScamCategory.ADVANCE_FEE, 0.85f, "Package of money claim", "phrase"),
        ScamPattern(ri("(?:compensation|grant|award|stimulus)\\s*(?:from\\s*)?(?:the\\s*)?(?:government|un|united\\s*nations|imf|world\\s*bank)"), ScamCategory.ADVANCE_FEE, 0.8f, "Government compensation claim", "phrase"),
        ScamPattern(ri("(?:atm|visa|master)\\s*card\\s*(?:loaded\\s*with|worth|containing)\\s*\\$?\\d+"), ScamCategory.ADVANCE_FEE, 0.85f, "Loaded ATM card claim", "phrase"),
        ScamPattern(ri("(?:only|just|small)\\s*(?:fee|amount|charge)\\s*(?:of\\s*)?\\$?\\d+.*(?:receive|get|claim)\\s*\\$?\\d+"), ScamCategory.ADVANCE_FEE, 0.9f, "Pay small fee for big return", "financial"),
        ScamPattern(ri("(?:clearance|anti[- ]?money\\s*laundering|aml|kyc)\\s*(?:certificate|fee|charge)"), ScamCategory.ADVANCE_FEE, 0.8f, "AML/KYC fee demand", "financial"),
        ScamPattern(ri("(?:pay|send)\\s*(?:via\\s*)?(?:western\\s*union|moneygram|bitcoin|gift\\s*cards?)"), ScamCategory.ADVANCE_FEE, 0.75f, "Untraceable payment method", "financial"),
        ScamPattern(ri("(?:business\\s*proposal|mutual\\s*benefit|lucrative\\s*(?:deal|opportunity))"), ScamCategory.ADVANCE_FEE, 0.6f, "Business proposal lure", "phrase"),
        ScamPattern(ri("(?:trusted|reliable|honest)\\s*(?:person|individual|partner)\\s*(?:needed|required|wanted)"), ScamCategory.ADVANCE_FEE, 0.55f, "Trustworthy partner request", "phrase"),
    )

    // ── PHISHING patterns ──────────────────────────────────────────────────

    private val PHISHING_PATTERNS = listOf(
        ScamPattern(ri("(?:verify|confirm|update|validate)\\s*(?:your\\s*)?(?:account|identity|information|details?)"), ScamCategory.PHISHING, 0.7f, "Account verification request", "action"),
        ScamPattern(ri("(?:click|tap|open)\\s*(?:the\\s*)?(?:link|button|url)\\s*(?:below|here|to\\s*(?:verify|confirm|update))"), ScamCategory.PHISHING, 0.75f, "Click link instruction", "action"),
        ScamPattern(ri("(?:account|access)\\s*(?:will\\s*be\\s*)?(?:suspended|locked|terminated|closed|deactivated)"), ScamCategory.PHISHING, 0.8f, "Account suspension threat", "urgency"),
        ScamPattern(ri("(?:unusual|suspicious|unauthorized)\\s*(?:activity|login|transaction|sign\\s*in|access)"), ScamCategory.PHISHING, 0.65f, "Suspicious activity alert", "phrase"),
        ScamPattern(ri("(?:enter|provide|type)\\s*(?:your\\s*)?(?:password|login|credentials?|pin|ssn|social)"), ScamCategory.PHISHING, 0.85f, "Credential request", "action"),
        ScamPattern(ri("(?:within|in)\\s*(?:24|48|72)\\s*hours?"), ScamCategory.PHISHING, 0.5f, "Time pressure", "urgency"),
        ScamPattern(ri("(?:dear\\s*(?:valued\\s*)?(?:customer|user|member|client|sir|madam))"), ScamCategory.PHISHING, 0.4f, "Generic greeting", "phrase"),
        ScamPattern(ri("(?:security\\s*(?:team|department|center)|fraud\\s*(?:department|prevention|team))"), ScamCategory.PHISHING, 0.5f, "Security department impersonation", "keyword"),
        ScamPattern(ri("(?:otp|one\\s*time\\s*(?:password|code|pin)|verification\\s*code).*(?:share|send|provide|enter)"), ScamCategory.PHISHING, 0.9f, "OTP/code sharing request", "action"),
        ScamPattern(ri("(?:bit\\.ly|tinyurl|t\\.co|goo\\.gl|is\\.gd|rebrand\\.ly)"), ScamCategory.PHISHING, 0.6f, "URL shortener link", "keyword"),
        ScamPattern(ri("(?:apple\\s*id|icloud|paypal|netflix|amazon)\\s*(?:account|password|login|security)"), ScamCategory.PHISHING, 0.55f, "Service account phishing", "keyword"),
        ScamPattern(ri("(?:log\\s*in|sign\\s*in)\\s*(?:to\\s*)?(?:your\\s*)?(?:account|bank|portal)\\s*(?:to\\s*)?(?:verify|confirm|accept)"), ScamCategory.PHISHING, 0.75f, "Login for verification phishing", "action"),
    )

    // ── SOCIAL_MEDIA patterns ──────────────────────────────────────────────

    private val SOCIAL_MEDIA_PATTERNS = listOf(
        ScamPattern(ri("(?:instagram|facebook|tiktok|twitter|snapchat)\\s*(?:verification|verified|badge|checkmark)"), ScamCategory.SOCIAL_MEDIA, 0.7f, "Social media verification offer", "keyword"),
        ScamPattern(ri("(?:followers?|likes?|views?)\\s*(?:for\\s*)?(?:sale|cheap|buy|purchase|free)"), ScamCategory.SOCIAL_MEDIA, 0.65f, "Buy followers/likes offer", "keyword"),
        ScamPattern(ri("(?:hacked|compromised|stolen)\\s*(?:your\\s*)?(?:account|profile|page).*(?:click|verify|login)"), ScamCategory.SOCIAL_MEDIA, 0.8f, "Account hacked with link", "phrase"),
        ScamPattern(ri("(?:is\\s*this\\s*you|look\\s*what\\s*i\\s*found|have\\s*you\\s*seen\\s*this).*(?:video|photo|pic)"), ScamCategory.SOCIAL_MEDIA, 0.7f, "Curiosity bait with link", "phrase"),
        ScamPattern(ri("(?:brand|sponsor|ambassador|collab|influencer)\\s*(?:deal|opportunity|partnership|offer)"), ScamCategory.SOCIAL_MEDIA, 0.55f, "Fake brand deal", "keyword"),
        ScamPattern(ri("(?:copyright|violation|strike|report).*(?:appeal|verify|confirm|click)\\s*(?:here|below|the\\s*link)"), ScamCategory.SOCIAL_MEDIA, 0.8f, "Copyright strike phishing", "phrase"),
        ScamPattern(ri("(?:dm|message)\\s*(?:me|us)\\s*(?:for|to\\s*(?:get|receive|claim|learn))"), ScamCategory.SOCIAL_MEDIA, 0.45f, "DM for offer", "action"),
        ScamPattern(ri("(?:sugar\\s*(?:daddy|mommy|mama)|pay\\s*(?:your\\s*)?bills?)\\s*(?:looking|seeking|need|want)"), ScamCategory.SOCIAL_MEDIA, 0.8f, "Sugar daddy/mommy scam", "phrase"),
        ScamPattern(ri("(?:giveaway|free\\s*(?:iphone|macbook|ps5|money)).*(?:follow|like|share|retweet|comment)"), ScamCategory.SOCIAL_MEDIA, 0.65f, "Fake giveaway", "phrase"),
        ScamPattern(ri("(?:cash\\s*app|venmo|zelle|paypal)\\s*(?:flip|method|hack|glitch)"), ScamCategory.SOCIAL_MEDIA, 0.8f, "Payment app exploit claim", "phrase"),
        ScamPattern(ri("(?:send\\s*\\$?\\d+).*(?:get|receive|return)\\s*\\$?\\d+\\s*back"), ScamCategory.SOCIAL_MEDIA, 0.85f, "Cash flip promise", "financial"),
    )

    // ── MONEY_MULE patterns ────────────────────────────────────────────────

    private val MONEY_MULE_PATTERNS = listOf(
        ScamPattern(ri("(?:receive|accept)\\s*(?:funds?|money|payments?|transfers?)\\s*(?:in|into|to)\\s*(?:your\\s*)?(?:account|bank)"), ScamCategory.MONEY_MULE, 0.8f, "Receive money into your account", "action"),
        ScamPattern(ri("(?:transfer|send|forward|wire)\\s*(?:the\\s*)?(?:funds?|money|balance|amount|remainder)\\s*(?:to|minus|less|after\\s*(?:keeping|deducting))"), ScamCategory.MONEY_MULE, 0.9f, "Forward money after keeping cut", "action"),
        ScamPattern(ri("(?:keep|deduct|take)\\s*(?:\\d+%|\\$?\\d+)\\s*(?:as\\s*)?(?:your\\s*)?(?:commission|fee|payment|share|cut)"), ScamCategory.MONEY_MULE, 0.85f, "Keep commission from forwarded funds", "financial"),
        ScamPattern(ri("(?:payment|fund|money|transfer)\\s*(?:processing|forwarding|handling)\\s*(?:agent|representative|job|position)"), ScamCategory.MONEY_MULE, 0.9f, "Money forwarding job title", "keyword"),
        ScamPattern(ri("(?:financial|transaction|payment)\\s*(?:agent|processor|coordinator|manager)\\s*(?:position|role|job|opportunity)"), ScamCategory.MONEY_MULE, 0.85f, "Financial agent job offer", "keyword"),
        ScamPattern(ri("(?:your\\s*)?(?:personal\\s*)?(?:bank\\s*)?account\\s*(?:will\\s*be\\s*)?(?:used|needed)\\s*(?:for|to\\s*(?:process|receive|handle))"), ScamCategory.MONEY_MULE, 0.85f, "Account needed for processing", "action"),
        ScamPattern(ri("(?:bitcoin|crypto|western\\s*union|moneygram).*(?:forward|send|transfer)"), ScamCategory.MONEY_MULE, 0.8f, "Crypto/wire forwarding request", "action"),
        ScamPattern(ri("(?:company|business|client)\\s*(?:based|located)\\s*(?:in|from)\\s*(?:overseas|abroad|another\\s*country)"), ScamCategory.MONEY_MULE, 0.55f, "Overseas company claim", "phrase"),
        ScamPattern(ri("(?:simple|easy)\\s*(?:work|job|task).*(?:receive|send|forward|transfer)\\s*(?:money|funds?|payments?)"), ScamCategory.MONEY_MULE, 0.85f, "Easy job forwarding money", "phrase"),
        ScamPattern(ri("(?:open|set\\s*up)\\s*(?:a\\s*)?(?:new\\s*)?(?:bank\\s*)?account\\s*(?:for|to\\s*(?:receive|process))"), ScamCategory.MONEY_MULE, 0.8f, "Open account for processing", "action"),
        ScamPattern(ri("(?:do\\s*not|don'?t)\\s*(?:tell|inform|notify)\\s*(?:the\\s*)?(?:bank|anyone|police)\\s*(?:about|what)"), ScamCategory.MONEY_MULE, 0.7f, "Secrecy about transfers", "urgency"),
    )

    // ── Build category definitions ─────────────────────────────────────────

    private fun buildCategory(
        category: ScamCategory,
        patterns: List<ScamPattern>,
        minSignals: Int = 2,
        baseThreshold: Float = 0.5f,
        combos: List<ComboRule> = emptyList(),
    ): CategoryDef {
        val defaultCombos = if (combos.isEmpty()) listOf(
            ComboRule(setOf("keyword", "financial"), 1.3f),
            ComboRule(setOf("phrase", "action"), 1.4f),
            ComboRule(setOf("urgency", "financial"), 1.5f),
            ComboRule(setOf("urgency", "action"), 1.4f),
            ComboRule(setOf("phrase", "financial", "urgency"), 1.8f),
            ComboRule(setOf("keyword", "action", "financial"), 1.6f),
        ) else combos
        return CategoryDef(category, patterns, defaultCombos, minSignals, baseThreshold)
    }

    val ALL_CATEGORIES: List<CategoryDef> = listOf(
        buildCategory(ScamCategory.GIFT_CARD, GIFT_CARD_PATTERNS, minSignals = 2, baseThreshold = 0.6f),
        buildCategory(ScamCategory.CRYPTO, CRYPTO_PATTERNS, minSignals = 2, baseThreshold = 0.5f),
        buildCategory(ScamCategory.ROMANCE, ROMANCE_PATTERNS, minSignals = 2, baseThreshold = 0.5f),
        buildCategory(ScamCategory.INHERITANCE, INHERITANCE_PATTERNS, minSignals = 2, baseThreshold = 0.5f),
        buildCategory(ScamCategory.GOLD, GOLD_PATTERNS, minSignals = 2, baseThreshold = 0.5f),
        buildCategory(ScamCategory.TECH_SUPPORT, TECH_SUPPORT_PATTERNS, minSignals = 2, baseThreshold = 0.5f),
        buildCategory(ScamCategory.LOTTERY, LOTTERY_PATTERNS, minSignals = 2, baseThreshold = 0.5f),
        buildCategory(ScamCategory.EMPLOYMENT, EMPLOYMENT_PATTERNS, minSignals = 2, baseThreshold = 0.5f),
        buildCategory(ScamCategory.RENTAL, RENTAL_PATTERNS, minSignals = 2, baseThreshold = 0.5f),
        buildCategory(ScamCategory.INVESTMENT, INVESTMENT_PATTERNS, minSignals = 2, baseThreshold = 0.5f),
        buildCategory(ScamCategory.IMPERSONATION, IMPERSONATION_PATTERNS, minSignals = 2, baseThreshold = 0.5f),
        buildCategory(ScamCategory.CHARITY, CHARITY_PATTERNS, minSignals = 2, baseThreshold = 0.6f),
        buildCategory(ScamCategory.ADVANCE_FEE, ADVANCE_FEE_PATTERNS, minSignals = 2, baseThreshold = 0.5f),
        buildCategory(ScamCategory.PHISHING, PHISHING_PATTERNS, minSignals = 2, baseThreshold = 0.5f),
        buildCategory(ScamCategory.SOCIAL_MEDIA, SOCIAL_MEDIA_PATTERNS, minSignals = 2, baseThreshold = 0.5f),
        buildCategory(ScamCategory.MONEY_MULE, MONEY_MULE_PATTERNS, minSignals = 2, baseThreshold = 0.5f),
    )

    // ── Universal patterns (boost any category they match) ─────────────────

    val EXTRA_UNIVERSAL_PATTERNS: List<UniversalPattern> = listOf(
        UniversalPattern(ri("(?:don'?t|do\\s*not)\\s*tell\\s*(?:anyone|anybody|your\\s*(?:family|friends|bank))"), "urgency", 0.3f, "Secrecy demand"),
        UniversalPattern(ri("(?:act|respond|reply|do\\s*it)\\s*(?:now|immediately|urgently|asap|right\\s*away|at\\s*once)"), "urgency", 0.25f, "Immediate action demand"),
        UniversalPattern(ri("(?:western\\s*union|moneygram|wire\\s*transfer)"), "financial", 0.3f, "Untraceable payment method"),
        UniversalPattern(ri("(?:gift\\s*card|itunes|google\\s*play\\s*card|steam\\s*card)"), "financial", 0.3f, "Gift card payment"),
        UniversalPattern(ri("(?:bitcoin|btc|ethereum|eth|usdt|crypto\\s*(?:wallet|address))"), "financial", 0.2f, "Cryptocurrency mention"),
        UniversalPattern(ri("(?:send|share|provide)\\s*(?:your\\s*)?(?:bank|account|routing|swift|iban)\\s*(?:details?|number|info)"), "action", 0.35f, "Bank details request"),
        UniversalPattern(ri("(?:this\\s*is\\s*)?(?:confidential|private|secret|classified).*(?:don'?t|do\\s*not)\\s*(?:share|tell|disclose)"), "urgency", 0.3f, "Confidentiality with secrecy"),
        UniversalPattern(ri("(?:once\\s*in\\s*a\\s*lifetime|limited\\s*(?:time|offer|opportunity)|last\\s*chance|final\\s*(?:notice|warning|opportunity))"), "urgency", 0.25f, "Artificial scarcity/urgency"),
        UniversalPattern(ri("(?:i\\s*(?:am|'m)\\s*(?:a\\s*)?(?:nigerian|prince|diplomat|general|minister|widow|orphan))"), "phrase", 0.4f, "Nigerian prince trope"),
        UniversalPattern(ri("(?:your\\s*email\\s*(?:was|has\\s*been)\\s*(?:selected|chosen|picked))"), "phrase", 0.3f, "Email selected claim"),
        UniversalPattern(ri("(?:god|allah|jesus|lord)\\s*(?:has\\s*)?(?:directed|led|told|instructed)\\s*me"), "phrase", 0.25f, "Religious manipulation"),
        UniversalPattern(ri("(?:dying|terminal|cancer|illness|hospital).*(?:share|distribute|give\\s*away)\\s*(?:my\\s*)?(?:wealth|fortune|money|estate)"), "phrase", 0.35f, "Dying person distributing wealth"),
        UniversalPattern(ri("(?:100%\\s*(?:legit|legitimate|legal|risk\\s*free|safe|guaranteed))"), "phrase", 0.25f, "Legitimacy overclaiming"),
        UniversalPattern(ri("(?:no\\s*(?:strings|catch|hidden|obligation)|absolutely\\s*free|completely\\s*free)"), "phrase", 0.2f, "No-strings promise"),
        UniversalPattern(ri("(?:dear\\s*(?:friend|beloved|sir|madam|one|brother|sister))"), "phrase", 0.15f, "Overfamiliar greeting"),
        UniversalPattern(ri("(?:i\\s*got\\s*your\\s*(?:contact|email|number)\\s*from)"), "phrase", 0.2f, "Got your contact from claim"),
        UniversalPattern(ri("(?:atm\\s*card|debit\\s*card|credit\\s*card)\\s*(?:loaded|worth|containing|with)\\s*\\$?\\d+"), "financial", 0.35f, "Loaded card claim"),
        UniversalPattern(ri("(?:send|pay).*(?:bitcoin|btc|eth|usdt).*(?:address|wallet)"), "financial", 0.3f, "Send to crypto address"),
        UniversalPattern(ri("(?:whatsapp|telegram|signal|viber)\\s*(?:me|us)\\s*(?:on|at)?\\s*\\+?\\d"), "contact", 0.2f, "Move to messaging app"),
        UniversalPattern(ri("\\+(?:234|233|254|256|255|44|1)\\d{7,12}"), "contact", 0.15f, "Phone number in common scam regions"),
        UniversalPattern(ri("(?:kindly|humbly|respectfully)\\s*(?:respond|reply|get\\s*back|contact)"), "phrase", 0.15f, "Overly formal language"),
        UniversalPattern(ri("(?:awaiting|anticipating)\\s*your\\s*(?:urgent|immediate|swift|prompt)\\s*(?:response|reply)"), "urgency", 0.2f, "Urgent response demand"),
        UniversalPattern(ri("(?:rest\\s*assured|i\\s*assure\\s*you|trust\\s*me|believe\\s*me).*(?:legitimate|legal|safe|real)"), "phrase", 0.2f, "Trust reassurance"),
        UniversalPattern(ri("(?:congratulations|congrats).*(?:you(?:'ve)?\\s*(?:been|are)\\s*(?:selected|chosen|won|awarded))"), "phrase", 0.3f, "Congratulations with selection claim"),
    )

    // ── Whitelist patterns (suppress false positives) ──────────────────────

    val WHITELIST_PATTERNS: List<Regex> = listOf(
        ri("^(?:Your\\s+)?(?:order|delivery|package|shipment)\\s+(?:has\\s+been\\s+)?(?:shipped|delivered|confirmed|placed)"),
        ri("^(?:Thank\\s+you\\s+for\\s+your\\s+(?:order|purchase|payment))"),
        ri("^(?:Your\\s+(?:payment|transaction)\\s+of\\s+\\$?[\\d,.]+\\s+(?:to|at|for)\\s+\\w+\\s+(?:was|has\\s+been)\\s+(?:successful|completed|processed))"),
        ri("^(?:Your\\s+(?:OTP|verification\\s+code|login\\s+code)\\s+is\\s+\\d{4,8})"),
        ri("^(?:Your\\s+(?:account|password)\\s+has\\s+been\\s+(?:successfully\\s+)?(?:updated|changed|reset))"),
        ri("^(?:Reminder|Appointment|Meeting|Event):\\s+"),
        ri("(?:unsubscribe|opt\\s*out|manage\\s*(?:your\\s*)?(?:preferences|subscriptions?|notifications?))"),
    )

    // ── Public query API ───────────────────────────────────────────────────

    /** Return every pattern across all categories. */
    fun getAllPatterns(): List<ScamPattern> =
        ALL_CATEGORIES.flatMap { it.patterns }

    /** Return patterns for a single category. */
    fun getPatternsForCategory(cat: ScamCategory): List<ScamPattern> =
        ALL_CATEGORIES.first { it.category == cat }.patterns

    /** Return the universal/cross-category patterns. */
    fun getUniversalPatterns(): List<UniversalPattern> =
        EXTRA_UNIVERSAL_PATTERNS
}
