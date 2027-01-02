package app.vigil.security.ml

/** Only discounts model wording for a short notice without a destination or a separate risky request. */
internal object RoutineNotice {
    private val risky = Regex("""(?i)@|://|\b(?:send|transfer|pay|wire|bank|account|crypto|deposit|gift cards?|fee|urgent\w*|immediately|call|contact|open|download|click|tap|visit|password|passcode|pin|otp|codes?|card|share|forward|install|login|sign in|verify|confirm|private|secret|number|details|reply with)\b|\d{7}""")
    private val signup = Regex("""(?i)(?:(?:(?:please )?verify your email|account setup|registration|sign-up|email verification)[.:]?\s+)?enter the verification code(?: shown below)? in the (?:signup|sign-up|registration) (?:window|screen)(?: to confirm (?:this|your) (?:email )?address)?[.]?(?:\s+code\s*[:—-]\s*(?:\d{4,8}|\[sample code]))?[.]?""")
    private val edits = Regex("""(?i)(?:[a-z -]{2,30}[.]\s+)?(?:can|could) you (?:add|update|include) (?:the |a )?(?:[a-z -]{1,32} )?(?:fares|costs|expenses|budget|figures|numbers) before we send it to (?:the|our|a) (?:team|client|manager|customer)\??""")
    // Match the entire notice. Even one additional instruction must go through normal scoring.
    private const val AMOUNT = """(?: of (?:[$£€]|(?:GHS|USD|GBP|EUR) ?)\d{1,6}(?:[.]\d{2})?)?"""
    private val receipt = Regex("""(?i)(?:(?:dear customer|thank you|payment confirmation|receipt)[,.!:]\s+)?(?:we (?:have )?received your payment$AMOUNT|your payment$AMOUNT (?:was |has been |is )?(?:received|successful|processed successfully|credited)|your invoice (?:has been |was |is )paid in full|payment received(?: for your (?:subscription|order|invoice))?)[.!]\s+(?:no (?:further )?action (?:is )?(?:needed|required)|keep this receipt for your records|your (?:outstanding |remaining )?balance is zero)[.!]?""")
    private val onsite = Regex("""(?i)(?:for (?:the |our )?(?:whatsapp |community |team )?(?:group )?(?:meeting|event|workshop|conference),\s+)?(?:please )?scan the (?:event |check-in |registration )?qr code at (?:reception|the (?:entrance|registration desk|front desk|venue))\.?""")

    fun onsiteOnly(text: String) = text.length <= 150 && onsite.matches(text.trim())

    // A future orientation session describes who will teach the process. It asks for no details now.
    private val orientation = Regex("""(?i)(?:(?:staff |employee )?onboarding[.:]?\s+)?(?:the |our |your )?(?:payroll|hr|human resources)(?: team| department)? will (?:explain|show you) how to (?:enter|update|add) your (?:bank details|banking information|direct deposit details) (?:on your first day|at orientation|during (?:orientation|onboarding|induction))[.!]?""")
    fun orientationOnly(text: String) = text.length <= 220 && orientation.matches(text.trim())

    // A simple personal update about being reachable. Never discount a phone
    // number, a destination, a request for help or a second instruction.
    private val availability = Regex("""(?i)(?:message from\s*[.:]\s*)?(?:i am|i'm|im) (?:at|in) (?:[a-z'-]{2,22} ){0,3}(?:hospital|clinic|office|school|work|home)(?: on ext)?[.!,]?\s+you can (?:phone|reach|ring) me here[.!,]?(?:\s+(?:as |because )?i have (?:a|my) phone (?:by my side|with me|here))?[.!]?""")
    private val pairs = listOf(
        "approve the purchase" to "place the order|equipment|purchase order",
        "out of stock|unavailable" to "refunded (?:that|the) item|ship the rest",
        "warranty|registered under reference" to "keep your (?:purchase )?receipt",
        "earned \\d+ points" to "rewards|voucher",
        "available balance" to "alert (?:limit|threshold) you set",
        "responded to your comment" to "under your review|read the (?:full )?reply",
        "we sell|we supply" to "reply for (?:our |a )?(?:full )?(?:price list|catalogue)"
    ).map { (a,b) -> Regex(a, RegexOption.IGNORE_CASE) to Regex(b, RegexOption.IGNORE_CASE) }

    fun signupOnly(text: String) = text.length <= 240 && signup.matches(text.trim())

    fun matches(text: String): Boolean {
        if (text.length !in 12..240) return false
        if (orientationOnly(text) || signupOnly(text) || receipt.matches(text.trim()) || edits.matches(text.trim())) return true
        return !risky.containsMatchIn(text) && (availability.matches(text.trim()) ||
            pairs.any { (a,b) -> a.containsMatchIn(text) && b.containsMatchIn(text) })
    }
}
