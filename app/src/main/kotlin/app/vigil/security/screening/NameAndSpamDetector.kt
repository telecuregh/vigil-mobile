package app.vigil.security.screening

import android.content.Context
import app.vigil.security.core.Severity

/**
 * Detects spam / scam signals from **names** and **numbers**:
 * - Spoofed brand / government / bank display names and alphanumeric sender IDs
 * - Known spam / wangiri / premium prefixes (seed data)
 * - Structural scam patterns in caller labels
 *
 * Conservative: brand names alone are suspicious but not automatic proof of scam
 * unless combined with other signals or on the hard block seed list.
 */
object NameAndSpamDetector {

    /** Brands / agencies commonly impersonated in SMS and calls. */
    val IMPERSONATED_NAMES = listOf(
        // Government / tax / benefits
        "IRS", "INTERNAL REVENUE", "SOCIAL SECURITY", "SSA", "MEDICARE", "MEDICAID",
        "USCIS", "IMMIGRATION", "BORDER PATROL", "FBI", "DEA", "CIA", "NSA",
        "DEPARTMENT OF JUSTICE", "DOJ", "TREASURY", "SECRET SERVICE",
        "HMRC", "DVLA", "NHS", "POLICE", "CRA", "REVENUE CANADA", "SERVICE CANADA",
        "ATO", "CENTRELINK", "AUSTRALIAN TAX",
        // Banks / payments
        "PAYPAL", "VENMO", "ZELLE", "CASHAPP", "CASH APP", "WESTERN UNION", "MONEYGRAM",
        "CHASE", "BANK OF AMERICA", "BOFA", "WELLS FARGO", "CITIBANK", "CITI ",
        "CAPITAL ONE", "AMERICAN EXPRESS", "AMEX", "DISCOVER", "US BANK", "PNC BANK",
        "TD BANK", "HSBC", "BARCLAYS", "LLOYDS", "NATWEST", "SANTANDER", "RBC", "SCOTIABANK",
        "TD CANADA", "BMO", "CIBC", "ANZ", "NAB", "COMMONWEALTH BANK", "WESTPAC",
        // Tech / delivery / retail
        "APPLE", "APPLE ID", "APPLE SUPPORT", "ICLOUD", "GOOGLE", "MICROSOFT", "WINDOWS",
        "AMAZON", "AMZL", "AWS", "NETFLIX", "SPOTIFY", "META", "FACEBOOK", "INSTAGRAM",
        "WHATSAPP", "TELEGRAM", "DHL", "FEDEX", "UPS", "USPS", "ROYAL MAIL", "PARCELFORCE",
        "EBAY", "ETSY", "WALMART", "TARGET", "COSTCO",
        // Telecom / utilities
        "VERIZON", "AT&T", "ATT", "T-MOBILE", "TMOBILE", "SPRINT", "VODAFONE", "EE ", "O2 ", "THREE",
        "BT ", "XFINITY", "COMCAST",
        // Crypto / investment scam favorites
        "COINBASE", "BINANCE", "KRAKEN", "ROBINHOOD", "FIDELITY", "VANGUARD",
    )

    /** Phrases that often appear next to a brand in scam sender names. */
    private val SCAM_NAME_SUFFIXES = listOf(
        "SUPPORT", "SECURITY", "ALERT", "VERIFY", "VERIFICATION", "HELP DESK", "HELPDESK",
        "SERVICE", "SERVICES", "TEAM", "CENTER", "CENTRE", "DEPT", "DEPARTMENT",
        "REFUND", "REWARD", "PRIZE", "WINNER", "LOTTO", "LOTTERY", "CUSTOMS", "DELIVERY",
        "FRAUD", "PROTECTION", "ACCOUNT", "UPDATE", "NOTICE", "URGENT"
    )

    /** Exact alphanumeric sender IDs that are almost always abusive when not from a real short-code path. */
    private val HIGH_RISK_ALPHA = setOf(
        "IRS", "SSAFBI", "SSASCAM", "APPLE", "AMAZON", "PAYPAL", "NETFLIX", "MICROSOFT",
        "GOOGLE", "USPS", "DHL", "FEDEX", "UPS", "BANK", "FRAUD", "VERIFY", "SECURE",
        "REFUND", "PRIZE", "WINNER", "CRYPTO", "BITCOIN", "BTC"
    )

    /** True when [phrase] appears in [text] as whole words, not inside another word. */
    private fun wholeWord(text: String, phrase: String): Boolean =
        Regex("(^|[^A-Z0-9])" + Regex.escape(phrase.trim()) + "($|[^A-Z0-9])").containsMatchIn(text)

    data class NameVerdict(
        val displayName: String,
        val impersonates: String?,          // brand/agency matched
        val severity: Severity,
        val score: Float,
        val reasons: List<String>,
        val isLikelyScamName: Boolean
    )

    /**
     * Assess a caller ID name, CNAM, or alphanumeric SMS sender.
     */
    fun warnForMessage(name: NameVerdict, stage: String): Boolean {
        // A bare store name is ambiguous. Keep support suffixes, government, bank and other high-risk names.
        val storeOnly = stage == app.vigil.security.ml.PromotionContext.STAGE &&
            name.impersonates in setOf("AMAZON", "NETFLIX", "APPLE", "MICROSOFT", "GOOGLE") &&
            name.reasons.size == 1 && name.severity == Severity.MEDIUM
        return name.isLikelyScamName && !storeOnly
    }

    fun assessName(rawName: String?): NameVerdict {
        val name = rawName?.trim().orEmpty()
        if (name.isBlank()) {
            return NameVerdict("", null, Severity.INFO, 0f, emptyList(), false)
        }
        val upper = name.uppercase()
            .replace(Regex("""[^A-Z0-9\s&+\-]"""), " ")
            .replace(Regex("""\s+"""), " ")
            .trim()
        val reasons = mutableListOf<String>()
        var risk = 0f
        var matched: String? = null

        // Exact high-risk alpha IDs
        val compact = upper.replace(" ", "").replace("-", "")
        if (compact in HIGH_RISK_ALPHA || upper in HIGH_RISK_ALPHA) {
            matched = upper
            reasons += "Sender name \"$name\" matches a brand/agency often used in SMS/call scams"
            risk += 0.55f
        }

        // Brand contained in name
        if (matched == null) {
            for (brand in IMPERSONATED_NAMES) {
                val b = brand.trim()
                val bCompact = b.replace(" ", "")
                // Whole words only ("DEAN" is not DEA, "PATRICIA" is not CIA); long names may be run together ("BANKOFAMERICA").
                if (b.length >= 3 && (wholeWord(upper, b) || (bCompact.length >= 8 && compact.contains(bCompact)))) {
                    matched = b
                    reasons += "Name claims to be \"$b\" (commonly impersonated)"
                    risk += 0.4f
                    break
                }
            }
        }

        // Brand + scam suffix → stronger signal
        if (matched != null) {
            val hasSuffix = SCAM_NAME_SUFFIXES.any { upper.contains(it) }
            if (hasSuffix) {
                reasons += "Name combines a brand with support/security/refund-style wording"
                risk += 0.25f
            }
        }

        // Generic scam labels without a number
        val genericScam = listOf(
            "SCAM", "SPAM", "FRAUD ALERT", "ACCOUNT SUSPENDED", "VERIFY NOW",
            "TAX REFUND", "WON PRIZE", "FREE GIFT", "CUSTOMS FEE", "LAST WARNING"
        )
        for (g in genericScam) {
            if (wholeWord(upper, g)) {
                reasons += "Name contains scam-style phrase \"$g\""
                risk += 0.35f
            }
        }

        // All-caps long names with digits mixed in (robocall CNAM style)
        if (name.length >= 8 && name.count { it.isUpperCase() } > name.length * 0.7 &&
            name.any { it.isDigit() } && matched == null
        ) {
            reasons += "Unusual all-caps name with digits (common on robocall labels)"
            risk += 0.15f
        }

        val score = risk.coerceIn(0f, 1f)
        val sev = when {
            score >= 0.75f -> Severity.HIGH
            score >= 0.45f -> Severity.MEDIUM
            score >= 0.2f -> Severity.LOW
            else -> Severity.INFO
        }
        return NameVerdict(
            displayName = name,
            impersonates = matched,
            severity = sev,
            score = score,
            reasons = reasons.ifEmpty { listOf("No known brand/scam name signals") },
            isLikelyScamName = score >= 0.45f
        )
    }

    /**
     * Combined number + optional display name assessment used by call/SMS screening.
     */
    fun assessCaller(
        ctx: Context,
        number: String?,
        displayName: String? = null,
        isHidden: Boolean = false
    ): CombinedVerdict {
        val numV = NumberIntel.assessCall(ctx, number, isHidden)
        val nameV = assessName(displayName)
        val reasons = (numV.reasons + nameV.reasons).distinct()
        val score = maxOf(numV.score, nameV.score).let { base ->
            // Corroboration: risky name + risky number
            if (numV.score >= 0.25f && nameV.score >= 0.4f) (base + 0.15f).coerceAtMost(1f) else base
        }
        val sev = when {
            numV.severity == Severity.CRITICAL || score >= 0.85f -> Severity.CRITICAL
            score >= 0.55f || nameV.severity >= Severity.HIGH -> Severity.HIGH
            score >= 0.3f || nameV.severity >= Severity.MEDIUM -> Severity.MEDIUM
            score > 0.1f -> Severity.LOW
            else -> Severity.INFO
        }
        val label = when {
            numV.inContacts -> "Contact"
            sev >= Severity.HIGH -> "Likely scam"
            sev >= Severity.MEDIUM -> "Possible spam"
            nameV.impersonates != null -> "Possible impersonation"
            else -> "Unknown"
        }
        return CombinedVerdict(
            number = numV.number,
            displayName = displayName.orEmpty(),
            severity = sev,
            score = score,
            reasons = reasons,
            inContacts = numV.inContacts,
            isShortCode = numV.isShortCode,
            isAlphaSender = numV.isAlphaSender,
            impersonates = nameV.impersonates,
            label = label
        )
    }

    data class CombinedVerdict(
        val number: String,
        val displayName: String,
        val severity: Severity,
        val score: Float,
        val reasons: List<String>,
        val inContacts: Boolean,
        val isShortCode: Boolean,
        val isAlphaSender: Boolean,
        val impersonates: String?,
        val label: String
    )
}
