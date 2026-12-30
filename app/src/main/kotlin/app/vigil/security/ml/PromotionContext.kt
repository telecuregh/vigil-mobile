package app.vigil.security.ml

import app.vigil.security.gateway.InjectionScreen
import java.util.Locale

/** Evidence about the style of a message. Never authenticates the advertiser. */
internal object PromotionContext {
    const val STAGE = "promotion"
    const val SUMMARY = "Looks like a promotion. The advertiser hasn't been verified."
    private val weights by lazy {
        PROMOTION_WEIGHTS.trim().lineSequence().associate { it.substringBefore(' ') to it.substringAfter(' ').toInt() }
    }
    private val tokens = Regex("[a-zà-öø-ÿ]+")
    private val offer = Regex("""\d\s*%\s*(?:off|de réduction|descuento|discount|extra|bonus)|\b(?:sale|deals?|discounts?|discounted|special offer|clearance|save|savings|promo(?:tion)?s?|rewards?|coupons?|half price|prices?|percent off|bonus|double data|new arrivals|new collection|sponsored|advertisement|commercial|free (?:shipping|delivery|trial)|buy (?:one|two|1|2)|oferta|descuento|publicité|offre|réduction)\b""")
    private val retail = Regex("""\b(?:shop|store[s]?|checkout|order[s]?|purchases?|shipping|delivery|online|collection|stock[s]?|supplies|buy|products?|items?|showroom|restaurant|groceries|menu|meals?|hotel|catalogue|bundles?|airtime|data plan|streaming|subscribe|trial|terms apply|terms and conditions|opt out|unsubscribe|reply stop|participating|tienda|envío|magasin|livraison)\b""")
    // These invalidate the promotion exception. They do not establish fraud by themselves.
    private val danger = Regex("""\b(?:pay(?:ment)?s?|paid|send|transfer|deposit|fees?|wire|loan|wallet|momo|mobile money|bank|gift ?cards?|crypto\w*|invest\w*|profits?|returns? guaranteed|earn\w*|task[s]?|hiring|job[s]?|winner|won|winnings?|prizes?|lottery|selected you|you(?: have| ve)? been selected|claim|refund|rebate|cash|reward money|debit|charge|invoice|debt|owe|overdue|verification|verify|confirm|update|account|locked|suspend\w*|restore|reset|security|password|passcode|pass phrase|otp|pin|one time|card number|card details|cvv|ssn|identity|login|sign in|log in|submit|share|forward|provide|approve|authori[sz]e|remote|download|install|scan|qr|whatsapp|telegram|contact|call|dial|click|tap here|text me|new number|confidential|private|secret|contraseña|comisión|paga|envía|mot de passe|frais|payez|envoyez)\b|\breply\b(?! (?:stop|end)\b)|\b(?:enter|give|tell|read|text)\b.{0,36}\b(?:codes?|digits?|numbers?)\b""")
    private val contact = Regex("""@|(?:\d[\s.()\-]*){7}|\*\d{2,}|\[link to|\[phone number|\[email\]|\[number\]""")
    private val separator = Regex("""[^\p{L}\p{N}%]+""")
    internal fun score(text: String): Int {
        val words = tokens.findAll(text.lowercase(Locale.ROOT)).map { it.value }.toList()
        val terms = words.toMutableSet()
        terms += "bias_"
        words.zipWithNext { a,b -> terms.add(a+"_"+b) }
        return terms.sumOf { weights[it] ?: 0 }
    }

    // Whole short messages only. Any additional instruction, phone number or destination breaks the match.
    private val simpleDiscount = Regex("""(?i)(?:(?:discount for members|promo code inside|special offer|member discount)[.!:]?\s+)?(?:save \d{1,2}% on your next (?:stay|order|purchase|visit|booking)|(?:enter|use) (?:promo|discount|coupon) code [a-z0-9_-]{2,18} for \d{1,2}% off)[.!]?""")
    private val expiredNotice = Regex("""(?i)(?:(?:verify your email|access code|security code|verification code|password reset)[.:]?\s+)?(?:this|your|the) (?:temporary code|access code|verification (?:request|code)|security code|password reset (?:link|request)) (?:has )?expired[.!]?""")
    fun expired(text: String) = text.length <= 180 && expiredNotice.matches(text.trim())

    fun ordinary(text: String): Boolean {
        if (text.length <= 180 && simpleDiscount.matches(text.trim())) return true
        if (text.length !in 12..4000) return false
        val low = text.lowercase(Locale.ROOT)
        val flat = separator.replace(low," ")
        if (!offer.containsMatchIn(flat) || !retail.containsMatchIn(flat)) return false
        if (contact.containsMatchIn(low) || danger.containsMatchIn(flat) || ScamJudge.neverAsked(low)) return false
        if (score(low) < 900 || danger.containsMatchIn(separator.replace(Canon.of(text)," "))) return false
        if (ScamJudge.unknownSites(text).isNotEmpty() || InjectionScreen.hit(text)) return false
        return true
    }

    fun wordingOnly(proofs: List<Proof>) = proofs.all { it.id in setOf(ScamAnalyzer.WORDING, "sign-push", "sign-who", "sign-want") }
}
