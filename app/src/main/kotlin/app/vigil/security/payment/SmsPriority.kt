package app.vigil.security.payment

import java.util.Locale

/** Auxiliary review only. Repeated words count once. Never suppress a warning or authorize a payment. */
internal object SmsPriority {
    private val guidance = Regex("""\b(?:never|do not|don't|dont|beware|scammers?|will not|avoid|for example|example of|no need to|unsubscribe|opt out)\b""")
    // A prize claim followed by a direct callback demand is independently reviewable.
    private val prizeCall = Regex("""\b(?:you(?: have|'ve)? won|you(?: are|'re) (?:a |the )?winner|claim your (?:cash|prize|reward|winnings))\b.{0,100}\b(?:call|dial|ring|phone)\b[ :+()-]{0,8}(?:[0-9][ .()-]?){8,}""", RegexOption.DOT_MATCHES_ALL)
    fun points(body: String): Int {
        val text = body.lowercase(Locale.ROOT)
        return smsWeights.last() + smsPatterns.indices.sumOf { if (smsPatterns[it].containsMatchIn(text)) smsWeights[it] else 0 }
    }
    fun review(body: String): String? {
        if (body.length !in 12..1200) return null
        val text = body.lowercase(Locale.ROOT)
        if (guidance.containsMatchIn(text)) return null
        fun seen(i: Int) = smsPatterns[i].containsMatchIn(text)
        if (seen(15)) return null
        if (prizeCall.containsMatchIn(text))
            return "A prize claim asks you to call a supplied number. Verify the offer independently before calling."
        if (points(text) < 220) return null
        // A sensitive account link can imply the requested action without a command verb.
        // A link alone or a numeric reference alone is insufficient.
        if (seen(9) && seen(7) && (seen(4) || seen(6) || seen(0) || seen(2))) {
            return "A link appears next to account or sign-in details. Open the service independently to check the request. Keep passwords and codes private."
        }
        if (!(seen(0) || seen(1) || seen(2))) return null
        val contact = when {
            seen(9) -> "a link"
            seen(10) -> "a long number"
            else -> return null
        }
        val topic = when {
            seen(5) -> "a prize or reward"
            seen(6) -> "a security warning"
            seen(4) -> "a financial request"
            seen(8) -> "a delivery"
            else -> return null
        }
        return "Check independently. The message combines $topic with $contact and asks you to act. Use contact details you already know."
    }
}
