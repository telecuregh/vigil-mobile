package app.vigil.security.ml

import app.vigil.security.email.MailIntent
import java.util.Locale

/** A win and a concrete demand must be connected. Neither a draw nor a card name is proof. */
internal object PrizeRequests {
    private val cards = Regex("""\b(?:scratch(?:[ -]?(?:off|cards?|tickets?)|ies?| and win)|gift cards?|prepaid cards?|vouchers?|scratch(?: off)? (?:the )?(?:back|panel|strip|silver|coating|card|code))\b""")
    private val scratched = Regex("""\bscratch(?:ies?|ed|ing|card|off)?\b""")
    private val lottery = Regex("""\b(?:lotto|lotter(?:y|ies)|jackpot|sweepstakes?|prizes?|winnings?|raffle|lucky draw|scratch(?:[ -]?(?:off|cards?|tickets?)|ies?| and win))\b""")
    private val winner = Regex("""\b(?:you(?:'ve| have)? (?:just )?(?:won|been selected)|you(?:'re| are) (?:a |the |our )?winner|winner|winning (?:card|ticket)|claim (?:the |your )?(?:prize|winnings|jackpot)|your (?:winnings|prize)|congratulations|second prize|first prize|grand prize winner)\b""")
    private val demand = Regex("""\b(?:pay|wire|send|remit|transfer|deposit|cover)\b[^.!?\n]{0,50}\b(?:fees?|tax(?:es)?|levy|charges?|duty|insurance|clearance|shipping|postage|gift cards?|processing costs?)\b|\b(?:processing|handling|clearance|release|delivery|activation) fees? (?:is |are )?(?:required|due|payable)\b""")
    private val reveal = Regex("""\b(?:send|text|share|tell|read|give|forward|whatsapp|reply with|provide)\b[^.!?\n]{0,45}\b(?:pins?|codes?|voucher numbers?|card numbers?|photos?|pictures?|images?|snapshots?|passcodes?|otps?)\b""")
    private val photo = Regex("""\b(?:photos?|pictures?|images?|snapshots?)\b""")
    private val photoTarget = Regex("""\b(?:back|strip|panel|scratch(?:ed)?|pins?|codes?|cards?|vouchers?)\b""")
    private val caution = Regex("""\b(?:avoid|never|do not|don't|won't|beware|no need to|scammers?|fraudsters?|example of|already paid|(?:i|we|they)(?:'ll| will| can)? (?:send|pay|transfer)|no fees?|free of charge|not required)\b""")
    private val whitespace = Regex("""\s+""")

    fun won(t: String) = lottery.containsMatchIn(t) && winner.containsMatchIn(t) && !caution.containsMatchIn(t)
    fun card(t: String) = scratched.containsMatchIn(t) && cards.containsMatchIn(t) && !caution.containsMatchIn(t)
    fun fee(t: String) = demand.containsMatchIn(t) && !caution.containsMatchIn(t)
    fun code(t: String) = reveal.findAll(t).any { match ->
        !photo.containsMatchIn(match.value) || photoTarget.containsMatchIn(t)
    } && !caution.containsMatchIn(t)
    fun chargeProof() = Proof("prizecharge", "A prize claim asks for payment. Don't pay to collect winnings.", true)
    fun revealProof(prize: Boolean) = Proof("prizecode", if (prize) "A prize claim asks for a code or photo. Don't send it."
        else "Someone wants a card code or photo. Keep it private.", true)

    fun proof(raw: String): Proof? {
        val limited = raw.take(6000).lowercase(Locale.ROOT).replace('’', '\'')
        if (!lottery.containsMatchIn(limited) && !cards.containsMatchIn(limited)) return null
        val active = whitespace.replace(MailIntent.activeText(limited), " ")
        val requests = demand.findAll(active).map { it to false } + reveal.findAll(active).map { it to true }
        for ((match, secret) in requests.take(20)) {
            val near = active.substring(maxOf(0, match.range.first - 260), minOf(active.length, match.range.last + 141))
            if (caution.containsMatchIn(near)) continue
            if (secret && photo.containsMatchIn(match.value) && !photoTarget.containsMatchIn(near)) continue
            if (won(near)) return if (secret) revealProof(true) else chargeProof()
            // Generic gift-card requests already follow the saved-contact policy in ScamReasoner.
            if (secret && card(near)) return revealProof(false)
        }
        return null
    }
}
