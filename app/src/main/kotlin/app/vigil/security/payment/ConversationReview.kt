package app.vigil.security.payment

import app.vigil.security.ml.Canon
import app.vigil.security.ml.ScamWorld
import java.util.Locale

/** Incoming text from one conversation, in order. No sender inference or persistent profile. */
internal object ConversationReview {
    private val split = Regex("""[.!?;\n]+""")
    private val advice = Regex("""\b(?:(?:i|we)(?: will| can|'ll| am going to) (?:send|pay|transfer|approve|refund|cover|buy|deposit)|never|do not (?:send|pay|transfer|approve|refund)|don't (?:send|pay|transfer|approve|refund)|beware|scammers?|example of|we (?:will not|won't)|already paid|i paid|i sent you|payment received|no need to)\b""")
    private val action = Regex("""\b(?:send|wire|transfer|pay|deposit|buy|top up|cover|refund|approve)\b.{0,55}\b(?:money|funds|fee|deposit|bill|payment|gift cards?|flight|ticket|balance|account|prompt|me|it back|ghs|cedis)\b""")
    private val wallet = Regex("""\b(?:momo|mobile money|wallet|m-pesa)\b""")
    private val error = Regex("""\b(?:mistake|wrong number|accidentally|in error|to get paid|to receive)\b""")
    private val family = Regex("""\b(?:mum|mom|dad|mummy|daddy|mama|papa|your son|your daughter)\b""")
    private val device = Regex("""\b(?:new number|lost my phone|phone (?:is )?(?:broken|damaged|stolen|broke)|replacement phone)\b""")
    private val relationship = Regex("""\b(?:my love|sweetheart|darling|i love you|soulmate|our future together)\b""")
    private val pretext = Regex("""\b(?:visa|flight|ticket|customs|hospital|passport|travel|gift cards?|so we can meet)\b""")
    private val work = Regex("""\b(?:job|recruitment|vacancy|employment|tasks?|commission|remote work|interview|salary)\b""")
    private val advance = Regex("""\b(?:registration|processing|application|activation|unlock|withdraw|top up|secure the job|start work|training fee)\b""")
    private val isolate = Regex("""\b(?:between us|keep (?:it|this) secret|do not tell|don't tell|keep this private|tell nobody)\b""")
    private val repeat = Regex("""\b(?:final fee|last payment|one last payment|no more fees)\b""")
    private val another = Regex("""\b(?:another|again|extra|additional|more)\b""")

    fun review(input: String): List<String> {
        if (input.length !in 8..6000) return emptyList()
        val text = input.lowercase(Locale.ROOT).replace('’','\'')
        val findings = linkedSetOf<String>()
        val history = ArrayDeque<String>()
        for (part in split.splitToSequence(text)) {
            val line = part.trim()
            if (line.isEmpty()) continue
            if (advice.containsMatchIn(line) || line.length > 1200 || line.startsWith(">")) {
                history.clear()
                continue
            }
            val prior = history.joinToString(" ")
            val context = (prior + " " + line).takeLast(1200)
            app.vigil.security.ml.PrizeRequests.proof(context)?.let { findings.add(it.text) }
            if (action.containsMatchIn(line)) {
                fun has(r: Regex) = r.containsMatchIn(context)
                when {
                    wallet.containsMatchIn(context) && has(error) -> findings.add("Wallet request. Check your balance and ask the provider to handle reversals.")
                    has(family) && has(device) -> findings.add("Family payment request after a phone change. Call a number you already know.")
                    has(work) && has(advance) -> findings.add("Payment tied to work or earnings. Verify the employer independently before paying.")
                    has(relationship) && has(pretext) -> findings.add("An intimate appeal includes a request for money. Discuss it with someone you trust before paying.")
                }
                if (isolate.containsMatchIn(prior) && !app.vigil.security.ml.Household.celebration(context)) findings.add("A request for secrecy came before a request for money. Get an independent opinion.")
                if (repeat.containsMatchIn(prior) && another.containsMatchIn(line))
                    findings.add("A further payment follows an earlier claim that charges were final. Check the original agreement.")
            }
            history.addLast(line)
            if (history.size > 5) history.removeFirst()
        }
        val current = split.splitToSequence(text).filterNot { advice.containsMatchIn(it) || it.trimStart().startsWith(">") }
            .joinToString(". ").take(1200)
        if (current.isNotBlank()) {
            for (proof in ScamWorld.reason(Canon.plain(current), emptyList())) {
                if (proof.id in setOf("walletprompt","reversal","walletfee","family","jobpay") && findings.none {
                        it.startsWith(when(proof.id) {
                            "family" -> "Family payment"
                            "jobpay" -> "Payment tied"
                            else -> "Wallet request"
                        })
                    }) findings.add(proof.text)
            }
        }
        return findings.toList()
    }
}
