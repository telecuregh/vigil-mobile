package app.vigil.security.ml

import java.util.Locale

/** Match a premise and a directed request within the same or next short sentence.
 * Do not combine separate messages, quoted replies or unrelated paragraphs. */
internal object LinkedRequest {
    private val boundary = Regex("""(?im)^[ \t]*(?:>|on [^\n]{1,160} wrote:|[- ]*original message[- ]*$|[- ]*forwarded message[- ]*$)""")
    private val paragraph = Regex("""\n[ \t]*\n""")
    private val sentence = Regex("""[.!?;]+(?:\s+|$)|\n""")
    private val space = Regex("""\s+""")
    // Keep the presence of the link, but words in its domain/path are not prose or advice.
    private val destination = Regex("""\b(https?://|www\.)\S+""")
    private val negative = Regex("""\b(?:never|not|don't|dont|won't|avoid|beware|refuse|example|scammers?|fraudsters?|phishing|shouldn't|wouldn't|didn't|won’t|if anyone|if someone|no need|not to|do nothing)\b""")
    private val report = Regex("""\b(?:(?:i|we|they|he|she|you) (?:will |can |may |might |could |would |usually |already )?|(?:i|we|they|he|she|you)'ll |(?:asked|told|wanted) (?:us|me|them) to |(?:how|whether) to )$""")
    private val code = Regex("""\b(?:one[ -]time (?:code|password|passcode)|(?:login|sign[ -]?in|verification|security|authentication|two[ -]factor) code|otp)\b""")
    private val relay = Regex("""\b(?:(?:send|forward|text|read|give|repeat|dictate|relay|message|paste|share) (?:me |us )?(?:it|that|the code|those digits|the numbers?) (?:back\b|here\b|to (?:me|us|the agent)\b|with (?:me|us)\b|in (?:this|the) chat\b)|(?:send|text|give|read|tell) (?:me|us) (?:it|those digits|the numbers?|the code)\b|reply (?:here )?with (?:it|those digits|the code)\b)""")
    private val bank = Regex("""\b(?:(?:our |the )?(?:bank(?:ing)? (?:details|information|instructions)|bank account|payment instructions|remittance details|beneficiary|routing number) (?:has |have |was |were |just |recently |been |now |is |are ){0,4}(?:changed|updated|different|new|revised)|(?:changed|updated|revised|new|replacement) (?:our |the )?(?:bank(?:ing)? (?:details|information)|bank account|payment instructions|beneficiary|remittance details)|(?:we|i)(?:'ve| have)? (?:changed|switched) banks)\b""")
    private val route = Regex("""\b(?:(?:please |kindly )?(?:wire|remit|send|route|direct|transfer|pay|settle) (?:the |your |all |this |any |next |future |outstanding |remaining |pending |open ){0,4}(?:invoices?|balance|funds|payments?|money|amount due|deposit|rent)\b.{0,48}\b(?:instead|there|below|attached|enclosed|new|updated|revised|to this|to these|to that)|(?:use|follow) (?:the |our |these |this ){0,2}(?:attached|new|updated|revised|enclosed|replacement) (?:details|instructions|account|beneficiary|iban)\b.{0,42}\b(?:payment|invoice|balance|transfer|rent|wire)s?)\b""")
    private val funds = Regex("""\b(?:suspicious (?:activity|transfer|transaction)|unauthori[sz]ed (?:access|payment|transfer|activity)|account (?:is |has been )?(?:compromised|at risk|breached)|fraud (?:alert|department|team))\b""")
    private val move = Regex("""\b(?:move|transfer|send|wire) (?:all |the |your |remaining |available ){0,4}(?:money|funds|savings|balance) (?:over )?(?:to|into) (?:a |our |the |this |your ){0,2}(?:temporary|protected|secure|holding|reserve|safeguarding|safety|suspense) (?:wallet|account)\b""")

    private val concealmentAdvice = Regex("""\b(?:scammers?|fraudsters?|warning|beware|example|anyone|someone|they (?:say|said|told)|asked me|told me)\b""")
    private val bankingScreen = Regex("""\b(?:share your screen|start screen sharing|turn on screen sharing)\b.{0,48}\b(?:open|sign in to|log in to|show) (?:your |the )?(?:bank(?:ing)?|mobile money|wallet) (?:app|account|portal)\b""")
    fun evidence(raw: String): List<Proof> {
        val input = raw.take(16000).lowercase(Locale.ROOT).replace('’','\'').replace("\r\n","\n")
        val current = Advice.without(input.substringBeforeQuote())
        val found = linkedMapOf<String, Proof>()
        for (block in paragraph.splitToSequence(current).take(80)) {
            if (block.length <= 600 && "conceal" !in found && !concealmentAdvice.containsMatchIn(block))
                RequestPatterns.concealment(block)?.let { found[it.id] = it }
            var previous = ""
            var earlier = ""
            for (part in sentence.splitToSequence(block).take(100)) {
                val prose = part.trim().replace(space," ")
                val line = if (prose.length <= 420) destination.replace(prose) { it.groupValues[1] } else prose
                if (line.length !in 4..420 || negative.containsMatchIn(line)) {
                    earlier = ""
                    previous = ""
                    continue
                }
                fun match(premise: Regex, request: Regex): Boolean {
                    val start = request.find(line)?.range?.first ?: return false
                    val intro = line.take(start)
                    if (report.containsMatchIn(intro) && !intro.endsWith("can you ") && !intro.endsWith("could you ") && !intro.endsWith("would you ")) return false
                    return premise.containsMatchIn(previous) || premise.containsMatchIn(intro)
                }
                val share = bankingScreen.find(line)
                if (share != null && !report.containsMatchIn(line.take(share.range.first))) {
                    found["remote"] = Proof("remote","Asks you to show a financial account while sharing your screen. Stop sharing before opening it.",true)
                }
                if (match(code,relay)) found["code"] = Proof("code","Asks you to pass along a private login code. Keep it to yourself.",true)
                if (match(funds,move)) found["safeacct"] = Proof("safeacct","Uses a fraud warning to move money into another account. Contact your bank independently.",true)
                if (match(bank,route)) found["reroute"] = Proof("reroute","New banking instructions redirect a payment. Verify the change using a number you already trust.",true)
                RequestPatterns.collect("$earlier $previous".trim(), line, found)
                earlier = previous
                previous = line
            }
        }
        return found.values.toList()
    }

    private fun String.substringBeforeQuote() = take(boundary.find(this)?.range?.first ?: length)
}
