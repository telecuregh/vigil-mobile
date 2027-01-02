package app.vigil.security.ml

import java.util.Locale

/**
 * Link the story to the action the recipient is actually asked to take.
 * A supplied destination plus a sensitive action warrants a local review.
 * Only explicit disclosure by reply stands on its own as strong evidence.
 */
internal object DirectedRequest {
    private val paragraph = Regex("""\n[ \t]*\n""")
    private val sentence = Regex("""[.!?;]+(?:\s+|$)|\n""")
    private val history = Regex("""(?im)^[ \t]*(?:>|on [^\n]{1,180} wrote:|[- ]*(?:original|forwarded) message[- ]*$)""")
    private val link = Regex("""(?i)\b(?:https?://|www\.)\S+""")
    private val negate = Regex("""\b(?:avoid|never|don't|do not|we won't|we will not|beware|scammers?|example|training exercise|phishing simulation|no need|told me to|asked me to|must not|shouldn't)\b""")
    private val relay = Regex("""\b(?:reply (?:here |to (?:me|us|this (?:message|email)) )?with|(?:send|text|email|forward|give|message) (?:me|us)) (?:a |the |your |current |work |email |mailbox |login |account |company |network |banking |online |existing |user |username and |email and |username & ){0,5}(?:password|login credentials|passphrase|authentication token)\b""")
    private val credential = Regex("""\b(?:sign[ -]?in|log[ -]?in|authenticate|re-?authenticate|(?:verify|update|confirm|validate|reset|re-?activate|recover|restore|secure|unlock|re-?validate|enter) (?:the |your |our |my |email |work |company |mail |online |current |bank |banking |payment |personal |direct |account ){0,4}(?:password|credentials?|identity|account|access|details|information|deposit|profile|mailbox|email|billing|payment))\b""")
    private val challenge = Regex("""\b(?:suspend\w*|deactivat\w*|clos(?:ure|ed)|block(?:ed)?|locked|expir\w*|terminated|limited|exceeded|full|held|disabled|pending|interrupted|restricted|unusual|suspicious|unauthori[sz]ed|delayed|declined|payroll|direct deposit|paycheck|salary|overdue|past due|on hold)\b""")
    private val service = Regex("""\b(?:account|payment|billing|bank|mailbox|storage|e-?mail|inbox|password|payroll|wages|paycheck|salary|direct deposit|mfa|two[ -]factor|security|access|sign[ -]?in|log[ -]?in)\b""")
    private val voice = Regex("""\b(?:voice ?mail|voice (?:note|message|recording)|audio (?:message|recording)|missed call|incoming fax)\b""")
    private val play = Regex("""\b(?:hear|listen|play|retrieve|access|download|open|view)\b""")
    private val prize = Regex("""\b(?:winner|winnings|prize|jackpot|lottery|you(?:'ve| have)? won)\b""")
    private val claim = Regex("""\b(?:claim|redeem|collect|accept|receive)\b""")
    private val action = Regex("""\b(?:click|tap|follow|visit|use (?:this|the) link|proceed|go to|open (?:the|this) link|here|below|at|via)\b""")
    private val pressure = Regex("""\b(?:urgent\w*|immediately|today|now|within \d+ (?:hours?|minutes?)|before (?:midnight|it expires)|otherwise|avoid|prevent|lose|delete[d]?|permanently)\b""")
    private val safeRoute = Regex("""\b(?:in (?:the |your )?(?:usual |official )?(?:app|portal)|on (?:your |the )?device|using (?:your |the )?(?:usual|official)|number (?:on|printed)|independently|you already (?:have|know)|type (?:the )?address yourself)\b""")
    private val spaces = Regex("""\s+""")
    private val target = Regex("""\b(?:this link|the link (?:here|below)|link provided|button below|click here|tap here|attached (?:form|document|file))\b""")
    private val report = Regex("""\b(?:i|we|they|he|she) (?:will |might |can |could |would |did )?$""")
    const val ACCESS = "directed-access"
    const val SECRET = "reply-password"

    fun evidence(raw: String, urls: List<UrlVerdict>): Proof? {
        val input = raw.take(16_000).lowercase(Locale.ROOT).replace('’', '\'').replace("\r\n", "\n")
        if (!relay.containsMatchIn(input) && !target.containsMatchIn(input) &&
            (urls.isEmpty() || !link.containsMatchIn(input))) return null
        val text = input.take(history.find(input)?.range?.first ?: input.length)
        val external = urls.filter { it.reputationTier == "UNKNOWN" || !it.safe || UrlFeaturizer.sharedHost(it.host) }
            .map { it.host.lowercase(Locale.ROOT) }.filter { it.isNotBlank() }
        var review: Proof? = null
        for (block in paragraph.splitToSequence(text).take(60)) {
            var prior = ""
            for (part in sentence.splitToSequence(block).take(60)) {
                var directed = false
                val line = link.replace(spaces.replace(part.trim(), " ")) { match ->
                    val host = match.value.substringAfter("://").substringBefore('/').substringBefore('?').substringBefore(':')
                    if (external.any { it == host || host == "www.$it" }) directed = true
                    " [link] "
                }
                if (line.length !in 4..420 || negate.containsMatchIn(line)) { prior = ""; continue }
                val ask = relay.find(line)
                if (ask != null && !report.containsMatchIn(line.take(ask.range.first))) {
                    return Proof(SECRET, "Asks you to send your password or login credentials by message. Keep them private.", true)
                }
                val context = "$prior $line"
                prior = line
                if (safeRoute.containsMatchIn(context) || !directed && !(urls.isEmpty() && target.containsMatchIn(line))) continue
                val login = credential.containsMatchIn(context)
                val actionHere = action.containsMatchIn(line) || credential.containsMatchIn(line) || line.trim() == "[link]"
                if (!actionHere) continue
                val listen = voice.containsMatchIn(context) && play.containsMatchIn(context)
                val risk = challenge.containsMatchIn(context) && service.containsMatchIn(context)
                val reward = prize.containsMatchIn(context) && claim.containsMatchIn(context)
                if (listen && (login || pressure.containsMatchIn(context)) ||
                    risk && login || reward && (login || pressure.containsMatchIn(context))) {
                    review = Proof(ACCESS, "A request about an account, message or reward directs you to a supplied link or file. Check through the usual app first.", false)
                }
            }
        }
        return review
    }
}
