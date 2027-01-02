package app.vigil.security.email

import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.UrlFeaturizer
import app.vigil.security.ml.UrlRedirects
import app.vigil.security.ml.UrlVerdict
import app.vigil.security.proof.Row

/** Compare claims with the current message only. No score, instructions or proof come from reviews. */
internal object ReportComparison {
    const val LABEL = "How this message compares"
    private val subscription = Regex("""(?i)\b(?:subscription|membership|plan|trial|billing agreement)s?\b""")
    private val renewal = Regex("""(?i)\b(?:auto(?:matic(?:ally)?)?[- ]?)?(?:renew(?:al|ed|ing|s)?|cancel(?:l?ation|l?ed|l?ing|s)?|recurring charge)\b""")
    private val link = Regex("""(?i)https?://\S+|www\.\S+|\b\S+@\S+\b""")
    private val split = Regex("""(?<=[.!?])\s+|\n+""")
    private val footer = Regex("""(?i)\b(?:unsubscribe|manage preferences|privacy policy)\b""")

    fun mail(public: List<Row>, text: String, anchors: List<Pair<String, String>>, sites: Set<String>): String {
        val billing = public.any { it.label == "Customer reviews" }
        if (sites.isEmpty() && !billing) return ""
        val active = MailIntent.activeText(text.take(6000))
        if (sites.isNotEmpty()) {
            fun reported(url: String) = UrlRedirects.expand(url).addresses.any { item ->
                val host = item.host.orEmpty()
                host in sites || UrlFeaturizer.registeredDomain(host) in sites
            }
            // A different URL elsewhere in the same email does not connect an action to a report.
            val direct = anchors.asSequence().take(24).any { (url, label) ->
                !footer.containsMatchIn(label) && MailIntent.consequential(label) && reported(url)
            } || split.splitToSequence(active).take(48).any { line ->
                val urls = ScamAnalyzer.extractUrls(line)
                urls.size == 1 && reported(urls.single()) && !footer.containsMatchIn(line) &&
                    MailIntent.consequential(line.replace(urls.single(), " "))
            }
            if (direct) return "A sensitive request includes a link to the reported domain. Verify separately."
            return "The report concerns a domain. I could not link it to a specific sensitive request."
        }
        // The reviewed entry concerns renewals and cancellations. Ignore URL text, footers and quoted history.
        val overlap = split.splitToSequence(link.replace(active, " ")).take(48).any { sentence ->
            !footer.containsMatchIn(sentence) && subscription.containsMatchIn(sentence) && renewal.containsMatchIn(sentence)
        }
        return when {
            overlap -> "This message also discusses renewal or cancellation. It cannot confirm a billing problem."
            text.length > 6000 -> "Only part of the message could be compared with the reviews."
            else -> "No clear connection to the billing complaints in the text checked."
        }
    }

    fun text(text: String, links: List<UrlVerdict>): List<Row> {
        val reported = links.filter { it.reportedDomain }.distinctBy { it.host }.take(3)
        if (reported.isEmpty()) return emptyList()
        val domains = reported.map { UrlFeaturizer.registeredDomain(it.host) }.toSet()
        return reported.map { Row("Website report", UrlFeaturizer.registeredDomain(it.host), it.registrationNote) } +
            Row(LABEL, mail(emptyList(), text, emptyList(), domains))
    }
}
