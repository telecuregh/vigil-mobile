package app.vigil.security.identity

import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import org.jsoup.nodes.Document

/** The text of a notice is evidence about a policy, never a reading of an account switch. */
internal object AdNotice {
    enum class Risk(val title: String) {
        UNKNOWN("Notice unavailable"), NONE("No clear ad or sale wording found"),
        SHARING("Notice mentions sharing data"), ADS("Notice mentions targeted ads"),
        AD_SHARING("Notice mentions sharing for ads"), SALE_CHOICE("Notice offers a data sale opt-out"),
        SALE("Notice mentions selling data"),
        DEFAULT_ADS("Notice describes ads on by default"),
        DEFAULT_SHARE("Notice describes sharing on by default"), DEFAULT_SALE("Notice describes sale on by default")
    }
    private val personal = Regex("""\b(?:personal (?:data|information)|your (?:personal )?(?:data|information|activity|identifiers)|data (?:we|that we) (?:sell|share)|advertising identifiers)\b""")
    private val sale = Regex("""\b(?:we|our (?:company|partners)) (?:may |sometimes |also |do |can |will |have )?(?:sell|share|sold|shared|sell or share)\b""")
    private val ads = Regex("""\b(?:personali[sz]ed ads|personali[sz]ed advertising|targeted advertising|interest[- ]based ads|ad personali[sz]ation|cross[- ]context behavio[u]?ral advertising)\b""")
    private val enabled = Regex("""\b(?:(?:switched on|turned on|on|active|enabled|selected) by default|automatically (?:enrolled|opted in)|opted in (?:by default|automatically))\b""")
    private val negated = Regex("""\b(?:not|never|no longer|don't|doesn't|won't|do not|off by default|disabled by default|only if|only with|unless|opt out of|whether|if you|consent required|for example|opted out|automatically excluded|without your consent)\b""")
    private val separate = Regex("""[;!?]|\b(?:but|however|whereas|although)\b""")
    private val selling = Regex("""\b(?:sell|sold|selling|sale)\b""")
    private val affirmative = Regex("""\b(?:your (?:personal )?(?:information|data)|personal (?:information|data)) (?:is|are) (?:sold|shared)(?: by default)?\b""")
    private val defaultPractice = Regex("""^(?:by default,? we (?:sell|share) (?:your |your personal |personal )(?:information|data)|we (?:sell|share) (?:your |your personal |personal )(?:information|data) by default|(?:your |your personal |personal )(?:information|data) (?:is|are) (?:sold|shared) by default)\b""")
    private val adSubject = Regex("""\b(?:personali[sz]ed ads|ad personali[sz]ation|personali[sz]ed advertising|targeted advertising|interest[- ]based ads|cross[- ]context behavio[u]?ral advertising) (?:is|are)$""")
    private val shareSubject = Regex("""\b(?:sharing (?:of )?(?:your )?personal (?:information|data)|(?:sale or sharing|sale) of (?:your )?personal (?:information|data)|data sharing for advertising) (?:is|are)$""")
    private val spaces = Regex("""[\s\p{Z}]+""")
    private val saleChoice = Regex("""\byou (?:may|can|have (?:the|a) right to) opt[ -]out of (?:having your (?:personal )?(?:data|information) sold|(?:the )?(?:sale|sale (?:or|and) sharing) of (?:your )?personal (?:data|information))\b""")
    private val nextDefault = Regex("""(?i)^this (?:setting|option|feature) is (?:turned on|on|enabled|active) by default(?:[.!]?$|,? but you can (?:turn|disable|opt))""")
    private val adControl = Regex("""(?i)^(?:you can (?:control|choose) whether (?:your (?:personal )?data is used|we use your (?:personal )?data) to personali[sz]e ads|(?:the )?(?:personali[sz]ed ads|ad personali[sz]ation|targeted advertising)(?: (?:setting|option|feature))? (?:allows|uses|lets|controls))\b""")
    private val changeInstructions = Regex(""",? (?:but you can (?:turn|disable|opt)|unless you opt out)\b""")
    private val leadingDefault = Regex("""^by default,? (?:personali[sz]ed ads|ad personali[sz]ation|targeted advertising) (?:is|are) (?:on|enabled|active)\b""")
    private val ambiguousContext = Regex("""\b(?:notifications?|location|analytics|emails?|not|never|only if)\b""")
    private val quotes = Regex("[“”\"]")
    private fun normalized(input: String) =
        input.lowercase().replace('’','\'').replace(quotes,"").replace(spaces," ").trim()

    // Keep both sentences as evidence. Never attach an unrelated switch to a nearby ad mention.
    fun defaultContext(previous: String, current: String): Boolean {
        if (previous.length !in 1..300 || current.length !in 1..300 || !current.startsWith("this ",true)) return false
        val prior = normalized(previous)
        return nextDefault.containsMatchIn(normalized(current)) && adControl.containsMatchIn(prior) &&
            !separate.containsMatchIn(prior) && !ambiguousContext.containsMatchIn(prior)
    }
    private val optOut = Regex("""(?i)^(?:do not sell(?: or share)?(?: my (?:data|personal (?:information|data)))?|your privacy choices|privacy choices|manage privacy settings|opt out of targeted advertising|ad preferences|manage ad preferences)$""")

    fun classify(sentence: String): Risk {
        val normalized = normalized(sentence)
        val parts = normalized.split(". ",limit=2)
        if (parts.size == 2 && defaultContext(parts[0],parts[1])) return Risk.DEFAULT_ADS
        val s = changeInstructions.find(normalized)?.let { normalized.take(it.range.first) } ?: normalized
        if (!s.endsWith("?") && saleChoice.find(s)?.range?.first == 0)
            return Risk.SALE_CHOICE
        if (s.isEmpty() || s.endsWith("?") || negated.containsMatchIn(s)) return Risk.NONE
        val advertising = ads.find(s)
        val disclosure = personal.containsMatchIn(s) && sale.containsMatchIn(s) || affirmative.containsMatchIn(s)
        val sold = selling.containsMatchIn(s)
        if (s.length <= 320 && leadingDefault.containsMatchIn(s) && !separate.containsMatchIn(s)) return Risk.DEFAULT_ADS
        if (s.length <= 320 && !separate.containsMatchIn(s) && defaultPractice.containsMatchIn(s))
            return if (sold) Risk.DEFAULT_SALE else Risk.DEFAULT_SHARE
        val default = enabled.find(s)
        if (default != null && !separate.containsMatchIn(s) && s.length <= 320) {
            // The setting must be the subject of the default, not two unrelated clauses.
            val before = s.substring(0, default.range.first).trim()
            if (adSubject.containsMatchIn(before)) return Risk.DEFAULT_ADS
            if (shareSubject.containsMatchIn(before)) return if (sold) Risk.DEFAULT_SALE else Risk.DEFAULT_SHARE
            if (advertising != null && s.startsWith("you are automatically enrolled in ") && advertising.range.first < 44) return Risk.DEFAULT_ADS
        }
        return when {
            disclosure && sold -> Risk.SALE
            disclosure && advertising != null -> Risk.AD_SHARING
            advertising != null -> Risk.ADS
            disclosure -> Risk.SHARING
            else -> Risk.NONE
        }
    }

    fun strongest(hits: List<AppNotice.Finding>): Pair<Risk,String> =
        hits.asSequence().map { classify(it.wording) to it.wording }
            .filter { it.first > Risk.NONE }.maxByOrNull { it.first } ?: (Risk.NONE to "")

    /** Only fixed provider URLs or same-origin public links found in the official notice. */
    fun provider(pkg: String): String? = when {
        pkg == AppNotice.TLIFE -> "https://www.t-mobile.com/privacy-center/dashboard"
        pkg == "com.vzw.hss.myverizon" -> "https://www.verizon.com/privacy/your-privacy-choices"
        AdSignals.googleAccount(pkg) -> "https://myadcenter.google.com/"
        else -> null
    }
    fun choice(document: Document, source: String): String? {
        val from = source.toHttpUrlOrNull() ?: return null
        if (!from.isHttps || from.port != 443) return null
        for (link in document.select("a[href]").take(400)) {
            if (!optOut.matches(link.text().trim())) continue
            val to = from.resolve(link.attr("href")) ?: continue
            if (to.isHttps && to.host == from.host && to.port == from.port && to.username.isEmpty() &&
                to.password.isEmpty() && to.query == null && to.toString().length <= 400 &&
                to != from && to.encodedPath != "/" && to.fragment != "" &&
                !Regex("""(?i)/(?:logout|delete|unsubscribe|confirm|submit|redirect|revoke)(?:/|$)""").containsMatchIn(to.encodedPath))
                return to.toString()
        }
        return null
    }
}
