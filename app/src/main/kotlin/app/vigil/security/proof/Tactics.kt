package app.vigil.security.proof

import app.vigil.security.ml.BrandList
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.UrlVerdict
import app.vigil.security.core.Severity

/**
 * What a message does to the reader, named piece by piece: who it speaks for, what it says went wrong, how little time it gives
 * and what it wants. Real messages do some of this too, so nothing here decides anything. It explains a warning that was
 * already given for other reasons.
 */
internal object Tactics {
    private class T(val what: String, val why: String, rx: String) { val rx = Regex(rx, RegexOption.IGNORE_CASE) }
    private val ALL = listOf(
        T("Says something is wrong", "Fear makes people act before they think.",
            """\b(?:(?:account|a/c|card|access|mailbox|e-?mail|profile|service|payment|delivery|package|parcel|subscription|wallet|number|messages?|kyc|sim|a/c|number|bank\w*|wallet|atm|package|shipment|refund|bill|toll|debt|netflix|paypal|debit ?card|deliver(?:y|ies)|electricity|power|connection|document|banking|bank)\b[^!?\n]{0,60}\b(?:hold|on hold|freeze|frozen|disconnect\w*|panding|not updated|locked|suspend\w*|block\w*|bl0ck\w*|paused|stopped|incorrect|invalid|missing|incomplete|overdue|unsuccessful|restrict\w*|limited|disabled|deactivat\w*|on hold|frozen|failed|declined|rejected|expir\w*|closed|terminat\w*|undeliver\w*|pending|inactive|compromised|quarantin\w*)|(?:unusual|suspicious|unauthori[sz]ed|un.?usual)\W+\w+(?:\W+\w+)?|(?:incorrect|invalid|missing|incomplete|wrong)\W+(?:\w+\W+){0,3}(?:address|street|postage|information)|(?:unpaid|overdue|outstanding)\W+\w+(?:\W+\w+)?|(?:legal action|pre-?litigation|arrest|warrant|penalt(?:y|ies)|lawsuit)|(?:cuenta|tarjeta|paquete)\b[^.!?\n]{0,50}\b(?:bloquead\w*|suspendid\w*|retenid\w*))"""),
        T("Gives you little time", "A deadline keeps you from checking.",
            """\b(?:within\W+(?:the next\W+)?\d+\W*(?:hours?|hrs?|days?|minutes?|mins?)|(?:in|next)\W+\d+\W*(?:hours?|hrs?|minutes?|mins?)|immediate(?:ly)?|urgent(?:ly)?|as soon as possible|asap|right away|final (?:notice|warning|reminder)|last (?:chance|notice|reminder)|before it is too late|expires? (?:today|tonight|soon|in \w+)|today only|to avoid \w+(?:\W+\w+){0,3}|or (?:you will|your account will|we will)\W+\w+(?:\W+\w+)?|de inmediato|urgente|en \d+ horas)"""),
        T("Promises you something", "A gain you did not expect is there to make you curious.",
            """\b(?:(?:you(?:'ve| have)?|u|has|had|ha[sd] been|was|were|is) (?:just )?(?:\(?won\)?|win by|been (?:\w+ )?(?:selected|chosen|approved|awarded)|awarded|(?:selected|chosen) (?:for|as|by|to))|(?:lucky |1st |2nd |first |second )?winner|awarded your|lottery|lucky draw|(?:want|like|wish|decided) to (?:donate|tran\w*fer|give)(?:[^.!?\n]|\.\d){0,80}(?:to you|charity)|donat\w+ (?:of|fund)|grant of|(?:claim|collect|receive) your\W+\w+(?:\W+\w+)?|refund\w*|cash ?back|free (?:gift|iphone|trial|money)|prize|reward|bonus|inheritance|compensation|gift card worth|premio|reembolso)\b"""),
        T("Holds something back that you have to open", "A document or message you cannot see is a reason to click.",
            """\b(?:(?:new|secure[d]?|shared|encrypted|important|pending|unread|held)\W+(?:\w+\W+)?(?:document|file|fax|voice ?mail|message|messages|e-?mail|invoice|statement|folder)s?|(?:shared|sent you) (?:a|an) (?:document|file|folder)|e-?file received|review (?:the |this |your )?document)\b"""),
        T("Wants you to sign in or confirm who you are", "This is where a password is taken.",
            """\b(?:(?:complete?|update|verify|fill in|modify|provide)\W+(?:\w+\W+){0,4}(?:kyc|k_y_c|pan|p\.a\.n|address|verification|document|details|info|information|account)\b|proceed to authenticate|(?:verify|confirm|validate|update|re-?activate|restore|unlock|secure|re-?confirm|authenticate)\W+(?:your|ur|the|this|now|below|here|account|email|e-?mail|identity|details|information|password|mail ?box)(?:\W+\w+){0,2}|(?:log|sign)[- ]?in\b(?:\W+\w+){0,3}|(?:reset|change|keep)\W+(?:your\W+|the\W+)?(?:current\W+|same\W+)?password|(?:verifique|confirme|actualice)\W+su\W+\w+)"""),
        T("Wants you to open a link", "The link is where the harm happens.",
            """(?:\b(?:at|visit|here|link|below|via|website|url|tap|instructions|now|options)\b\W{0,3}$)|\b(?:click|visit|go to|use|follow|by)\W+(?:\w+\W+){0,4}link\b|\bvisit\W+[a-z0-9-]+\.[a-z]{2,10}\b|\b(?:click|tap|press|visit|follow|go to|open)\W+(?:(?:on|the|this|here|below|our|secure|following|attached)\W+){0,4}(?:link|here|below|button|botton|https?://\S+|\S+\.(?:com|net|org|top|xyz|info)\S*)|\bhaga clic\b[^.\n]{0,20}"""),
        T("Wants money", "Once sent, money rarely comes back.",
            """\b(?:registration (?:service )?(?:charges?|fee|tax)|reg\.? charge|make a payment|pay (?:it|now|here|immediately)|pay|send|transfer|deposit|wire|settle|remit)\W+(?:\w+\W+){0,3}?(?:[$€£]\s?\d[\d,.]*|\d[\d,.]*\s?(?:usd|dollars|euros|inr|btc)|fee|fine|amount|balance|bill|invoice|money|toll|tax(?:es)?|payment)\b"""),
        T("Wants your personal details", "Name, age, address and bank are what a thief needs to act as you.",
            """\b(?:send|text|e-?mail|reply|provide|submit|give|drop|texts)\W+(?:\w+\W+){0,3}?(?:your|ur|u r|full)?\W*(?:\w+\W+)?(?:names?|name:|bank details|address|date of birth|occupation)\W+(?:\w+\W+){0,3}?(?:age|address|adres|add\w*|phone|mobile|sex|occup\w*|bank|country|work)\b"""),
        T("Wants you to call or write back", "The next step happens where nobody else is looking.",
            """\b(?:call|dial|phone|contact|reach|text|whatsapp|message)\W+(?:us|me|now|our|the|this|at|on|back|support|\+?\d)[^.!?\n]{0,30}\d{3}[\d ()-]{3,}|\b(?:call|contact|ph|ring)\b[^.!?\n]{0,45}(?:\d[\d ()-]{5,}\d|\bimmediately\b|\bquickly\b)|\b(?:contact|whats ?app|call) (?:me|us|for|customer|this no|this number|our number)\b|\b(?:claim|collect) (?:your|ur|by|it|call|now)\b|\breply\W+(?:with|to|back|yes|y\b|now)(?:\W+\w+){0,3}"""),
        T("Does not know your name", "A company that has you as a customer knows your name.",
            """\bdear\W+(?:valued\W+|esteemed\W+)?(?:customer|client|user|member|account holder|subscriber|sir|madam|e-?mail user|beneficiary|friend)\b|\bestimad[oa] (?:cliente|usuari[oa])\b"""),
        T("Asks you to keep it to yourself", "Someone you tell might see the scam.",
            """\b(?:keep this (?:confidential|between us|secret|private)|do(?: not|n'?t) (?:tell|share this with|discuss) (?:anyone|anybody|this)|strictly confidential|can'?t talk (?:right )?now|in a meeting)\b"""),
    )
    /** "un_usual", "vеrify": letters or marks inside a word that do not belong there. */
    private val BROKEN = Regex("(?<![\\w@/.-])\\p{L}{2,}[_*|]\\p{L}{2,}(?![\\w@/.-])|(?i:\\bbl0ck\\w*|\\bp@y\\w*|\\bs\\.i\\.m\\b|\\bp\\.?a\\.?y\\.p\\.a\\.?l\\b|\\b[a-z](?:_[a-z]){2,}\\b|\\bsubscript!on\\w*)|(?<=\\p{L})&#?\\w{2,8};(?=\\p{L})")

    /** The kinds of thing found in [text], by the name they have on the proof page. */
    fun signs(text: String): Set<String> {
        val inLink = Regex("(?i)\\b(?:https?://|www\\.)\\S+").findAll(text).map { it.range }.toList()
        val out = ALL.filter { t -> t.rx.findAll(text).any { m -> t.what.startsWith("Wants you to open") || inLink.none { m.range.first in it } } }.mapTo(LinkedHashSet()) { it.what }
        if (BROKEN.containsMatchIn(text)) out += ODD
        return out
    }
    const val WRONG = "Says something is wrong"; const val LITTLE_TIME = "Gives you little time"; const val PROMISE = "Promises you something"; const val HIDDEN = "Holds something back that you have to open"
    const val NAMELESS = "Does not know your name"; const val SECRET = "Asks you to keep it to yourself"; const val ODD = "Writes words with odd characters in them"
    fun asks(what: String) = what.startsWith("Wants ")

    /** [address]: the person's own email address, when it is known. */
    fun read(text: String, links: List<UrlVerdict>, address: String = ""): List<Clue> {
        val out = ArrayList<Clue>()
        val brand = BrandList.claimed(text)
        val strange = links.firstOrNull { it.severity >= Severity.MEDIUM } ?: links.firstOrNull { it.reputationTier == "UNKNOWN" }
        if (brand != null) {
            val at = Regex("(?i)" + brand.label.split(' ').joinToString("\\W*") { Regex.escape(it) }).find(text)?.let { listOf(Mark(it.range.first, it.range.last + 1)) }.orEmpty()
            val other = strange?.takeIf { !brand.owns(it.host) }
            if (other != null) out += Clue(Place.LINK, "Speaks for ${brand.label}, but its link goes to ${SiteName.look(other.displayHost).owner}", "The end of a site's name shows who owns it. This one does not belong to the company.", false, at + Locate.site(text, other.host))
            else out += Clue(Place.MESSAGE, "Speaks for ${brand.label}", "Anyone can write in a company's name.", false, at)
        }
        // Words inside an address ("secure-login.top") are not the sender speaking.
        val inLink = Regex("(?i)\\b(?:https?://|www\\.)\\S+").findAll(text).map { it.range }.toList()
        for (t in ALL) {
            val marks = t.rx.findAll(text).filter { m -> m.value.isNotBlank() && (t.what.startsWith("Wants you to open") || inLink.none { m.range.first in it }) }.map { m -> Mark(m.range.first, if (t.what.startsWith("Wants you to open")) m.range.last + 1 else inLink.firstOrNull { it.first in m.range }?.first ?: (m.range.last + 1)) }.take(4).toList()
            if (marks.isNotEmpty()) out += Clue(Place.MESSAGE, t.what, t.why, false, Locate.tidy(text, marks))
        }
        if (address.contains('@')) ScamAnalyzer.extractUrls(text).firstOrNull { carries(it, address) }?.let { u ->
            out += Clue(Place.LINK, "Your own email address is built into the link", "The fake page fills it in for you, so that it looks like yours, and the sender learns that you opened it. Newsletters do this too.", false, Locate.site(text, u.substringAfter("://").substringBefore('/')).take(1)) }
        val linked = Regex("(?i)\\bhttps?://\\S+").findAll(text).map { it.range }.toList()
        BROKEN.findAll(text).filter { m -> m.value.any(Char::isLowerCase) && linked.none { m.range.first in it } }.map { Mark(it.range.first, it.range.last + 1) }.take(4).toList().takeIf { it.isNotEmpty() }?.let {
            out += Clue(Place.MESSAGE, ODD, "It keeps filters from reading the words.", false, it) }
        return out
    }

    /** The address as it is, or written in base64 once or twice. */
    internal fun carries(url: String, address: String): Boolean {
        val a = address.lowercase(); if (url.lowercase().replace("%40", "@").contains(a)) return true
        return Regex("[A-Za-z0-9+/_-]{12,400}={0,2}").findAll(url).take(12).any { m ->
            var t = m.value
            repeat(2) { t = runCatching { String(java.util.Base64.getDecoder().decode(t.trimEnd('=').replace('-', '+').replace('_', '/').let { x -> x + "=".repeat((4 - x.length % 4) % 4) })) }.getOrElse { return@any false }; if (a in t.lowercase()) return@any true }
            false
        }
    }
}
