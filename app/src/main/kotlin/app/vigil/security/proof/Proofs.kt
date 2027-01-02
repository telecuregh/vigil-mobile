package app.vigil.security.proof

import app.vigil.security.core.WarningBasis

import android.content.Context
import app.vigil.security.core.Severity
import app.vigil.security.email.EmailAlertPolicy
import app.vigil.security.email.EmailReport
import app.vigil.security.email.attachmentRows
import app.vigil.security.email.EmailScanner
import app.vigil.security.email.SenderCheck
import app.vigil.security.ml.BrandList
import app.vigil.security.ml.Canon
import app.vigil.security.ml.MessageModel
import app.vigil.security.ml.Proof
import app.vigil.security.ml.ReasonContext
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.TextVerdict
import app.vigil.security.ml.Together
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.ml.UrlFeaturizer
import app.vigil.security.ml.UrlVerdict

/** Turns what a detector found into something a person can look at and judge for themselves. Slow (up to a second): not on the main thread. */
internal object Proofs {
    private const val MAX_TEXT = 8_000
    private const val MAX_SHOWN = 40_000
    const val BEFORE = "Something else suspicious happened shortly before"
    private const val QUOTE_MARKS = "\"([^\"\\n]{3,120})\"|“([^”\\n]{3,160})”"

    internal fun linkBasis(bad: List<UrlVerdict>): WarningBasis = when {
        bad.any { it.basis == WarningBasis.LINK_REPORT } -> WarningBasis.LINK_REPORT
        bad.isNotEmpty() && bad.all { it.basis == bad.first().basis } -> bad.first().basis
        else -> WarningBasis.LINK
    }

    internal fun messageBasis(v: TextVerdict, aiOnly: Boolean = false): WarningBasis {
        val bad = v.urls.filter { it.severity >= Severity.MEDIUM }
        return when {
            bad.isNotEmpty() -> linkBasis(bad)
            aiOnly -> WarningBasis.AI
            v.proofs.any { it.id in ASKS && it.strong } -> WarningBasis.REQUEST
            else -> WarningBasis.MESSAGE
        }
    }

    /** A text, a chat message or anything else made of words. [fromContact] and [senderWhy] are what is known about who sent it. */
    fun message(ctx: Context?, text: String, v: TextVerdict, sender: String = "", fromContact: Boolean = false, senderWhy: List<String> = emptyList(), ai: String = "", place: Place = Place.MESSAGE, before: String = "", note: String = ""): CaseFile {
        val body = text.take(MAX_TEXT)
        val clues = wordClues(ctx, body, v.proofs, v.urls, ReasonContext(), null, place) + senderWhy.map { Clue(Place.SENDER, it, Why.finding(it), true) } + aiClues(body, ai) +
            (if (before.isBlank() || v.proofs.isEmpty()) emptyList() else listOf(Clue(Place.OTHER, BEFORE, before)))
        val links = v.urls.map(::link)
        val brand = BrandList.claimed(body)
        val bad = v.urls.filter { it.severity >= Severity.MEDIUM }
        val sure = when {
            clues.none { it.place != Place.AI } && ai.isBlank() -> Sure.NONE
            bad.any { provenLink(it) } || (v.proofs.any { it.strong && it.id in setOf("brandlink", "link") }) -> Sure.PROVEN
            v.severity >= Severity.HIGH && v.proofs.any { it.strong } || senderWhy.isNotEmpty() -> Sure.STRONG
            else -> Sure.POSSIBLE
        }
        val good = buildList {
            if (fromContact) add("It came from a number in your contacts. A number can be faked, so that alone settles nothing.")
            if (v.urls.isNotEmpty() && v.urls.all { it.reputationTier == "TRUSTED" || it.reputationTier == "KNOWN" }) add("Every link goes to a site ShieldLark knows.")
            if (sure <= Sure.POSSIBLE && v.proofs.none { it.id in ASKS }) add("It does not ask for money, a code or a password.")
        }
        // Large companies text from a short code or under their name. Some do use ordinary numbers.
        val plainNumber = brand != null && sender.none { it.isLetter() } && sender.count { it.isDigit() } >= 10
        val tactics = if (sure == Sure.NONE) emptyList() else Tactics.read(body, v.urls) + (if (plainNumber) listOf(Clue(Place.SENDER, "Sent from an ordinary phone number", "Large companies mostly text from a short number or under their name. Some use ordinary numbers too, so this alone proves nothing.")) else emptyList())
        // Shown whole, even where only the first part was marked.
        return CaseFile(sure, brand?.label.orEmpty(), realEnd(brand?.owns(bad.firstOrNull()?.host.orEmpty()) == true, bad), text.take(MAX_SHOWN), merge(clues), tactics, senderRows(sender), links, good, check(brand?.label, brand?.domains?.firstOrNull()), note, smsContext = app.vigil.security.email.ReportComparison.text(body, v.urls), basis = messageBasis(v, ai.isNotBlank() && v.severity < Severity.MEDIUM)).let { Investigation.text(it, body, v.urls, sender, fromContact, brand) }
    }

    fun mail(ctx: Context?, r: EmailReport, ai: String = ""): CaseFile {
        val s = r.source
        val body = (s?.text ?: listOf(r.subject, r.bodyPreview).filter { it.isNotBlank() }.joinToString(".\n")).take(MAX_TEXT)
        val content = s?.proofs.orEmpty()
        val words = content.map { it.text }.toSet()
        val technical = r.evidence.filter { it !in words }
        val clues = technical.map { e ->
            val place = when { e.startsWith("Risky link") || e.startsWith("Link ") || e.startsWith("Shortened") || e.startsWith("A link") || e.startsWith("Sign-in page") -> Place.LINK
                e.startsWith("Risky attachment") || e.startsWith("Locked archive") -> Place.FILE
                e.startsWith("Generic greeting") || e.startsWith("Asks you") || e.startsWith("Hides") -> Place.MESSAGE
                else -> Place.SENDER }
            Clue(place, e, Why.finding(e), e in (s?.hard ?: emptySet()), if (place == Place.LINK || place == Place.MESSAGE) inText(body, e) else emptyList())
        } + wordClues(ctx, body, content, r.links, ReasonContext(s?.senderDomain, s?.senderTrusted == true), { t -> "Subject: " + t.replaceFirst(".\n", "\n") }) + aiClues(body, ai)
        val address = EmailScanner.addrOf(r.from).lowercase(); val domain = address.substringAfter('@', "")
        val brand = BrandList.named(EmailScanner.nameOf(r.from)) ?: BrandList.claimed(body)
        val verification = app.vigil.security.email.SenderVerification.rows(r) +
            listOfNotNull(EmailAlertPolicy.nextRisk(r)?.let { Row("What could happen next", it.watch, note = it.step) })
        val technicalVerdict = r.verdictStage == "email-technical-evidence"
        val sure = when {
            clues.none { it.place != Place.AI } && ai.isBlank() -> if (verification.first().bad) Sure.POSSIBLE else Sure.NONE
            r.summary.startsWith("Sender verification failed.") -> Sure.POSSIBLE
            r.severity >= Severity.HIGH && (technicalVerdict || s?.identity == true || r.links.any(::provenLink)) -> Sure.PROVEN
            r.severity >= Severity.HIGH -> Sure.STRONG
            else -> Sure.POSSIBLE
        }
        // As it was written, so that nobody has to open the email to check.
        val written = s?.written?.takeIf { it.isNotBlank() }?.let { w -> listOf(r.subject, w).filter { it.isNotBlank() }.joinToString("\n\n") }.orEmpty()
        return Layout.move(Investigation.mail(CaseFile(sure, brand?.label.orEmpty().ifBlank { EmailScanner.nameOf(r.from) }, address, body, merge(clues), if (sure == Sure.NONE) emptyList() else Tactics.read(body, r.links, s?.mailbox.orEmpty()), headers(r), r.links.map(::link).sortedByDescending { it.bad }, goodMail(r), check(brand?.label, brand?.domains?.firstOrNull()),
            if (s != null && s.mailbox.isBlank() && s.sent == 0L) "ShieldLark read this email from a notification or from what you gave it, so the end may be missing. Connect the mailbox and ShieldLark shows the whole email." else "", verification = verification, basis = if (ai.isNotBlank() && r.severity < Severity.MEDIUM) WarningBasis.AI else r.basis ?: WarningBasis.MAIL), r, body, brand), written)
    }

    /** The proof in plain lines, for Vigil's assistant. Quoted words are marked as the sender's. */
    fun told(c: CaseFile): String = buildString {
        c.basis?.takeIf { c.sure != Sure.NONE }?.let { appendLine(it.label + ". " + it.guidance) }
        appendLine("ShieldLark's own findings about one alert. How sure: " + when (c.sure) { Sure.PROVEN -> "high-risk evidence"; Sure.STRONG -> "strong signs"; Sure.POSSIBLE -> "worth checking, not proven"; Sure.NONE -> "nothing found" })
        if (c.sure != Sure.NONE) RiskScore.card(c).let { appendLine("Risk: ${it.score} of 100. What they want: ${it.wants} Safe next step: ${it.next}") }
        c.verification.firstOrNull()?.let { appendLine(it.value + " " + it.note) }
        if (c.claims.isNotBlank()) appendLine("Says it is: ${c.claims.take(80)}")
        if (c.really.isNotBlank()) appendLine("Really: ${c.really.take(120)}")
        for (k in c.numbered.take(6)) { appendLine("- ${k.what} ${k.why}"); k.marks.firstOrNull()?.let { appendLine("  The sender's words: \"${c.text.substring(it.start, it.end).replace('\n', ' ').take(140)}\"") } }
        c.tactics.take(5).forEach { appendLine("- ${it.what}") }
        c.links.filter { it.bad }.take(3).forEach { appendLine("- Link to ${it.label}. ${it.note}") }
        c.steps.filter { it.fit == Fit.DIFFERS }.take(5).forEach { appendLine("- Unlike a genuine one. ${it.part}: ${it.saw.take(140)} A genuine one: ${it.real}") }
        c.good.forEach { appendLine("- For it: $it") }
        if (c.check.isNotBlank()) appendLine("To be certain: ${c.check}")
    }

    /** A web address on its own. */
    fun site(v: UrlVerdict): CaseFile {
        val look = SiteName.look(v.displayHost)
        val listed = v.reasons.filterNot { neutral(it) }
        val sure = when { v.severity <= Severity.LOW -> Sure.NONE; provenLink(v) -> Sure.PROVEN; v.severity >= Severity.HIGH -> Sure.STRONG; else -> Sure.POSSIBLE }
        val clues = if (sure == Sure.NONE) emptyList() else listed.map { Clue(Place.LINK, it, Why.finding(it), sure >= Sure.STRONG && it == listed.first(), inText(v.url, it)) }
        return CaseFile(sure, if (sure == Sure.NONE) "" else look.like.orEmpty(), look.owner, v.url.take(2_000), clues, links = listOf(link(v)),
            good = v.reasons.filter { "allowlist" in it || "marked this site as trusted" in it }.map { if ("allowlist" in it) "It is on ShieldLark's list of real sites." else it }, check = check(look.like, look.realSite), basis = v.basis).let { it.copy(steps = listOf(Investigation.link(v, null, "", ""))) }
    }

    /** Findings that come with their own words and no text to show: a call, a file, a sensor. */
    fun plain(place: Place, why: List<String>, sure: Sure, about: String = "", note: String = "") =
        CaseFile(sure, really = about, basis = when (place) {
            Place.FILE -> WarningBasis.FILE
            Place.CALL -> WarningBasis.CALL
            Place.AI -> WarningBasis.AI
            Place.LINK -> WarningBasis.LINK
            else -> null
        }, clues = why.filter { it.isNotBlank() }.map { Clue(place, it, Why.finding(it), sure >= Sure.STRONG) }, note = note).let { if (place == Place.CALL) Investigation.call(it, why) else it }

    /** Only what Vigil's AI pointed to in [text]. */
    fun ai(text: String, evidence: String, really: String = "", place: Place = Place.AI): CaseFile {
        val body = text.take(MAX_TEXT); val brand = BrandList.claimed(body)
        return CaseFile(Sure.POSSIBLE, brand?.label.orEmpty(), really, body, aiClues(body, evidence), Tactics.read(body, emptyList()), links = ScamAnalyzer.extractUrls(body).distinct().take(8).map { link(UrlAnalyzer.analyze(null, it)) },
            check = check(brand?.label, brand?.domains?.firstOrNull()), basis = WarningBasis.AI)
    }

    /** A web page: its address and the words on it. */
    fun page(ctx: Context?, text: String, evidence: String, v: UrlVerdict): CaseFile {
        val words = ScamAnalyzer.analyze(ctx, text.take(MAX_TEXT)); val m = message(ctx, text, words, ai = evidence); val a = site(v)
        val brand = BrandList.claimed(text)
        return m.copy(sure = maxOf(m.sure, a.sure), basis = if (a.sure >= m.sure) a.basis else m.basis, claims = m.claims.ifBlank { a.claims }, really = a.really, clues = merge(a.clues.map { it.copy(marks = emptyList()) } + m.clues), links = a.links,
            tactics = m.tactics + (if (brand != null && !brand.owns(v.host)) listOf(Clue(Place.LINK, "Speaks for ${brand.label}, but the page is on ${a.really}", "The end of a site's name shows who owns it. This one does not belong to the company.")) else emptyList()),
            check = check(brand?.label ?: a.claims.ifBlank { null }, brand?.domains?.firstOrNull()))
    }

    // ------------------------------------------------------------------ parts

    /** Each proof with the words it rests on. */
    private fun wordClues(ctx: Context?, text: String, proofs: List<Proof>, urls: List<UrlVerdict>, rc: ReasonContext, asRead: ((String) -> String)?, place: Place = Place.MESSAGE): List<Clue> {
        fun here(t: String) = urls.filter { it.url in t }
        return proofs.map { p ->
            val marks = when (p.id) {
                ScamAnalyzer.WORDING -> Locate.weigh(text) { t -> MessageModel.score(ctx, asRead?.invoke(t) ?: t) }
                Together.ID -> Tactics.read(text, urls).flatMap { it.marks }.let { Locate.tidy(text, it) }
                in SIGNS -> app.vigil.security.ml.Signs.words(p.id, text).map { Mark(it.first, it.last + 1) }.let { Locate.tidy(text, it) }
                "link", "riskylink" -> urls.firstOrNull { it.displayHost in p.text }?.let { Locate.site(text, it.host) }.orEmpty()
                else -> Locate.find(text) { t -> ScamAnalyzer.investigateAll(t, Canon.of(t), here(t), rc).any { it.id == p.id && (it.strong || !p.strong) } }
            }.ifEmpty { inText(text, p.text) }
            Clue(if (p.id == "link" || p.id == "riskylink" || p.id == "brandlink") Place.LINK else place, p.text, Why.kind(p.id), p.strong, marks)
        }
    }

    private val SIGNS = setOf("sign-want", "sign-story", "sign-push", "sign-who", "sign-link", "sign-name", "sign-cloak")

    /** One link, one clue: "risky link", "dangerous site" and "imitates" say the same thing about the same address. */
    private fun merge(all: List<Clue>): List<Clue> {
        val host = Regex("(?i)(?:[a-z0-9-]+\\.)+[a-z]{2,}")
        val done = LinkedHashMap<String, Clue>()
        for (c in all) {
            val key = if (c.place == Place.LINK) host.find(c.what)?.value?.lowercase()?.let { "link $it" } ?: c.what else c.what
            val had = done[key]
            done[key] = if (had == null) c else (if (c.what.length > had.what.length) c else had).copy(strong = c.strong || had.strong, marks = had.marks.ifEmpty { c.marks })
        }
        return done.values.sortedBy(::rank)
    }

    /** What a person can check for themselves comes first, mail server results after it, and how the words read last. */
    private fun rank(c: Clue) = when {
        c.what.startsWith("Its wording") || c.what.startsWith("Some of its wording") || c.place == Place.AI -> 4
        !c.strong -> 3
        c.what.startsWith("SPF") || c.what.startsWith("DKIM") || c.what.startsWith("DMARC") || c.what.startsWith("Replies go") -> 2
        c.place == Place.LINK || c.what.startsWith("Display name") || c.what.startsWith("Calls itself") -> 0
        else -> 1
    }

    private fun aiClues(text: String, evidence: String): List<Clue> = if (evidence.isBlank()) emptyList() else
        listOf(Clue(Place.AI, evidence, "The AI on your phone can be wrong. The words it points to are marked, so you can judge for yourself.", false, quotes(evidence).flatMap { Locate.quote(text, it) }))

    private fun quotes(s: String) = Regex(QUOTE_MARKS).findAll(s).map { it.groupValues[1].ifEmpty { it.groupValues[2] } }.toList()

    /** What a finding names, a quote or a site, where it stands in [text]. */
    private fun inText(text: String, finding: String): List<Mark> {
        quotes(finding).firstNotNullOfOrNull { q -> Locate.quote(text, q).ifEmpty { null } }?.let { return it }
        return Regex("(?i)(?:[a-z0-9-]+\\.)+[a-z]{2,}").findAll(finding).map { it.value }.firstNotNullOfOrNull { h -> Locate.site(text, h).ifEmpty { null } }.orEmpty()
    }

    private val NEUTRAL = listOf("Registered domain is on", "You marked this site", "No phishing indicators", "Address on your own network", "Offline ML model", "Opens through the link-protection")
    private fun neutral(reason: String) = NEUTRAL.any { reason.startsWith(it) }
    private val PROVEN_LINK = Regex("(?i)phishing list|threat (?:list|intel|feed)|^Reported as phishing|^Domain swaps letters|^Look-alike characters|mixes letters from different|foreign letters|^Domain looks like a misspelling|^A well-known brand name appears|^Contains '@'|^Looks like a copy")
    private val COPIES = Regex("(?i)brand|misspelling|look-alike|foreign letters|different alphabets|copy of")
    internal fun provenLink(v: UrlVerdict) = v.severity >= Severity.HIGH && v.reasons.any { PROVEN_LINK.containsMatchIn(it) }
    private val ASKS = setOf("code", "verifyreal", "giftpay", "fee", "remote", "reversal", "overpay", "fakecheck", "blackmail", "family", "bankchange", "gold", "paythreat", "gov", "ssn", "bankinfo", "seed", "safeacct",
        "cashcourier", "kidnap", "hitman", "jobfee", "prizefee", "loanfee", "utility", "ticketpay", "qrpay", "payroll", "recovery", "ussdpin", "walletfee", "walletprompt", ScamAnalyzer.WORDING)

    internal fun link(v: UrlVerdict): Row {
        val look = SiteName.look(v.displayHost); val at = v.url.lowercase().indexOf(look.host)
        val marks = if (at < 0) emptyList() else (look.oddAt.ifEmpty { listOf(look.ownerAt) }).map { Mark(at + it.start, at + it.end) }
        val bad = v.severity >= Severity.MEDIUM
        val said = when {
            bad && look.like != null && look.realSite != null && v.reasons.any { COPIES.containsMatchIn(it) } -> "Made to look like ${look.like}. It belongs to ${look.owner}. The real site is ${look.realSite}."
            bad -> v.reasons.firstOrNull { !neutral(it) }.orEmpty()
            v.registrationNote.isNotEmpty() -> v.registrationNote
            v.government != null -> "U.S. .gov registry · " + v.government.organization + ". This identifies the domain only."
            v.reputationTier != "UNKNOWN" -> "A site ShieldLark knows."
            else -> "It belongs to ${look.owner}. ShieldLark found nothing wrong in the address itself."
        }
        return Row(look.owner, v.url.take(300), said, bad, !bad && v.reputationTier != "UNKNOWN", marks.filter { it.end <= minOf(300, v.url.length) })
    }

    /** For a notification: the finding, and what the message does when the finding is only about how it reads. */
    fun short(text: String, evidence: List<String>, urls: List<UrlVerdict>): String {
        val first = evidence.firstOrNull() ?: return ""
        if (!first.startsWith("Its wording") && !first.startsWith("Some of its wording") && !first.startsWith("Sounds like")) return first
        val more = Tactics.read(text.take(4_000), urls).take(3).map { app.vigil.security.i18n.tr(it.what) }
        return if (more.isEmpty()) first else (more + app.vigil.security.i18n.tr("It reads like real scams")).joinToString(". ")
    }

    private fun senderRows(sender: String) = if (sender.isBlank()) emptyList() else listOf(Row("From", sender))

    private fun realEnd(own: Boolean, bad: List<UrlVerdict>) = if (own) "" else bad.firstOrNull()?.let { SiteName.look(it.displayHost).owner }.orEmpty()

    private fun headers(r: EmailReport): List<Row> {
        val s = r.source
        fun found(vararg starts: String) = r.findings.firstOrNull { f -> starts.any { f.startsWith(it) } }
        val address = EmailScanner.addrOf(r.from); val name = EmailScanner.nameOf(r.from)
        val domain = address.substringAfter('@', "")
        return buildList {
            if (r.subject.isNotBlank()) add(Row("Subject", r.subject.take(300)))
            if (r.from.isNotBlank()) {
                val shown = if (name.isNotBlank() && address.isNotBlank()) "$name <$address>" else r.from.take(300)
                val fake = found("Display name", "Calls itself", "Speaks", "The sender's name says", "The name says", "The sender's address is", "Sender domain", "Brand name used", "Shows your own")
                val at = shown.lastIndexOf(domain)
                add(Row("From", shown, fake.orEmpty(), fake != null, r.vouched, if (domain.isNotBlank() && at >= 0) listOf(Mark(at, at + domain.length)) else emptyList()))
            }
            if (s != null && s.mailbox.isNotBlank()) add(Row("Received in", s.mailbox))
            if (s != null && s.sent > 0) add(Row("Date", java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.MEDIUM, java.text.DateFormat.SHORT).format(java.util.Date(s.sent))))
            if (r.replyTo.isNotBlank() && EmailScanner.addrOf(r.replyTo).lowercase() != address.lowercase()) found("Replies go to").let { add(Row("Replies go to", r.replyTo.take(200), it?.let(Why::finding).orEmpty(), it != null)) }
            if (s != null) {
                if (s.returnPath.isNotBlank()) found("Bounce address").let { add(Row("Return address", s.returnPath.take(200).trim('<', '>'), it?.let(Why::finding).orEmpty(), it != null && r.senderCheck == SenderCheck.FORGED.name)) }
            }
            if (s?.providerAuth == true) addAll(app.vigil.security.email.SenderVerification.authRows(r).map { it.copy(good = false) })
            r.domainDays?.let { d -> add(Row("Age of the sender's domain", if (d >= 730) "${d / 365} years" else "$d days", bad = d < 30, good = d >= 730)) }
            for ((file, flagged) in r.attachmentRows(10)) add(Row("Attachment", file, bad = flagged))
        }
    }

    private fun goodMail(r: EmailReport) = buildList {
        if (r.vouched) add("An aligned check passed for a known domain. Accounts can still be compromised.")
        else if (r.senderCheck == SenderCheck.VERIFIED.name) add("A domain check passed. The identity and intent of the person remain unconfirmed.")
        if ((r.domainDays ?: 0) >= 730) add("The sender's domain is years old. Scam domains are mostly new.")
        if (r.links.isNotEmpty() && r.links.all { it.reputationTier == "TRUSTED" || it.reputationTier == "KNOWN" }) add("Every link goes to a site ShieldLark knows.")
    }

    private fun check(who: String?, site: String?) = when {
        who == null -> "Do not use a link, a number or an address from this message. Look the sender up yourself."
        site == null -> "Do not use a link or a number from this message. Open $who's own app or call a number you already have."
        else -> "Do not use a link or a number from this message. Open $who's own app, or type $site yourself."
    }
}
