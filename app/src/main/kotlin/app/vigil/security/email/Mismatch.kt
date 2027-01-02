package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.ml.BrandList
import app.vigil.security.ml.Genuine
import app.vigil.security.ml.Proof
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.ScamReasoner
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.ml.UrlFeaturizer
import app.vigil.security.ml.UrlVerdict

/**
 * Puts together what does not fit. One odd thing about an email is common and means little: shops send through mailing services, friends
 * change addresses, small companies have no seal. An email that asks you to SEND something (money, gift cards, crypto, a code, papers)
 * and in which things about the sender do not fit is a different matter. This looks for the request first, then goes through the
 * sender's address, the answer address, the server's result, the computer it came from, the message number, the links and the
 * addresses in the text, and warns only when the request and the discrepancies come together. Pure Kotlin.
 */
internal object Mismatch {
    const val ID = "mismatch"
    /** Requests that are worth a look at the sender. The others in [Genuine] belong to texts and calls. */
    private val SENDS = setOf("n-gift", "n-crypto", "n-wire", "n-inherit", "n-lottery", "n-fee", "n-secret", "n-papers", "n-person", "n-move", "n-collect", "n-boss", "n-stuck", "n-recover", "n-shame", "n-return", "n-police", "n-profit", "n-job", "n-app", "n-cancel", "n-computer", "n-check", "n-give")
    /** Requests that real companies also make in some form, so they need more beside them. */
    private val MILD = setOf("n-app", "n-cancel", "n-profit", "n-job", "n-wire", "n-crypto", "n-papers", "n-police", "n-fee", "n-secret", "n-give")
    /** Proofs from the words alone that only say what is asked for. A bank change or a code is not among them: those are checked by a call. */
    val REQUESTS = setOf("prizecharge", "prizecode", "giftpay", "fee", "task", "prize", "jobfee", "prizefee", "loanfee", "reversal", "overpay", "invest", "incomebrag", "ticketpay", "qrpay", "family", "newnumber", "secret", "interest", "gold", "wrongnum", ScamAnalyzer.WORDING)
    private val MAIL_IN_TEXT = Regex("""(?i)(?<![\w.+-])[\w.+-]{2,64}@((?:[a-z0-9-]+\.)+[a-z]{2,})(?![\w-])""")
    private val NAMELESS = Regex("""(?i)\b(?:dear|hello|attn:?|attention:?|greetings)\W+(?:to you\W+|my\W+)?(?:valued |esteemed |lucky |good )?(?:customer|client|user|member|account holder|beneficiary|friend|sir|madam|winner|one|in christ|e-?mail (?:user|owner)|owner|scam victim)\b""")

    class Found(val asks: List<Genuine.Hit>, val gaps: List<String>, val noAddress: Boolean = false, val anyone: Boolean = false)

    /** [reg]: the sender's registered domain. [free]: a mailbox anyone can open. */
    fun look(subject: String, body: String, urls: List<UrlVerdict>, fromName: String, domain: String, reg: String, free: (String) -> Boolean, replyTo: String, check: SenderCheck, age: Int?, trail: MailTrail, mailbox: String = ""): Found {
        val text = "$subject\n$body"
        val asks = Genuine.hits(text, emptyList()).filter { it.never.id in SENDS }
        if (domain.isBlank()) {
            // No address on show (a notification, the screen): only the links and the greeting can be held against what it says it is.
            val brand = BrandMail.named(fromName) ?: BrandList.claimed(text)
            val odd = urls.filter { it.reputationTier == "UNKNOWN" && !UrlAnalyzer.isPrivateHost(it.host) && !ScamReasoner.isGovHost(it.host) && brand?.owns(it.host) != true }
            return Found(asks, buildList {
                if (brand != null && odd.isNotEmpty()) add("It speaks for ${brand.label}, but a link goes to ${odd.maxBy { it.severity }.displayHost}")
                if (odd.isNotEmpty()) add("A link goes to a site ShieldLark cannot connect with the sender (${odd.maxBy { it.severity }.displayHost})")
                if (NAMELESS.containsMatchIn(body.take(400))) add("It does not know your name")
            }, noAddress = true)
        }
        val gaps = LinkedHashSet<String>()
        val kind = Genuine.kind(text); val brand = BrandMail.named(fromName) ?: BrandList.claimed(text)
        if (brand != null && !BrandMail.represents(brand,domain)) gaps += "It speaks for ${brand.label}, but the address is not ${brand.label}'s"
        else if (free(reg) && (kind in OFFICIAL || BrandList.onlyRole(fromName) || OFFICE.containsMatchIn("$fromName\n${text.take(400)}\n${text.takeLast(300)}"))) gaps += "It speaks for an office or a company, but comes from a free mailbox (@$reg)"
        val reply = replyTo.substringAfterLast('@', "").trim('>', ' ').lowercase()
        if (reply.isNotBlank()) UrlFeaturizer.registeredDomain(reply).let { r -> if (r != reg && brand?.owns(reply) != true && MailTrail.service(reply).let { it.isBlank() || free(r) }) gaps += "Your answer would go to another address (@$reply)" }
        val written = MAIL_IN_TEXT.findAll(body.take(8_000)).map { UrlFeaturizer.registeredDomain(it.groupValues[1].lowercase()) }.filter { it.isNotBlank() && it != reg && free(it) }.firstOrNull()
        if (written != null && !(free(reg) && kind !in OFFICIAL && gaps.isEmpty())) gaps += "It wants you to write to a different, free address (@$written)"
        else if (written != null && written != reg) gaps += "It wants you to write to a different, free address (@$written)"
        if (check == SenderCheck.FORGED) gaps += "The mail server could not confirm the sender"
        if (age != null && age < 90) gaps += "The sender's domain is only $age days old"
        if (trail.home) gaps += "It was sent from a home or mobile connection (${trail.ip.ifBlank { trail.host }}), not from a mail server"
        val id = if (trail.idDomain.isBlank()) "" else UrlFeaturizer.registeredDomain(trail.idDomain)
        if (id.isNotBlank() && id != reg && check != SenderCheck.VERIFIED && MailTrail.service(trail.idDomain).isBlank() && !(trail.host.isNotBlank() && trail.host.endsWith(id))) gaps += "Its message number was made by another domain ($id)"
        val strange = urls.filter { it.reputationTier == "UNKNOWN" && !UrlAnalyzer.isPrivateHost(it.host) && !ScamReasoner.isGovHost(it.host) && UrlFeaturizer.registeredDomain(it.host) != reg && brand?.owns(it.host) != true }
        if (strange.any { it.severity >= Severity.MEDIUM } || brand != null && strange.isNotEmpty()) gaps += "A link goes to a site that is not the sender's (${strange.maxBy { it.severity }.displayHost})"
        else if (check == SenderCheck.VERIFIED && !free(reg)) urls.firstOrNull { u -> u.reputationTier == "UNKNOWN" && !UrlAnalyzer.isPrivateHost(u.host) && !ScamReasoner.isGovHost(u.host) && UrlFeaturizer.registeredDomain(u.host).let { it != reg && MailTrail.service(it).isBlank() && !related(it, reg) } }
            ?.let { gaps += "A link goes to a site that is not the sender's (${it.displayHost})" }
        if (NAMELESS.containsMatchIn(body.take(400))) gaps += "It does not know your name"
        if (!free(reg) && brand == null && !named(reg, "$fromName\n$text")) gaps += "Nothing in it says who the address belongs to (@$reg)"
        // "jose@monkey.org Urgent Notification", "monkey.org Team": the reader's own address in the place of a company's name.
        val mine = mailbox.lowercase(); val home = mine.substringAfter('@', "")
        if (mine.contains('@') && reg != UrlFeaturizer.registeredDomain(home) && "$fromName\n$subject".lowercase().let { t -> mine in t || !free(UrlFeaturizer.registeredDomain(home)) && home in t }) gaps += "It uses your own address to look official"
        return Found(asks, gaps.toList(), anyone = free(reg))
    }

    /** The name of the domain's owner stands somewhere in the email: in the sender's name, the text, a signature or an address. */
    private fun named(reg: String, text: String): Boolean {
        val label = reg.substringBefore('.').filter { it.isLetterOrDigit() }; if (label.length < 3) return true
        val flat = text.lowercase().replace(Regex("[^\\p{L}\\p{N}]+"), "")
        if (label in flat) return true
        // "clarkfischerlaw.com" signed by Clark & Fischer; "nfclinic.org" by Northfield Clinic.
        val words = Regex("\\p{L}{4,}").findAll(text.lowercase()).map { it.value }.toSet()
        return words.any { it.length >= 5 && it in label } || words.filter { it in label }.sumOf { it.length } * 2 >= label.length
    }
    private fun related(a: String, b: String): Boolean { val x = a.substringBefore('.').replace("-", ""); val y = b.substringBefore('.').replace("-", ""); return x.length >= 4 && y.length >= 4 && (x in y || y in x) }

    /** [read]: how much it reads like a scam. The sentence names the request and the discrepancies, so that it can be checked. */
    fun proof(f: Found, read: Float?): Proof? {
        if (f.asks.isEmpty()) return null
        val hard = f.asks.count { it.never.id !in MILD }; val r = read ?: 0f; val g = f.gaps.size
        val sure = when {
            hard >= 1 -> g >= 3 || g >= 2 && r >= 0.3f || g >= 1 && r >= 0.6f || hard >= 2 && r >= 0.93f ||
                // No address to check, or one that anyone can open: what it asks for and how it reads are two signs.
                (f.noAddress || f.anyone) && r >= 0.93f
            f.asks.size >= 2 -> g >= 2 && r >= 0.6f || g >= 1 && r >= 0.9f
            else -> g >= 2 && r >= 0.93f || g >= 3 && r >= 0.6f
        }
        if (!sure && !(g >= 1 && r >= 0.6f)) return null
        return Proof(ID, f.asks.minBy { if (it.never.id in MILD) 1 else 0 }.never.text + if (g > 0) ", and the sender does not fit: " + f.gaps.take(3).joinToString("; ") { it.replaceFirstChar(Char::lowercase) } else "", sure)
    }

    /**
     * True when all that speaks against an email is its tone: it sounds like a scam, talks of a problem, a payment or a deadline and wants
     * something done. Real companies write exactly that when a card is declined or a membership ends, so tone is one sign, however
     * many words it has. [own]: a risky-looking address that is the confirmed sender's own site.
     */
    fun toneOnly(proofs: List<Proof>, own: Boolean): Boolean = proofs.isNotEmpty() && proofs.all { it.id == ScamAnalyzer.WORDING || it.id.startsWith("sign-") || it.id == "secret" || it.id == "newnumber" || own && (it.id == "link" || it.id == "riskylink") }

    private val OFFICIAL = setOf(Genuine.Kind.AGENCY, Genuine.Kind.POLICE, Genuine.Kind.BANK, Genuine.Kind.PARCEL, Genuine.Kind.ROAD, Genuine.Kind.POWER, Genuine.Kind.PHONE, Genuine.Kind.WALLET, Genuine.Kind.MONEY)
    private val OFFICE = Regex("""(?i)\b(?:barrister|attorney|esq|director|ceo|president|manager|officer|united nations|world bank|federal|ministry|bank of|foundation|commission|department|secretary|reverend|diplomat\w*|lottery|promotion)\b""")
}
