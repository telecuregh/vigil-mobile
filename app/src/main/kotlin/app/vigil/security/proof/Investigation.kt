package app.vigil.security.proof

import app.vigil.security.core.Severity
import app.vigil.security.email.EmailReport
import app.vigil.security.email.EmailScanner
import app.vigil.security.email.SenderCheck
import app.vigil.security.ml.Brand
import app.vigil.security.ml.BrandList
import app.vigil.security.ml.Genuine
import app.vigil.security.ml.UrlFeaturizer
import app.vigil.security.ml.UrlVerdict

/**
 * Goes through a message part by part and holds each part against the genuine one: the sender's address, who really sent it, where an
 * answer goes, every link, the files, and what it asks for. It shows what fits as well as what does not, and says so when something
 * cannot be known. It explains; the verdict is made elsewhere, so nothing here raises or lowers a warning.
 */
internal object Investigation {
    private const val FREE = "Anyone can open an address there in a minute."
    private val FREEMAIL = setOf("gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com", "me.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "gmx.net", "gmx.de", "web.de", "mail.com", "zoho.com", "mail.ru", "yandex.ru", "yandex.com", "qq.com", "163.com")
    private val RISKY_FILE = Regex("(?i)\\.(?:apk|exe|scr|bat|cmd|js|vbs|jar|msi|hta|iso|img|lnk|docm|xlsm|pptm|html?|shtml|xhtml|svg|ps1|wsf|vhdx?|one)$")

    fun mail(c: CaseFile, r: EmailReport, body: String, named: Brand?): CaseFile {
        val address = EmailScanner.addrOf(r.from).lowercase(); val domain = address.substringAfter('@', ""); val reg = if (domain.isBlank()) "" else UrlFeaturizer.registeredDomain(domain)
        val name = EmailScanner.nameOf(r.from)
        // The name in front of the address decides who it claims to be; the text only when it speaks for that company.
        val brand = named?.takeIf { BrandList.named(name)?.label == it.label || it.owns(domain) || BrandList.claimed(body)?.label == it.label }
        val kind = Genuine.kind(body)
        val verified = r.senderCheck == SenderCheck.VERIFIED.name; val forged = r.senderCheck == SenderCheck.FORGED.name
        val steps = buildList {
            if (address.contains('@')) add(when {
                brand != null && brand.owns(domain) -> Step(Place.SENDER, "The sender's address", address, "${brand.label} writes from addresses that end in ${ends(brand)}.", Fit.FITS)
                brand != null -> Step(Place.SENDER, "The sender's address", address, "${brand.label} writes from addresses that end in ${ends(brand)}. This one belongs to $reg.", Fit.DIFFERS)
                reg in FREEMAIL && kind !in PRIVATE -> Step(Place.SENDER, "The sender's address", address, "Companies and agencies write from their own domain, not from $reg. $FREE", Fit.DIFFERS)
                reg in FREEMAIL -> Step(Place.SENDER, "The sender's address", address, "People write from $reg every day. $FREE", Fit.OPEN)
                else -> Step(Place.SENDER, "The sender's address", address, "A real business writes from the same domain as its site. Look up who owns $reg.", Fit.OPEN)
            }) else add(Step(Place.SENDER, "The sender's address", "Not shown in the notification", "The From address is a claim that needs checking. Connect the mailbox and Vigil checks it.", Fit.OPEN))
            if (address.contains('@')) add(Step(Place.SENDER, "Domain authentication", when { verified -> "An aligned check passed for $reg."; forged -> "No. The mail server could not confirm $reg."; else -> "No mail server result to read" },
                "A domain check cannot identify the person behind a request.", if (verified) Fit.FITS else if (forged) Fit.DIFFERS else Fit.OPEN))
            val reply = EmailScanner.addrOf(r.replyTo).lowercase()
            if (reply.contains('@') && reply != address) {
                val other = UrlFeaturizer.registeredDomain(reply.substringAfter('@'))
                add(Step(Place.SENDER, "Where your answer goes", reply, "An answer goes back to the sender's own domain.", if (other == reg || brand?.owns(other) == true) Fit.FITS else if (other in FREEMAIL && reg !in FREEMAIL) Fit.DIFFERS else Fit.OPEN))
            }
            r.source?.returnPath?.trim('<', '>', ' ')?.lowercase()?.takeIf { it.contains('@') }?.let { path ->
                val other = UrlFeaturizer.registeredDomain(path.substringAfter('@'))
                add(Step(Place.SENDER, "Hidden return address", path, "It belongs to the sender or to a mailing service the sender uses.", if (other == reg || brand?.owns(other) == true) Fit.FITS else Fit.OPEN))
            }
            r.source?.trail?.let { t ->
                if (t.ip.isNotBlank() || t.host.isNotBlank()) {
                    val host = if (t.host.isBlank()) "" else UrlFeaturizer.registeredDomain(t.host)
                    val saw = listOf(t.ip, t.host).filter { it.isNotBlank() }.joinToString(", ")
                    add(when {
                        t.home -> Step(Place.SENDER, "The computer that sent it", saw, "Mail of a company comes from a mail server. This is a home or mobile connection.", Fit.DIFFERS)
                        host.isNotBlank() && (host == reg || brand?.owns(t.host) == true) -> Step(Place.SENDER, "The computer that sent it", saw, "It is the sender's own mail server.", Fit.FITS)
                        t.service.isNotBlank() -> Step(Place.SENDER, "The computer that sent it", "$saw (${t.service})", if (verified) "The sender's domain allows this mail service to send for it." else "${t.service} sends mail for anyone, honest or not. It does not vouch for the sender.", if (verified) Fit.FITS else Fit.OPEN)
                        forged -> Step(Place.SENDER, "The computer that sent it", saw, "The sender's domain names the computers that may send for it. This one was not confirmed.", Fit.DIFFERS)
                        else -> Step(Place.SENDER, "The computer that sent it", saw, if (verified) "The sender's domain allows this computer to send for it." else "The sender's domain names the computers that may send for it.", if (verified) Fit.FITS else Fit.OPEN)
                    })
                }
                if (t.idDomain.isNotBlank() && reg.isNotBlank()) {
                    val id = UrlFeaturizer.registeredDomain(t.idDomain); val same = id == reg || brand?.owns(t.idDomain) == true
                    add(Step(Place.SENDER, "Message number made by", t.idDomain, "Every email gets a number from the system that wrote it, normally the sender's domain or its mail service.",
                        if (same || verified) Fit.FITS else if (app.vigil.security.email.MailTrail.service(t.idDomain).isNotBlank()) Fit.OPEN else if (forged) Fit.DIFFERS else Fit.OPEN))
                }
            }
            if (brand == null && verified && reg !in FREEMAIL && (r.domainDays ?: 0) >= 730 && agree(name, reg)) add(Step(Place.SENDER, "Name and domain", "$name, $reg", "The name fits the domain, and the domain is years old.", Fit.FITS))
            r.domainDays?.let { d -> add(Step(Place.SENDER, "Age of the sender's domain", if (d >= 730) "${d / 365} years" else "$d days", "Real companies have had their domain for years. Scam domains are mostly days or weeks old.", if (d >= 730) Fit.FITS else if (d < 60) Fit.DIFFERS else Fit.OPEN)) }
            shown(r.links).forEach { add(link(it, brand, reg.takeIf { verified }.orEmpty(), body)) }
            r.attachments.take(4).forEach { a -> add(Step(Place.FILE, "The attached file", a, "Real invoices and letters are PDF files or pictures. Programs and web pages are not sent as attachments.",
                if (RISKY_FILE.containsMatchIn(a.trim())) Fit.DIFFERS else if (a.trim().lowercase().endsWith(".pdf")) Fit.FITS else Fit.OPEN)) }
            addAll(asks(body, r.links, kind, r.vouched))
        }
        return c.copy(about = kind.title, steps = steps, way = kind.way)
    }

    fun text(c: CaseFile, body: String, urls: List<UrlVerdict>, sender: String, fromContact: Boolean, brand: Brand?): CaseFile {
        val kind = Genuine.kind(body)
        val steps = buildList {
            val digits = sender.count { it.isDigit() }; val letters = sender.any { it.isLetter() }
            if (sender.isNotBlank() && sender != "unknown") add(when {
                fromContact -> Step(Place.SENDER, "Who sent it", sender, "It is in your contacts. A number can be faked and a phone can be stolen, so call when money is asked for.", Fit.OPEN)
                letters -> Step(Place.SENDER, "Who sent it", sender, "Companies send under their name. Anyone can type a name, so it proves nothing.", Fit.OPEN)
                digits in 3..6 -> Step(Place.SENDER, "Who sent it", sender, "Companies text from short numbers like this one.", Fit.FITS)
                digits >= 8 && (brand != null || kind !in PRIVATE) -> Step(Place.SENDER, "Who sent it", sender, "Companies and agencies text from a short number or under their name. This is an ordinary phone number.", Fit.DIFFERS)
                else -> Step(Place.SENDER, "Who sent it", sender, "It is an ordinary phone number that is not in your contacts.", Fit.OPEN)
            })
            shown(urls).forEach { add(link(it, brand, "", body)) }
            addAll(asks(body, urls, kind, false))
        }
        return c.copy(about = kind.title, steps = steps, way = kind.way)
    }

    /** The words of a call are never kept, so only the finding is compared. */
    fun call(c: CaseFile, why: List<String>): CaseFile {
        val kind = why.map(Genuine::kind).firstOrNull { it != Genuine.Kind.MAIL } ?: return c
        return c.copy(about = kind.title, steps = listOf(Step(Place.CALL, "What the caller wanted", why.first(), kind.never, Fit.DIFFERS)), way = kind.way)
    }

    /** One link: where it really goes, and where a genuine one would go. */
    fun link(u: UrlVerdict, brand: Brand?, sender: String, body: String): Step {
        val look = SiteName.look(u.displayHost); val at = if (body.isBlank()) emptyList() else Locate.site(body, u.host).take(3)
        val bad = u.severity >= Severity.MEDIUM; val known = u.reputationTier != "UNKNOWN"
        // A short link hides its address on purpose. When the real one was looked up, both are shown.
        val short = u.openHost in UrlFeaturizer.SHORTENERS; val hidden = short && u.host in UrlFeaturizer.SHORTENERS
        if (hidden) return Step(Place.LINK, "A short link", "${u.openHost} hides where it goes", "Banks, carriers and agencies link to their own site. A short link says nothing about who is behind it.", if (brand != null) Fit.DIFFERS else Fit.OPEN, at)
        val like = look.like?.takeIf { look.realSite != null }
        val (real, fit) = when {
            brand != null && brand.owns(u.host) && !bad -> "This is ${brand.label}'s own site." to Fit.FITS
            brand != null && !brand.owns(u.host) && !known -> "${brand.label}'s links go to ${ends(brand, "")}." to Fit.DIFFERS
            like != null && bad -> "The real site of $like is ${look.realSite}." to Fit.DIFFERS
            bad -> "A genuine link goes to the sender's own site and hides nothing." to Fit.DIFFERS
            app.vigil.security.ml.ScamReasoner.isGovHost(u.host) -> "It is an official government address." to Fit.FITS
            sender.isNotBlank() && UrlFeaturizer.registeredDomain(u.host) == sender -> "It goes to the sender's own site." to Fit.FITS
            known -> "It is a site Vigil knows." to Fit.FITS
            else -> "A genuine link goes to the sender's own site. Vigil cannot tell who this one belongs to." to Fit.OPEN
        }
        return Step(Place.LINK, if (short) "A short link" else "A link", if (short) "${u.openHost} really goes to ${look.owner}" else "It goes to ${look.owner}", real, fit, at.ifEmpty { if (short && body.isNotBlank()) Locate.site(body, u.openHost).take(3) else emptyList() })
    }

    /** "Blue Cafe" and bluecafe.com. */
    private fun agree(name: String, reg: String): Boolean {
        val d = reg.substringBefore('.').filter { it.isLetterOrDigit() }; val w = name.lowercase().split(Regex("[^\\p{L}\\p{N}]+")).filter { it.length >= 3 }
        return d.length >= 4 && w.isNotEmpty() && (d in w.joinToString("") || w.any { it.length >= 4 && it in d })
    }

    /** The worst first, each site once. */
    private fun shown(urls: List<UrlVerdict>) = urls.sortedByDescending { it.severity }.distinctBy { SiteName.look(it.displayHost).owner }.take(4)

    private fun asks(body: String, urls: List<UrlVerdict>, kind: Genuine.Kind, vouched: Boolean): List<Step> {
        val hits = Genuine.hits(body, urls).filter { !(vouched && it.never.id == "n-link") }
        if (hits.isEmpty()) return listOf(Step(Place.MESSAGE, "What it asks for", "Nothing that a genuine sender would not ask for", kind.never, Fit.FITS))
        return hits.take(4).map { h -> Step(Place.MESSAGE, "What it asks for", h.never.text, h.never.why, Fit.DIFFERS, h.at?.let { Locate.tidy(body, listOf(Mark(it.first, minOf(it.last + 1, body.length)))) }.orEmpty()) }
    }

    /** Kinds that people send each other. */
    private val PRIVATE = setOf(Genuine.Kind.FAMILY, Genuine.Kind.MAIL)
    private fun ends(b: Brand, at: String = "@") = b.domains.filter { '.' in it }.take(2).joinToString(" or ") { at + it }

    /** "2 of 7 checks do not fit a genuine message". */
    fun count(c: CaseFile): Triple<Int, Int, Int> = Triple(c.steps.count { it.fit == Fit.DIFFERS }, c.steps.count { it.fit == Fit.FITS }, c.steps.count { it.fit == Fit.OPEN })
    fun real(title: String): Genuine.Kind? = Genuine.Kind.entries.firstOrNull { it.title == title }
}
