package app.vigil.security.email

import app.vigil.security.ml.BrandList
import app.vigil.security.ml.TextNormalizer
import app.vigil.security.ml.UrlFeaturizer
import java.util.Locale

/**
 * Who an email says it is from against who really sent it. Real phishing (measured on the Nazario phishing corpus,
 * monkey.org/~jose/phishing, CC BY 4.0) mostly gives itself away here and not by its wording: "your mailbox is full" from a
 * stranger's domain, a company's name in front of an address that is not that company's, or your own address as the sender.
 * Only used when the real sender address is known. Pure Kotlin, unit-tested.
 */
internal object EmailIdentity {
    /** [strong]: enough for a warning. Otherwise it is only worth a look. */
    data class Finding(val text: String, val strong: Boolean)

    private val EVERYDAY = setOf("Target", "Chase", "Discover", "Ally", "Wise", "Maya", "Grab", "Steam", "X", "Apple", "Spectrum", "Halifax", "Ledger", "Interac", "Access Bank", "First Bank", "JD", "TD", "Caixa", "Temu", "Chime", "Kraken", "Kotak", "Absa", "STC", "PTT", "Citi")
    private val HIDDEN = setOf(Character.FORMAT, Character.NON_SPACING_MARK, Character.SURROGATE)
    private fun rx(s: String) = Regex("(?i)$s")

    /** What someone wants who is after a password: trouble with the mailbox. */
    private val MAIL_LURE = rx("""\bpass ?word\b.{0,40}\b(?:expir\w*|reset|change|validat\w*|notification|notice|update|due)|\bexpir\w*\b.{0,30}\bpass ?word|\b(?:mail ?box|e-?mail|storage|web ?mail|inbox)\b.{0,40}\b(?:full|quota|limit|exceed\w*|almost|suspend\w*|deactivat\w*|clos(?:e|ed|ure|ing)|block(?:ed)?|blacklist\w*|terminat\w*|upgrade|verif\w*|validat\w*|re-?activat\w*|ownership|disabled|shut ?down)|\b(?:quota|storage)\b.{0,30}\b(?:full|exceed\w*|report|limit|\d+ ?%)|\b(?:pending|undelivered|held|incoming|quarantined?|blocked|failed|unread|retrieve|queued)\b.{0,25}\b(?:e-?mails?|mails?|messages?|massages?|deliver\w*|documents?|files?)\b|\b(?:e-?mails?|mails?|messages?)\b.{0,30}\b(?:pending|undelivered|on hold|quarantined?|failed|blocked|not delivered|could not be delivered|suspended)|\bmail (?:delivery )?(?:error|failure|failed)|\b(?:account|server)\b.{0,25}\b(?:upgrade|notification|deactivat\w*|terminat\w*)""")
    /** Trouble with an account, a payment or a parcel. */
    private val ACCOUNT_LURE = rx("""\b(?:account|access|membership|subscription|card|wallet|profile|service|payment|id)\b.{0,50}\b(?:suspend\w*|limit(?:ed|ation)|restrict\w*|lock(?:ed)?|block(?:ed)?|on hold|review|expir\w*|cancel\w*|cencel\w*|terminat\w*|deactivat\w*|declin\w*|fail\w*|verif\w*|confirm\w*|validat\w*|unusual|update|attention|required|interrupt\w*|problem|issue|compromis\w*|unauthori[sz]ed)|\b(?:verify|confirm|validate|update|restore|secure|unlock|re-?activate)\b.{0,30}\b(?:your|you|the)\b.{0,30}\b(?:account|identity|information|details|billing|payment|card|wallet|profile|e-?mail|address|access)|\bbilling (?:information|details|problem|issue)|\btrouble with your\b|\b(?:unusual|suspicious|unauthori[sz]ed|new)\b.{0,15}\b(?:activity|sign-?in|log-?in|access|transaction|device)|\b(?:parcel|package|shipment|delivery|packet|paket|colis|paquete)\b.{0,50}\b(?:hold|held|fail\w*|fee|pending|address|customs|re-?schedule|re-?deliver\w*|could not|unable|zugestellt|attempt\w*|undeliver\w*|waiting|stopped|suspend\w*)|\baction (?:is )?required\b|\b(?:secure|new|shared|encrypted|pending|important|scanned)\b.{0,12}\b(?:document|file|fax|voice ?mail|message|invoice|pdf)|\b(?:refund|reward|gift ?card|prize)\b.{0,30}\b(?:claim|pending|waiting|confirm\w*|ready)|\binvoice\b.{0,40}\b(?:ready|overdue|attached|review|due)""")
    private val MAIL_SYSTEM = rx("""\b(?:web ?mail|mail ?(?:server|admin\w*|support|service|delivery|box|team|system|er[- ]daemon|center)|e-?mail ?(?:server|admin\w*|support|service|team|security|center|notification)|server ?(?:admin\w*|support|notification|team)|(?:system|network|domain) ?admin\w*|admin(?:istrator)?|post ?master|i\.?t\.? ?(?:support|desk|help ?desk|admin\w*|department)|help ?desk|c ?panel|zimbra|roundcube|exchange server)\b""")
    private val ROLE = rx("""\b(?:help ?(?:center|desk)|support|security|billing|customer|service|account|team|notice|notification|alert|admin\w*|no-?reply|online|verification|update|delivery|express|bank|post)\b""")
    private val LINKED = rx("""\b(?:click|here|button|link|log ?in|sign ?in|verify|view|open|download|review|continue|release|keep|update)\b|https?://|\[[\w.-]+\.\w{2,}\]""")
    /** "Sam (via Google Docs)", "Ann from Notion": services that send for a person and say so. */
    /** Something is wrong with an account, a mailbox, a payment or a parcel. */
    fun lure(subject: String, body: String) = MAIL_LURE.containsMatchIn(subject) || ACCOUNT_LURE.containsMatchIn(subject) || ACCOUNT_LURE.containsMatchIn(body.take(700))
    private val ON_BEHALF = rx("""\b(?:via|through|from)\b""")

    /** What a site sends right after a person signs up or asks for it: real, and full of the same words. */
    private val SIGN_UP = rx("""\b(?:verify|confirm|activate|validate)\b.{0,20}\b(?:your )?(?:e-?mail(?: address)?|registration|sign-?up|subscription|new account)\b|\b(?:reset your password|password reset (?:request|link|instructions)|welcome to|thanks? (?:you )?for (?:signing|registering|joining|creating))""")
    private val GENERIC = rx("""\bdear\s+(?:valued\s+)?(?:customer|client|user|member|account holder|subscriber|sir|e-?mail user)\b""")
    /** Invisible characters put between the letters of a word, so a filter does not see the word. */
    private val STUFFED = rx("""\p{L}(?:&#(?:65279|8203|8204|8205|8288|x200b|x200c|x200d|xfeff|x2060);|&zwn?j;|[\u200B-\u200D\u2060\uFEFF])+\p{L}""")

    /** "Ventas_Netflíx", "WeIIs Fargo": the name as the eye reads it. */
    private fun plainName(s: String) = java.text.Normalizer.normalize(s.replace('_', ' '), java.text.Normalizer.Form.NFKD).filter { Character.getType(it).toByte() != Character.NON_SPACING_MARK }
        .map { TextNormalizer.CONFUSABLES[it] ?: it }.joinToString("").replace(Regex("(?<=[a-z])II(?=[a-z])"), "ll").replace(Regex("(?<=[A-Z])l(?=[A-Z])"), "I")
    /** Mailboxes anyone can open: their domain is no organization of the person's. */
    private val ANYONES = setOf("gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com", "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com",
        "gmx.com", "gmx.net", "mail.com", "zoho.com", "comcast.net", "verizon.net", "att.net", "sbcglobal.net", "cox.net", "charter.net", "fastmail.com")
    private val OFFICE = rx("""\b(?:hr|human resources|payroll|cpanel|admin\w*|it (?:support|help ?desk|department)|help ?desk|web ?mail|mail (?:center|server)|executives?|ceo|benefits|employee|staff)\b""")

    /** Letters of another alphabet hidden in a word that otherwise reads as a company's name. Nobody does this by accident. */
    private fun disguised(text: String): String? {
        // "Chаse Bаnk Support": one swapped letter is enough when the whole name then reads as a company's.
        val words = Regex("[\\p{L}]{2,}").findAll(text).map { it.value }.toList()
        val mixed = words.any { w -> w.any { it in 'a'..'z' || it in 'A'..'Z' } && w.any { it !in 'a'..'z' && it !in 'A'..'Z' && TextNormalizer.CONFUSABLES[it] != null } }
        if (mixed) {
            val read = text.map { TextNormalizer.CONFUSABLES[it] ?: it }.joinToString("").substringBefore("(via")
            BrandList.speaksFor(read)?.let { return it.label }
        }
        for (w in Regex("[\\p{L}]{4,}").findAll(text).map { it.value }) {
            val latin = w.count { it in 'a'..'z' || it in 'A'..'Z' }
            if (latin == 0 || latin == w.length) continue
            val plain = w.map { TextNormalizer.CONFUSABLES[it] ?: it }.joinToString("").lowercase(Locale.ROOT)
            if (plain.all { it in 'a'..'z' } && (plain in UrlFeaturizer.BRANDS || BrandList.named(plain) != null)) return plain
        }
        return null
    }

    /**
     * [mailbox]: the person's own address, when it is known. [trusted]: a sender proven to be a known company, or one this
     * person normally hears from. [body]: plain words.
     */
    fun check(subject: String, fromName: String, fromAddress: String, body: String, mailbox: String, check: SenderCheck, trusted: Boolean,
              /** The registered domains its links go to, and the email as it was sent. */
              linkDomains: Set<String> = emptySet(), raw: String = ""): List<Finding> {
        val out = ArrayList<Finding>()
        (disguised(fromName) ?: disguised(subject))?.let { out += Finding("Hides letters of another alphabet in the name \"$it\"", true) }
        if (STUFFED.findAll(raw.take(200_000)).take(8).count() >= 8) out += Finding("Hides invisible characters inside its words, which is done to get past filters", true)
        val address = fromAddress.lowercase(Locale.ROOT)
        val domain = address.substringAfter('@', "")
        if (domain.isBlank()) return out
        // "@\u0430pple.com": an address in look-alike letters.
        if (domain.any { TextNormalizer.CONFUSABLES[it] != null && it.code > 127 }) {
            val read = domain.map { TextNormalizer.CONFUSABLES[it] ?: it }.joinToString("")
            if (UrlFeaturizer.registeredDomain(read).substringBefore('.') in UrlFeaturizer.BRANDS) return out + Finding("The sender's address is a misspelling of $read in letters of another alphabet", true)
        }
        // "Wells Fargo Bank Review (via Google Drive)": the sharing service is real and passes every check. The name in front is
        // whatever the owner of an ordinary account typed.
        Regex("(?i)^(.{2,80}?)\\s*\\((?:via|on|from) (?:google \\w+|dropbox|onedrive|sharepoint|docusign|adobe\\b[^)]*)\\)").find(fromName)?.let { m ->
            BrandList.speaksFor(plainName(m.groupValues[1]))?.takeIf { it.label !in EVERYDAY && !it.owns(domain) }?.let {
                out += Finding("Calls itself ${it.label}, but the file was shared from an ordinary account anyone can open", true); return out }
        }
        if (trusted) return out
        val reg = UrlFeaturizer.registeredDomain(domain)
        // Invisible marks between the letters of a name hide it from filters and not from the reader.
        val name = fromName.filter { Character.getType(it).toByte() !in HIDDEN }.trim().trim('"').take(120)
        val top = subject + "\n" + body.take(1500)
        val linked = linkDomains.isNotEmpty() || LINKED.containsMatchIn(body.take(6000)) || body.isBlank()
        val mineAt = mailbox.lowercase(Locale.ROOT)
        val aboutMine = mineAt.isNotBlank() && Regex("(?i)pass ?word\\W+(?:for|of|to)\\W+" + Regex.escape(mineAt) + ".{0,60}expir").containsMatchIn(top)
        val mailLure = aboutMine || MAIL_LURE.containsMatchIn(subject) || (MAIL_LURE.containsMatchIn(top) && MAIL_SYSTEM.containsMatchIn("$name\n$subject"))
        val accountLure = ACCOUNT_LURE.containsMatchIn(subject) || ACCOUNT_LURE.containsMatchIn(body.take(700))
        val lure = mailLure || accountLure
        val proven = check == SenderCheck.VERIFIED
        // Really sent by the site itself, answering something the person did there.
        if (proven && SIGN_UP.containsMatchIn(top) && (linkDomains.isEmpty() || reg in linkDomains) && !(mailbox.isNotBlank() && MAIL_SYSTEM.containsMatchIn(name)) && BrandList.named(name) == null) return out

        val mine = mailbox.lowercase(Locale.ROOT)
        val myDomain = mine.substringAfter('@', "")
        val myReg = if (myDomain.isBlank()) "" else UrlFeaturizer.registeredDomain(myDomain)
        val shown = "$name\n$subject".lowercase(Locale.ROOT)
        if (myReg.isNotEmpty()) {
            if (address == mine && !proven && lure && linked) out += Finding("Shows your own address as the sender, and your mail server could not confirm it", true)
            else if (reg != myReg && Regex("(?<![\\w@.-])(?:[\\w.-]+\\.)?" + Regex.escape(myReg)).containsMatchIn(name.lowercase(Locale.ROOT)) && (lure || linked))
                out += Finding("The sender's name says $myReg, but it was sent from @$domain", true)
            else if (reg == myReg && !proven && mailLure && linked) out += Finding("Says it is from your own email domain, and your mail server did not confirm that", check == SenderCheck.FORGED)
            else if (reg != myReg && mailLure && linked && (mine in shown || mine in body.take(400).lowercase(Locale.ROOT)))
                out += Finding("Says there is a problem with your mailbox, but @$domain does not run your email", true)
        }
        // "Acme HR", "Acme Payroll" from somewhere else. Companies do send through outside services, so this is only worth a look.
        val myLabel = myReg.substringBefore('.')
        if (out.isEmpty() && myLabel.length >= 4 && myReg !in ANYONES && reg != myReg && linked && myLabel !in reg &&
            Regex("\\b" + Regex.escape(myLabel) + "\\b").containsMatchIn(shown) && OFFICE.containsMatchIn(shown))
            out += Finding("Speaks as your own organization ($myReg), but it was sent from @$domain", false)
        if (out.isEmpty() && mailLure && linked && reg != myReg && MAIL_SYSTEM.containsMatchIn(name))
            out += Finding("Speaks as your email service, but it was sent from @$domain", true)

        // A company's name in front of an address that is not that company's.
        val said = BrandList.named(name) ?: BrandList.named(plainName(name))
        if (said != null && !said.owns(domain) && !said.owns(reg) && !ON_BEHALF.containsMatchIn(name))
            // A few companies are also first names or everyday words, so those need the rest of the email to fit.
            out += Finding("Calls itself ${said.label}, but it was sent from @$domain", if (said.label in EVERYDAY) lure && linked else linked || lure)
        else if (said == null && lure && linked) {
            // The name is a role ("Help Center") or empty, and the text speaks for a company.
            val claimed = BrandList.claimed(top)
            if (claimed != null && !claimed.owns(domain) && !claimed.owns(reg) && (name.isBlank() || ROLE.containsMatchIn(name) || '@' in name || !proven))
                out += Finding("Speaks for ${claimed.label}, but it was sent from @$domain", true)
        }
        if (out.isEmpty() && lure && linked && !proven && check == SenderCheck.FORGED) out += Finding("Asks you to act on an account or a file, and the sender's address could not be confirmed", true)
        else if (out.isEmpty() && accountLure && linked && ROLE.containsMatchIn(name) && !name.lowercase(Locale.ROOT).split(Regex("[^a-z0-9]+")).any { it.length >= 4 && it in reg.replace("-", "") })
            // "Help Center", "Dear customer", no company named, and links to somewhere else again.
            out += Finding("Asks you to act on an account but does not say whose service it is", BrandList.onlyRole(name) && (GENERIC.containsMatchIn(top) || !proven) && linkDomains.isNotEmpty() && reg !in linkDomains)
        return out
    }
}
