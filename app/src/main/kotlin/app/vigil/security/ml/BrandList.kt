package app.vigil.security.ml

/** The companies scams pose as, asked by name. The list and their real domains are kept in [ScamReasoner]. */
internal object BrandList {
    private val MORE = listOf(
        Brand("WeTransfer", "wetransfer|we transfer", setOf("wetransfer.com", "we.tl")),
        Brand("Microsoft", "office ?365|one ?drive|share ?point|outlook|microsoft ?365|ms teams", setOf("microsoft.com", "microsoftonline.com", "office.com", "office365.com", "outlook.com", "live.com", "sharepoint.com", "sharepointonline.com", "onedrive.com", "hotmail.com")),
        Brand("Swiss Post", "die post|swiss ?post|la poste suisse", setOf("post.ch", "swisspost.ch")),
        Brand("Instagram", "instagram", setOf("instagram.com", "facebookmail.com", "meta.com")),
        Brand("WhatsApp", "whatsapp", setOf("whatsapp.com", "facebookmail.com", "meta.com")),
        Brand("Blockchain.com", "blockchain", setOf("blockchain.com", "blockchain.info")),
        Brand("Charles Schwab", "charles schwab|schwab", setOf("schwab.com", "schwabemail.com")),
        Brand("TSB", "tsb", setOf("tsb.co.uk")), Brand("Avast", "avast", setOf("avast.com")),
        Brand("Proofpoint", "proofpoint", setOf("proofpoint.com", "ppe-hosted.com")),
        Brand("Fastway", "fastway", setOf("fastway.co.za", "fastway.com.au", "fastway.ie", "fastway.co.nz")),
        Brand("ING", "ing( bank)?", setOf("ing.com", "ing.nl", "ing.de", "ing.es", "ing.be", "ing.it", "ing.pl", "ing.ro", "ing.com.au", "ing.lu", "ing.com.tr")),
        Brand("PagBank", "pag ?bank|pag ?seguro", setOf("pagbank.com.br", "pagseguro.com.br", "pagseguro.com", "uol.com.br")),
        Brand("SBB", "sbb( cff)?( ffs)?", setOf("sbb.ch")),
        Brand("Costco", "costco( wholesale)?", setOf("costco.com", "costco.ca")),
        Brand("American Express", "america express|amex", setOf("americanexpress.com", "aexp.com")),
        // ---- agencies, wallets, utilities and roads that messages around the world pose as; only names that mean nothing else
        Brand("IRS", "irs|internal revenue service", setOf("irs.gov")), Brand("Social Security", "social security administration", setOf("ssa.gov")),
        Brand("HMRC", "hmrc|hm revenue", setOf("gov.uk")), Brand("DVLA", "dvla", setOf("gov.uk", "dvla.gov.gh")),
        Brand("Canada Revenue Agency", "canada revenue agency", setOf("canada.ca", "cra-arc.gc.ca", "gc.ca")), Brand("407 ETR", "407 ?etr", setOf("407etr.com")),
        Brand("eFlow", "eflow", setOf("eflow.ie")), Brand("myGov", "mygov", setOf("my.gov.au", "servicesaustralia.gov.au", "gov.au")),
        Brand("SARS eFiling", "sars efiling", setOf("sars.gov.za", "sarsefiling.co.za")), Brand("SASSA", "sassa", setOf("sassa.gov.za")), Brand("Eskom", "eskom", setOf("eskom.co.za")),
        Brand("Income Tax Department", "income tax department", setOf("incometax.gov.in", "incometaxindia.gov.in", "gov.in")),
        Brand("bKash", "bkash", setOf("bkash.com")), Brand("Nagad", "nagad", setOf("nagad.com.bd")), Brand("Easypaisa", "easypaisa", setOf("easypaisa.com.pk", "telenorbank.pk")),
        Brand("JazzCash", "jazzcash", setOf("jazzcash.com.pk", "jazz.com.pk")), Brand("BISP", "bisp|benazir income support", setOf("bisp.gov.pk", "gov.pk")),
        Brand("eSewa", "esewa", setOf("esewa.com.np")), Brand("Khalti", "khalti", setOf("khalti.com")), Brand("telebirr", "telebirr", setOf("ethiotelecom.et")),
        Brand("EcoCash", "ecocash", setOf("ecocash.co.zw", "econet.co.zw")), Brand("Salik", "salik", setOf("salik.ae")), Brand("DEWA", "dewa", setOf("dewa.gov.ae")),
        Brand("Singpass", "singpass", setOf("singpass.gov.sg", "gov.sg")), Brand("IRAS", "iras", setOf("iras.gov.sg", "gov.sg")), Brand("HKeToll", "hketoll", setOf("hketoll.gov.hk", "gov.hk")),
        Brand("Touch 'n Go", "touch n go|touch ?'?n'? ?go", setOf("touchngo.com.my", "tngdigital.com.my")), Brand("Meralco", "meralco", setOf("meralco.com.ph")),
        Brand("Rabobank", "rabobank", setOf("rabobank.nl", "rabobank.com")), Brand("ABN AMRO", "abn ?amro", setOf("abnamro.nl", "abnamro.com")), Brand("Belastingdienst", "belastingdienst", setOf("belastingdienst.nl")),
        Brand("DigiD", "digid", setOf("digid.nl")), Brand("ELSTER", "elster", setOf("elster.de")), Brand("ANTAI", "antai", setOf("antai.gouv.fr", "amendes.gouv.fr", "gouv.fr")),
        Brand("Egypt Post", "egypt ?post", setOf("egyptpost.gov.eg", "egyptpost.org")), Brand("Qatar Post", "qatar post", setOf("qatarpost.qa")), Brand("Hongkong Post", "hong ?kong post", setOf("hongkongpost.hk", "hongkongpost.com")),
    )
    private val ALL by lazy { ScamReasoner.BRANDS + MORE }
    /** The companies' and agencies' own sites. Without the ones on which anyone can write or put up a page, and without short links. */
    val sites: Set<String> by lazy {
        ALL.flatMap { it.domains }.filter { '.' in it && it !in UrlFeaturizer.SHORTENERS && it !in UrlFeaturizer.SHARED_HOSTS }.toSet() + ScamAnalyzer.EVERYDAY -
            setOf("gmail.com", "hotmail.com", "live.com", "outlook.com", "comcast.net", "att.net", "laposte.net", "qq.com", "sharepoint.com", "sharepointonline.com", "onedrive.com", "1drv.ms", "goo.gl", "t.co", "amzn.to", "we.tl", "wetransfer.com",
                "naver.com", "uol.com.br", "spectrum.net", "charter.com", "gov.in", "gov.pk", "gov.sg", "gov.hk", "gov.au", "gouv.fr", "gc.ca", "gov.uk", "docusign.net")
    }
    // Company attribution only for an unambiguous primary domain, never a tenant,
    // shortener, agency suffix, social profile or arbitrary subdomain.
    private val primary by lazy {
        ALL.groupBy { it.domains.first() }.mapNotNull { (host, brands) ->
            val label = brands.map { it.label }.distinct().singleOrNull()
            if (label == null || host !in sites || UrlFeaturizer.sharedHost(host) ||
                ScamReasoner.isGovHost(host)) null else host to label
        }.toMap()
    }
    fun primaryName(host: String): String? = primary[host]

    /** Words that stand beside a company's name in a sender's name. */
    private val BESIDE = setOf("the", "support", "service", "services", "security", "team", "billing", "customer", "customers", "care", "account", "accounts", "alert", "alerts",
        "notice", "notification", "notifications", "help", "helpdesk", "desk", "center", "centre", "department", "dept", "official", "bank", "inc", "llc", "ltd", "corp", "online",
        "noreply", "no", "reply", "mail", "email", "info", "admin", "verification", "fraud", "prevention", "protection", "payments", "payment", "refund", "refunds", "rewards", "reward",
        "prime", "pay", "store", "com", "net", "usa", "us", "uk", "express", "delivery", "shipping", "tracking", "update", "updates", "member", "membership", "file", "files", "sharing",
        "share", "document", "documents", "cloud", "wallet", "app", "id", "post", "parcel", "ag", "sa", "gmbh", "message", "messages", "invoice", "electronic", "signature", "via",
        "for", "of", "and", "web", "credit", "union", "co", "jp", "de", "fr", "io", "internet", "ebanking", "banking", "client", "clients", "system", "group", "international", "courier", "couriers", "your", "my", "new", "important", "wholesale", "2020", "2021", "2022", "2023", "2024", "2025", "2026")

    /** The company a sender's name stands for: its name and nothing else but words like "Support". "Chase Miller" is a person. */
    fun named(name: String): Brand? {
        if (name.isBlank() || name.length > 120) return null
        val c = Canon.of(name)
        val b = ALL.firstOrNull { it.mentioned(c) } ?: run {
            // "Linkedln", "RAKUTENN": one letter off and nothing else in the name.
            val w = name.lowercase().filter { it.isLetter() }
            return if (w.length >= 6 && ' ' !in name.trim()) ALL.firstOrNull { b -> b.label.length >= 6 && UrlFeaturizer.lev(w, b.label.lowercase().filter { it.isLetter() }) == 1 } else null
        }
        val left = b.without(c).split(Regex("[^\\p{L}\\p{N}]+")).filter { it.isNotBlank() }
        return b.takeIf { left.all { it in BESIDE || it.length <= 1 || it.all(Char::isDigit) } }
    }

    /** A company's name at the start, whatever follows ("Wells Fargo Bank Protec..."). */
    fun speaksFor(name: String): Brand? { val c = Canon.of(name); return ALL.firstOrNull { it.mentioned(c) || it.label.lowercase().replace(" ", "").let { l -> l.length >= 5 && l in c.replace(" ", "") } } }

    /** The name says only what the sender does ("Help Center", "Billing Team") and never who it is. */
    fun onlyRole(name: String): Boolean = name.isNotBlank() && Canon.of(name).split(Regex("[^\\p{L}\\p{N}]+")).filter { it.isNotBlank() }.let { w -> w.isNotEmpty() && w.all { it in BESIDE || it.all(Char::isDigit) } }

    /** The company [text] speaks for ("Your Netflix membership", "PayPal: ..."), and not one it only mentions. */
    fun claimed(text: String): Brand? { val c = Canon.of(text); return ALL.firstOrNull { it.claimed(c, text) } }
}
