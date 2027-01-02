package app.vigil.security.ml

/**
 * Tells a site that borrows a well-known name ("paypal-login.top", "appleid-locked.com") from one that only contains the
 * same letters ("pineapplehouse.com", "purchase.acme.com") or uses an everyday word ("target-sports.com").
 */
object BrandNames {
    /** Brands that are also everyday words, places or parts of longer words. Their letters alone say nothing. */
    private val EVERYDAY = setOf("apple", "amazon", "chase", "target", "booking", "steam", "discord", "ledger", "outlook", "blockchain", "kraken", "telegram", "adobe",
        "medicare", "ups", "wise", "ing", "nab", "gov", "zoom", "slack", "uber", "att", "anz", "sbi", "aol")
    /** Names that mean the brand when they stand alone, but also turn up inside other words (gazelle, revolution, medicloud). */
    private val INSIDE_WORDS = setOf("icloud", "zelle", "revolut", "lloyds", "barclays", "santander", "airtel", "jumia", "gmail")
    /** What a scam puts next to the name it borrows. */
    private val BAIT = setOf("login", "logon", "signin", "verify", "verification", "verified", "secure", "secured", "security", "account", "accounts", "update", "bank",
        "banking", "wallet", "password", "confirm", "billing", "bill", "invoice", "prize", "reward", "rewards", "claim", "unlock", "locked", "suspend", "suspended", "recover",
        "recovery", "restore", "auth", "authenticate", "validate", "support", "help", "helpdesk", "payment", "payments", "pay", "refund", "tax", "customs", "customer", "id",
        "alert", "alerts", "package", "parcel", "tracking", "delivery", "redelivery", "gift", "giftcard", "renewal", "restricted", "notice", "fraud", "case", "ticket", "nitro", "airdrop", "giveaway")
    /** Bait only when it is stuck right to the name: "chaseonline", "applecare1". */
    private val GLUED_BAIT = BAIT + setOf("online", "official", "care", "bonus", "trade", "community")
    /** Words that honest sites use too. They count only as the brand's sole company ("chase-online.org") on a page that asks for something. */
    private val COMPANY = setOf("online", "service", "services", "center", "centre", "app", "web", "team", "official")
    /** Longer well-known names that the brand list only has in part. */
    private val LONG_NAMES = listOf("steamcommunity", "steampowered", "capitalone", "americanexpress", "navyfederal", "appleid")
    /** Ordinary words that happen to be one or two letters away from a brand. */
    private val NEAR_WORDS = setOf("email", "emails", "gmails", "goggle", "goggles", "boggle", "giggle", "payday", "papal", "glitter", "twitters", "knitter", "fritter",
        "specify", "finance", "finances", "balance", "advance", "horizon", "horizons", "shopper", "shoppe", "casebook", "codebase", "database", "fastrack", "amazing",
        "amazons", "amazonas", "amazonia", "outlooks", "discords", "medicate", "dedicate", "telegrams", "cloud", "clouds", "cisco")
    /** Everyday brands so close to common words (cooking, stream, maple, phase, gazelle) that being near them says nothing. */
    private val CROWDED = setOf("apple", "chase", "target", "booking", "steam", "ledger", "zelle", "adobe", "lloyds", "kraken", "airtel", "jumia")
    private val WORDS = Regex("[^a-z0-9]+")

    private fun words(s: String) = s.split(WORDS).filter { it.isNotEmpty() }

    /** [word] is the name with a bait word stuck to it: "paypallogin", "appleid", "securechase2". */
    private fun glued(brand: String, word: String): Boolean {
        if (word.length <= brand.length || brand.length < 4) return false
        val rest = when { word.startsWith(brand) -> word.substring(brand.length); word.endsWith(brand) -> word.dropLast(brand.length); else -> return false }
        return rest.trim { it in '0'..'9' } in GLUED_BAIT
    }

    /** The name stands in [host] as a word of its own, or with a bait word stuck to it, and not inside another word ("enigmail"). */
    fun named(brand: String, host: String) = words(host).any { it == brand || glued(brand, it) }

    /** "steam869.info" */
    private fun numbered(brand: String, label: String) = label.startsWith(brand) && label.length >= brand.length + 2 && label.substring(brand.length).all { it in '0'..'9' }

    /** "chase-online.org", "app-target.com", "kraken.service-5uvp.shop": the brand with nothing but a filler word beside it. */
    private fun alone(brand: String, site: List<String>, sub: List<String>) =
        (site.size == 2 && brand in site && site.any { it in COMPANY }) || (sub.lastOrNull() == brand && site.firstOrNull() in COMPANY)

    /** True when the address uses the name of a brand it does not belong to. The caller has already let the real sites through. */
    fun imitated(p: UrlFeaturizer.Parsed): Boolean {
        // A shared service's own domain neither vouches for a tenant nor
        // impersonates its provider. Judge the tenant-controlled labels.
        val service = UrlFeaturizer.hostingSuffix(p.host)
        if (p.host == service) return false
        val label = if (service == null) p.reg.substringBefore('.') else ""
        val prefix = if (service == null) p.sub else p.host.removeSuffix(".$service")
        val site = words(label); val sub = words(prefix)
        val bait = (site + sub).any { it in BAIT }
        val asks = p.tld in UrlFeaturizer.BAD_TLDS || (p.path + "?" + p.query).lowercase().let { t -> UrlFeaturizer.SENSITIVE.any { it in t } || words(t).any { it in BAIT } }
        if (LONG_NAMES.any { it != label && (it in label || it in prefix) }) return true
        return UrlFeaturizer.BRANDS.any { b ->
            when {
                b == label -> false                                   // the brand's own name under another ending: judged by the other signs
                b in INSIDE_WORDS -> (site + sub).any { it == b || glued(b, it) } || (asks && numbered(b, label))
                b !in EVERYDAY -> UrlFeaturizer.brandIn(b, label) || UrlFeaturizer.brandIn(b, prefix)
                // "apple.com.example.top" spells the real address out.
                "$b.com" == prefix || prefix.startsWith("$b.com.") || ".$b.com" in prefix -> true
                else -> (site + sub).any { glued(b, it) } || ((b in site || b in sub) && bait) || (asks && (alone(b, site, sub) || (b.length > 4 && numbered(b, label))))
            }
        }
    }

    private fun collapse(s: String) = s.replace(Regex("(.)\\1+"), "$1")

    /** True when [label] ("paypall", "netfllx", "coinbasse") is a misspelled brand rather than another word that is close to one. */
    fun misspelled(label: String): Boolean {
        if (label.length < 5 || label in NEAR_WORDS || label in UrlFeaturizer.BRANDS) return false
        if (LONG_NAMES.any { it.length >= 10 && UrlFeaturizer.lev(label, it) in 1..2 }) return true
        return UrlFeaturizer.BRANDS.any { b ->
            val d = if (b.length < 5) 3 else UrlFeaturizer.lev(label, b)
            when {
                d !in 1..2 -> false
                b in CROWDED -> collapse(label) == collapse(b)
                d == 1 -> true
                // Two letters off is only near when the word still starts like the brand ("canada" is not "lazada"), or when it
                // is the brand with letters that look alike ("arnazon", "vvells").
                else -> label.replace("rn", "m").replace("vv", "w") == b || (b !in EVERYDAY && b.length >= 6 && label.first() == b.first())
            }
        }
    }

    /** The misspelled brand beside a bait word: "arnazon" in "arnazon-billing", "paypall" in "paypall-login". Null when there is none. */
    fun misspelledPart(label: String): String? {
        val parts = words(label); if (parts.size < 2) return null
        return parts.firstOrNull { p -> p.length >= 6 && parts.any { it != p && (it in BAIT || it in GLUED_BAIT) } && misspelled(p) &&
            (p.replace("rn", "m").replace("vv", "w") in UrlFeaturizer.BRANDS || UrlFeaturizer.BRANDS.any { it.length >= 6 && UrlFeaturizer.lev(p, it) == 1 }) }
    }

    /** [sure]: the name can only be there to be taken for the other one. */
    class Copy(val why: String, val sure: Boolean)
    /** Letters that look alike on a phone screen. */
    private fun seen(s: String) = s.replace("rn", "m").replace("vv", "w").map { when (it) { 'i', '1', 'j' -> 'l'; '0' -> 'o'; '5' -> 's'; else -> it } }.joinToString("")
    private val PROXIES = setOf("mcas.ms", "cloudflare.net", "edgekey.net", "edgesuite.net", "akamaized.net", "akamaihd.net", "akadns.net", "akamai.net", "fastly.net", "fastlylb.net",
        "cloudfront.net", "trafficmanager.net", "azureedge.net", "azurefd.net", "translate.goog", "incapdns.net", "amazonaws.com", "googleusercontent.com")
    private val AGENCY = Regex("""(?:^|\.)([a-z0-9-]+\.gov(?:\.[a-z]{2})?)\.""")
    private val GLUED_END = Regex("""^(com|net|org|gov|co)-""")

    /**
     * An address that is written to be read as somebody else's: the full address of a known site in front of another one
     * ("amazon.co.uk.order-check.info"), or its name with letters that look the same ("arnazon.com"). Null when it is neither.
     * The caller has already let the real sites through.
     */
    fun copy(p: UrlFeaturizer.Parsed): Copy? {
        if (p.reg in PROXIES || p.tld == "edu") return null
        val label = p.reg.substringBefore('.')
        fun known(site: String) = site in BrandList.sites || site in UrlFeaturizer.KNOWN_GOOD && site !in UrlFeaturizer.SHARED_HOSTS
        if (p.sub.isNotEmpty()) {
            val l = p.sub.split('.')
            for (a in l.indices) for (b in a + 1 until minOf(l.size, a + 4)) l.subList(a, b + 1).joinToString(".").let { if (known(it)) return Copy(front(it, p.reg), true) }
            AGENCY.find(p.sub + ".")?.let { return Copy(front(it.groupValues[1], p.reg), true) }
            GLUED_END.find(p.reg)?.let { e -> val name = l.last() + "." + e.groupValues[1]; if (known(name)) return Copy(front(name, p.reg), true) }
        }
        val near = if (misspelled(label)) label else misspelledPart(label) ?: return null
        val brands = UrlFeaturizer.BRANDS + LONG_NAMES
        val same = brands.any { it.length >= 5 && it != near && (seen(it) == seen(near) || collapse(it) == collapse(near)) }
        return when {
            same -> Copy("The name looks like a well-known one but is spelled differently (${p.reg})", true)
            brands.any { it.length >= 6 && it !in EVERYDAY && UrlFeaturizer.lev(near, it) == 1 } -> Copy("The name is one letter away from a well-known one (${p.reg})", false)
            else -> null
        }
    }
    private fun front(shown: String, real: String) = "The address begins like $shown, but it opens $real"

    /** For a name whose letters were changed to look like others ([HostNames.plainLetters]): does it now read as a brand? */
    fun reads(plain: String): Boolean {
        val p = UrlFeaturizer.parse("http://$plain")
        return p.reg.substringBefore('.') in UrlFeaturizer.BRANDS || imitated(p)
    }
}
