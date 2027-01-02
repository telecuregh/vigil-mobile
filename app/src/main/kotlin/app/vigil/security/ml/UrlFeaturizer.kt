package app.vigil.security.ml

import java.net.URI
import java.util.Locale
import kotlin.math.abs
import kotlin.math.ln
import kotlin.math.min

/** MIRROR of ml/features.py::url_features (the first [N_DENSE_URL] values of [features]). Keep in sync. */
object UrlFeaturizer {
    val BRANDS = listOf("paypal", "apple", "icloud", "google", "gmail", "microsoft", "outlook", "office365", "amazon", "netflix",
        "facebook", "instagram", "whatsapp", "telegram", "twitter", "linkedin", "chase", "wellsfargo", "bankofamerica",
        "citibank", "hsbc", "barclays", "lloyds", "natwest", "santander", "revolut", "wise", "venmo", "cashapp", "zelle",
        "coinbase", "binance", "kraken", "metamask", "ledger", "trezor", "blockchain", "dhl", "fedex", "ups", "usps",
        "royalmail", "auspost", "canadapost", "dropbox", "docusign", "adobe", "steam", "roblox", "epicgames", "spotify",
        "ebay", "aliexpress", "shopee", "lazada", "mercadolibre", "flipkart", "jumia", "mpesa", "gcash", "paytm",
        "phonepe", "airtel", "vodafone", "verizon", "att", "tmobile", "irs", "hmrc", "gov", "medicare", "ssa",
        "walmart", "costco", "target", "bestbuy", "uber", "doordash", "airbnb", "booking", "tiktok", "snapchat", "discord",
        "yahoo", "aol", "protonmail", "onedrive", "sharepoint", "okta", "zoom", "slack", "nab", "anz", "westpac",
        "commbank", "bbva", "bnp", "deutschebank", "ing", "rabobank", "nordea", "swedbank", "sberbank", "icici", "hdfc", "sbi",
        // US toll systems: fake "unpaid toll" texts are among the most common scams.
        "ezpass", "sunpass", "fastrak", "txtag", "peachpass", "tollbyplate")

    // -------------------------------------------------------------------------------------
    // TIERED SENDER REPUTATION
    // -------------------------------------------------------------------------------------
    // TRUSTED: Major platforms whose security teams actively monitor abuse.
    //          Only structural evidence (SPF/DKIM fail, homoglyph, reply-to mismatch) can flag.
    // KNOWN:   Legitimate but smaller services. Moderate scrutiny.
    // Everything else is UNKNOWN: full scrutiny.
    // -------------------------------------------------------------------------------------

    enum class ReputationTier { TRUSTED, KNOWN, UNKNOWN }

    /** Tier 1 -- TRUSTED. Over 300 domains. Keyword patterns alone never flag these. */
    val TRUSTED_DOMAINS: Set<String> = setOf(
        // ---- Google (20+) ----
        "google.com", "google.co.uk", "google.ca", "google.com.au", "google.de", "google.fr",
        "google.co.jp", "google.co.in", "google.com.br", "google.es", "google.it", "google.nl",
        "google.pl", "google.com.mx", "google.co.kr", "google.com.ar", "google.com.sg",
        "google.co.id", "google.com.tw", "google.co.th", "google.com.ng", "google.co.za",
        "googleapis.com", "googleusercontent.com", "gstatic.com", "gmail.com",
        "youtube.com", "youtu.be", "firebase.google.com", "firebaseio.com",
        "meet.google.com", "cloud.google.com", "play.google.com",
        // ---- Microsoft (20+) ----
        "microsoft.com", "live.com", "outlook.com", "office.com", "office365.com",
        "microsoftonline.com", "sharepoint.com", "onedrive.com", "azure.com",
        "visualstudio.com", "windows.com", "xbox.com", "bing.com", "msn.com",
        "teams.microsoft.com", "login.microsoftonline.com", "graph.microsoft.com",
        "dev.azure.com", "azurewebsites.net", "blob.core.windows.net",
        // ---- Apple ----
        "apple.com", "icloud.com", "itunes.apple.com", "apps.apple.com",
        "developer.apple.com", "support.apple.com",
        // ---- Amazon / AWS (20+) ----
        "amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.co.jp",
        "amazon.in", "amazon.ca", "amazon.com.au", "amazon.es", "amazon.it",
        "amazon.com.mx", "amazon.com.br", "amazon.sg", "amazon.nl", "amazon.pl",
        "amazonaws.com", "aws.amazon.com", "cloudfront.net",
        "primevideo.com", "aboutamazon.com", "whole foods market.com",
        // ---- Meta / Facebook ----
        "facebook.com", "fb.com", "instagram.com", "whatsapp.com", "whatsapp.net",
        "messenger.com", "meta.com", "threads.net", "facebookmail.com",
        "fbcdn.net", "cdninstagram.com",
        // ---- Social / Professional ----
        "linkedin.com", "twitter.com", "x.com", "tiktok.com", "snapchat.com",
        "pinterest.com", "pinterest.co.uk", "reddit.com", "tumblr.com",
        "mastodon.social", "bsky.social",
        // ---- Major Search / Portal ----
        "yahoo.com", "duckduckgo.com", "baidu.com", "yandex.com", "yandex.ru",
        // ---- Messaging / Communication ----
        "telegram.org", "t.me", "signal.org", "discord.com", "discord.gg",
        "slack.com", "zoom.us", "zoom.com", "skype.com", "webex.com",
        // ---- Streaming / Media (20+) ----
        "netflix.com", "spotify.com", "hulu.com", "disneyplus.com", "disney.com",
        "hbomax.com", "max.com", "twitch.tv", "soundcloud.com", "pandora.com",
        "deezer.com", "crunchyroll.com", "peacocktv.com", "paramountplus.com",
        "appletv.apple.com", "music.apple.com", "audible.com",
        // ---- E-commerce (20+) ----
        "ebay.com", "ebay.co.uk", "ebay.de", "ebay.fr", "ebay.com.au",
        "etsy.com", "shopify.com", "aliexpress.com", "alibaba.com",
        "walmart.com", "target.com", "bestbuy.com", "costco.com",
        "homedepot.com", "lowes.com", "wayfair.com", "ikea.com", "zappos.com",
        "macys.com", "nordstrom.com", "sephora.com", "nike.com", "adidas.com",
        "wish.com", "overstock.com", "newegg.com",
        "shopee.com", "lazada.com", "mercadolibre.com", "flipkart.com",
        "jumia.com", "tokopedia.com", "bukalapak.com",
        // ---- Finance / Banking (40+) ----
        "paypal.com", "chase.com", "wellsfargo.com", "bankofamerica.com",
        "citi.com", "citibank.com", "capitalone.com", "americanexpress.com",
        "discover.com", "usbank.com", "pnc.com", "tdbank.com", "ally.com",
        "marcus.com", "synchrony.com", "citizensbank.com", "fifththird.com",
        "keybank.com", "regions.com", "bbt.com", "suntrust.com", "truist.com",
        "usaa.com", "navyfederal.org", "sofi.com",
        "hsbc.com", "hsbc.co.uk", "barclays.co.uk", "barclays.com",
        "lloydsbank.co.uk", "natwest.com", "santander.co.uk", "santander.com",
        "revolut.com", "wise.com", "monzo.com", "starlingbank.com", "n26.com",
        "coinbase.com", "binance.com", "robinhood.com", "fidelity.com",
        "schwab.com", "vanguard.com", "etrade.com", "tdameritrade.com",
        "interactivebrokers.com", "merrilledge.com",
        "venmo.com", "squareup.com", "square.com", "stripe.com", "plaid.com",
        "wise.com", "transferwise.com", "payoneer.com", "skrill.com",
        "bnpparibas.com", "deutschebank.com", "ing.com", "rabobank.nl",
        "nordea.com", "swedbank.se", "icicibank.com", "hdfcbank.com",
        "sbi.co.in", "axisbank.com", "kotak.com",
        "nab.com.au", "anz.com.au", "westpac.com.au", "commbank.com.au",
        "bbva.com", "bbva.es", "scotiabank.com", "rbc.com", "bmo.com",
        "standardchartered.com", "dbs.com.sg", "ocbc.com",
        // ---- Shipping / Delivery ----
        "dhl.com", "dhl.de", "fedex.com", "ups.com", "usps.com",
        "royalmail.com", "parcelforce.com", "dpd.co.uk", "hermes-europe.com",
        "auspost.com.au", "canadapost.ca", "correios.com.br",
        // ---- Government / Official ----
        "irs.gov", "ssa.gov", "usa.gov", "medicare.gov", "benefits.gov",
        "studentaid.gov", "treasury.gov", "state.gov",
        "gov.uk", "nhs.uk", "hmrc.gov.uk",
        "canada.ca", "gc.ca",
        "europa.eu",
        "service.gov.au",
        // ---- Email Providers ----
        "protonmail.com", "proton.me", "aol.com", "fastmail.com",
        "mail.com", "gmx.com", "zoho.com",
        // ---- Dev Tools / Cloud (30+) ----
        "github.com", "github.io", "githubusercontent.com",
        "gitlab.com", "bitbucket.org",
        "stackoverflow.com", "stackexchange.com",
        "npmjs.com", "pypi.org", "crates.io", "rubygems.org",
        "docker.com", "hub.docker.com",
        "vercel.com", "vercel.app", "netlify.com", "netlify.app",
        "heroku.com", "herokuapp.com",
        "digitalocean.com", "linode.com", "vultr.com", "render.com",
        "cloudflare.com", "akamai.com", "fastly.com", "cdn77.com",
        "sentry.io", "datadog.com", "newrelic.com", "pagerduty.com",
        "circleci.com", "travis-ci.com", "jenkins.io",
        "hashicorp.com", "terraform.io", "ansible.com",
        "elastic.co", "mongodb.com", "redis.io", "postgresql.org",
        // ---- Productivity / SaaS (20+) ----
        "notion.so", "notion.site", "trello.com", "asana.com", "monday.com",
        "atlassian.com", "atlassian.net", "jira.com",
        "airtable.com", "clickup.com", "basecamp.com", "todoist.com",
        "evernote.com", "miro.com", "lucid.app", "lucidchart.com",
        "hubspot.com", "salesforce.com", "zendesk.com", "freshdesk.com",
        "intercom.com", "mailchimp.com", "sendgrid.com", "twilio.com",
        "calendly.com", "typeform.com", "surveymonkey.com",
        // ---- Design / Creative ----
        "canva.com", "figma.com", "dribbble.com", "behance.net",
        "unsplash.com", "pexels.com", "shutterstock.com", "gettyimages.com",
        // ---- Education ----
        "coursera.org", "udemy.com", "edx.org", "khanacademy.org",
        "duolingo.com", "udacity.com", "pluralsight.com", "skillshare.com",
        // ---- News / Media (20+) ----
        "wikipedia.org", "wikimedia.org", "medium.com", "substack.com",
        "nytimes.com", "bbc.co.uk", "bbc.com", "cnn.com", "reuters.com",
        "apnews.com", "washingtonpost.com", "theguardian.com", "wsj.com",
        "bloomberg.com", "forbes.com", "ft.com", "economist.com",
        "techcrunch.com", "theverge.com", "wired.com", "arstechnica.com",
        // ---- Travel / Ride ----
        "booking.com", "airbnb.com", "uber.com", "lyft.com", "expedia.com",
        "tripadvisor.com", "kayak.com", "hotels.com", "vrbo.com",
        "skyscanner.com", "southwest.com", "united.com", "delta.com",
        "aa.com", "marriott.com", "hilton.com", "hyatt.com",
        // ---- Food / Delivery ----
        "doordash.com", "ubereats.com", "grubhub.com", "instacart.com",
        "postmates.com", "seamless.com", "deliveroo.com",
        // ---- Documents / Storage ----
        "dropbox.com", "box.com", "docusign.com", "adobe.com",
        "wetransfer.com", "mega.nz",
        // ---- Gaming (20+) ----
        "steampowered.com", "store.steampowered.com", "steamcommunity.com",
        "roblox.com", "epicgames.com", "ea.com", "blizzard.com",
        "battle.net", "playstation.com", "nintendo.com", "xbox.com",
        "ubisoft.com", "riot games.com", "leagueoflegends.com",
        "supercell.com", "mihoyo.com", "hoyoverse.com",
        // ---- Security / Identity ----
        "okta.com", "auth0.com", "1password.com", "bitwarden.com",
        "lastpass.com", "duo.com", "crowdstrike.com", "sentinelone.com",
        "norton.com", "mcafee.com", "malwarebytes.com", "kaspersky.com",
        // ---- AI ----
        "anthropic.com", "openai.com", "claude.ai", "chatgpt.com",
        "huggingface.co", "cohere.com", "midjourney.com",
        // ---- Telecom / ISP ----
        "verizon.com", "att.com", "t-mobile.com", "sprint.com",
        "comcast.com", "xfinity.com", "spectrum.com",
        "vodafone.com", "bt.com", "ee.co.uk", "three.co.uk",
        "telstra.com.au", "optus.com.au",
        "jio.com", "airtel.in",
        // ---- Health ----
        "webmd.com", "mayoclinic.org", "healthline.com", "clevelandclinic.org",
        // ---- Misc Popular ----
        "archive.org", "mozilla.org", "wordpress.com", "wordpress.org",
        "wix.com", "squarespace.com", "godaddy.com", "namecheap.com",
        "craigslist.org", "yelp.com", "indeed.com", "glassdoor.com",
        "zillow.com", "realtor.com", "redfin.com", "trulia.com",
        "weather.com", "accuweather.com",
        "grammarly.com", "canva.com", "loom.com",
    )

    /** Tier 2 -- KNOWN. Legitimate but not mega-platforms. Moderate scrutiny. */
    val KNOWN_DOMAINS: Set<String> = setOf(
        // Regional banks, smaller SaaS, niche services
        "yahoogroups.com", "regions.com", "huntington.com", "zionsbank.com", "firstrepublic.com",
        "bofa.com", "citizensbankonline.com",
        "gitlab.io", "pages.dev", "workers.dev", "fly.io", "railway.app",
        "supabase.com", "supabase.co", "planetscale.com", "neon.tech",
        "linear.app", "height.app", "shortcut.com",
        "loom.com", "pitch.com", "gamma.app",
        "zapier.com", "make.com", "ifttt.com", "n8n.io",
        "segment.com", "mixpanel.com", "amplitude.com", "heap.io",
        "braze.com", "iterable.com", "customer.io",
        "gusto.com", "rippling.com", "deel.com", "remote.com",
        "lever.co", "greenhouse.io", "ashbyhq.com", "workday.com",
        "bamboohr.com", "lattice.com", "15five.com",
        "gofundme.com", "kickstarter.com", "patreon.com",
        "eventbrite.com", "meetup.com",
        "nextdoor.com", "quora.com", "producthunt.com",
        "coda.io", "roamresearch.com", "obsidian.md",
        "protonvpn.com", "mullvad.net", "nordvpn.com", "expressvpn.com",
        "1password.eu",
        "canva.cn", "notion.com",
    )

    /** More widely used, legitimate services that were being flagged (messaging links, CDNs, ID, payments, e-signature). */
    private val EXTRA_TRUSTED: Set<String> = setOf(
        // Official US toll agencies (so the toll brands above never flag the real sites)
        "e-zpassny.com", "ezpassnj.com", "ezpassva.com", "ezpassmd.com", "ezpassde.com", "ezpassil.com", "e-zpassiag.com",
        "ezdrivema.com", "paturnpike.com", "sunpass.com", "bayareafastrak.org", "thetollroads.com", "txtag.org",
        "peachpass.com", "getipass.com", "ntta.org", "hctra.org", "ohioturnpike.org", "riverlink.com", "ezpassme.com",
        // Vigil's own sites
        "getonthejob.com", "tallova.app",
        // Brand-owned short links and mail/cloud domains (official, not third-party shorteners)
        "aka.ms", "msft.it", "1drv.ms", "cloud.microsoft", "microsoft365.com", "office.net", "microsoftstore.com", "windowsupdate.com",
        "amzn.to", "a.co", "amazon.com", "g.co", "goo.gle", "youtu.be", "apple.co", "fb.me", "lnkd.in", "paypal.me", "venmo.com", "intuit.com",
        "wa.me", "t.me", "telegram.org", "telegram.me", "signal.org", "signal.me", "id.me", "login.gov", "cash.app", "cash.me",
        "jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "bootstrapcdn.com", "gstatic.com", "googleapis.com", "googleusercontent.com",
        "docusign.net", "docusign.com", "hellosign.com", "adobesign.com", "zellepay.com", "plaid.com", "wise.com", "revolut.com",
        "zoom.us", "zoom.com", "webex.com", "gotomeeting.com", "calendly.com", "typeform.com", "forms.gle", "surveymonkey.com",
        "stripe.com", "stripe.network", "paypal.me", "square.site", "squareup.com", "shopify.com", "myshopify.com", "etsy.com",
        "intuit.com", "turbotax.com", "quickbooks.com", "mint.com", "creditkarma.com", "experian.com", "equifax.com", "transunion.com",
        "usps.com", "ups.com", "fedex.com", "dhl.com", "ontrac.com", "lasership.com", "fidelity.com", "schwab.com", "vanguard.com",
        "robinhood.com", "coinbase.com", "kraken.com", "binance.us", "gemini.com", "ssa.gov", "irs.gov", "usa.gov", "healthcare.gov",
        "medicare.gov", "va.gov", "uscis.gov", "dmv.org", "mychart.org", "epic.com", "kp.org", "mayoclinic.org", "nih.gov", "cdc.gov",
        "att.com", "verizon.com", "vzw.com", "t-mobile.com", "xfinity.com", "comcast.com", "spectrum.com", "cox.com",
    )

    /** Shared hosting / user-content platforms: anyone can publish a page on a subdomain, so a subdomain here is NOT trusted. */
    val SHARED_HOSTS: Set<String> = setOf(
        "github.io", "gitlab.io", "pages.dev", "workers.dev", "vercel.app", "netlify.app", "herokuapp.com", "fly.dev", "fly.io",
        "railway.app", "onrender.com", "web.app", "firebaseapp.com", "azurewebsites.net", "blob.core.windows.net", "amazonaws.com",
        "cloudfront.net", "wordpress.com", "blogspot.com", "weebly.com", "wixsite.com", "myshopify.com", "square.site", "glitch.me",
        "replit.app", "repl.co", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "000webhostapp.com", "sites.google.com",
        "githubusercontent.com", "s3.amazonaws.com", "storage.googleapis.com", "r2.dev", "supabase.co", "typedream.app", "carrd.co",
    )

    /** Combined for backward-compatible KNOWN_GOOD check. */
    val KNOWN_GOOD: Set<String> = TRUSTED_DOMAINS + KNOWN_DOMAINS + EXTRA_TRUSTED

    /** Include nested hosting services even when the provider's own domain is trusted. */
    private val sharedByLength = SHARED_HOSTS.sortedByDescending { it.length }
    internal fun hostingSuffix(host: String): String? = sharedByLength.firstOrNull { suffix ->
        val boundary = host.length - suffix.length - 1
        host == suffix || (boundary >= 0 && host[boundary] == '.' && host.endsWith(suffix))
    }
    fun sharedHost(host: String): Boolean = hostingSuffix(host) != null

    /** Keep tenants separate even while the public suffix list is loading. */
    fun linkSite(host: String): String = if (sharedHost(host)) host else siteOf(host)

    fun isAllowlisted(p: Parsed): Boolean = (p.reg in KNOWN_GOOD || p.reg in BrandList.sites) && !sharedHost(p.host)

    /** Whole-token match for short brand names ("att", "ups", "irs"), substring match for longer ones. */
    fun brandIn(brand: String, text: String): Boolean {
        if (brand.length > 4) return brand in text
        if (brand !in text) return false
        return text.split(Regex("[^a-z0-9]+")).any { it == brand }
    }

    private val LEET = mapOf('0' to "o", '1' to "li", '3' to "e", '4' to "a", '5' to "s", '7' to "t", '@' to "a", '$' to "s")
    /** Brand look-alike made by swapping letters for digits (paypa1, g00gle, amaz0n, faceb00k). */
    fun leetBrand(regLabel: String): Boolean {
        if (regLabel.length < 5 || regLabel.none { it.isDigit() } || regLabel.none { it.isLetter() }) return false
        var variants = listOf("")
        for (c in regLabel) {
            val subs = LEET[c]
            variants = if (subs == null) variants.map { it + c } else variants.flatMap { v -> subs.map { v + it } }
            if (variants.size > 64) return false
        }
        // A name already spelled with its own letters ("apple2.com") has nothing swapped.
        return variants.any { v -> BRANDS.any { it.length >= 5 && it !in regLabel && v.contains(it) } }
    }

    /**
     * A model score alone is not enough to call a link phishing: it must be backed by at least one concrete
     * structural indicator. Without that, the verdict is capped below the alert level (this is what stops
     * ordinary sites with /login or /account in the path, or short unusual domains, from being flagged).
     */
    fun corroborated(x: FloatArray, leet: Boolean, mixedScript: Boolean, privateIp: Boolean = false): Boolean {
        fun h(i: Int) = x[i] > 0f
        // Strong on their own: a raw public IP, '@' tricks, punycode, a brand used as decoration, a misspelt brand.
        // An "xn--" name is only how international names are written; whether it imitates another is judged by its letters ([mixedScript]).
        val strong = leet || mixedScript || (h(5) && !privateIp) || h(6) || x.getOrElse(BRAND_MISSPELLED) { x[23] } > 0f || x.getOrElse(BRAND_BORROWED) { x[13] } > 0f
        if (strong) return true
        // Weak alone (news articles name brands, GitHub links to .apk files, shops use new TLDs): need a second sign.
        val weakCount = listOf(12, 7, 14, 24).count { h(it) }
        if (weakCount >= 2) return true
        val weak = weakCount >= 1
        val pressure = x[15] >= 1f || x[3] >= 2f       // sensitive words, or a heavily hyphenated host
        if (weak && pressure) return true
        // Two hyphens and a sign-in page are ordinary (my-church-events.org/signin). The site's own name must also talk
        // about signing in or a locked account, e.g. secure-portal-login.com/login or appie-id-locked.com/unlock.
        if (x[3] >= 2f && x[15] >= 1f && x.getOrElse(HOST_PRESSURE) { 0f } > 0f) return true
        return x[15] >= 3f && x[3] >= 1f
    }

    /** Look up the reputation tier for a registered domain. */
    fun reputationTier(regDomain: String): ReputationTier = when {
        regDomain in TRUSTED_DOMAINS -> ReputationTier.TRUSTED
        regDomain in KNOWN_DOMAINS -> ReputationTier.KNOWN
        else -> ReputationTier.UNKNOWN
    }

    /**
     * Check if the host of a LINK (including subdomains) resolves to a known tier. A link really goes where it says, so the companies' own
     * sites ([BrandList.sites]) count here. They never count in [reputationTier], which senders use: anyone can write a bank's address there.
     */
    fun hostReputationTier(host: String): ReputationTier {
        if (sharedHost(host)) return ReputationTier.UNKNOWN
        val reg = registeredDomain(host)
        val directTier = reputationTier(reg).let { if (it == ReputationTier.UNKNOWN && reg in BrandList.sites) ReputationTier.KNOWN else it }
        if (directTier != ReputationTier.UNKNOWN) return directTier
        // Check if any KNOWN_GOOD domain is a suffix of this host
        for (good in TRUSTED_DOMAINS) {
            if (host.endsWith(".$good")) return ReputationTier.TRUSTED
        }
        for (good in KNOWN_DOMAINS) {
            if (host.endsWith(".$good")) return ReputationTier.KNOWN
        }
        return ReputationTier.UNKNOWN
    }

    // FIX: Removed ".info", ".tech", ".store" and ".site" from the bad TLD list. These are
    // legitimately used by many businesses and organizations. Keeping truly abused TLDs only.
    val BAD_TLDS = ("xyz top ru cn tk ml ga cf gq buzz club icu live vip work cam rest zip mov click link online shop " +
            "biz pw cc ws su monster quest sbs cfd bond lol fun space website").split(" ").toSet()
    val SENSITIVE = listOf("login", "signin", "sign-in", "verify", "verification", "secure", "security", "account", "update", "bank",
        "wallet", "password", "confirm", "billing", "invoice", "prize", "reward", "claim", "unlock", "suspend",
        "recover", "auth", "authenticate", "validate", "support", "helpdesk", "payment", "refund", "tax", "customs")
    val SHORTENERS = ("bit.ly tinyurl.com t.co goo.gl is.gd cutt.ly rb.gy shorturl.at tiny.cc ow.ly buff.ly rebrand.ly s.id " +
            "v.gd t.ly wa.me lnkd.in qrco.de short.io bit.do bl.ink soo.gd clck.ru vk.cc u.to x.gd urlz.fr adf.ly kutt.it me2.kr han.gl vo.la url.kr c11.kr zrr.kr reurl.cc lihi.cc pse.is tny.im qr.ae " +
            "snip.ly t2m.io surl.li dub.sh urlr.me n9.cl acortar.link abre.ai encurtador.com.br hyperurl.co goo.su 1url.com tiny.pl shorter.me tr.ee ity.im bitly.com ln.run shrtco.de").split(" ").toSet()
    val EXE = listOf(".apk", ".exe", ".scr", ".msi", ".bat", ".cmd", ".vbs", ".jar", ".dmg", ".pkg", ".hta")
    val NAMES = listOf("url_len", "host_len", "host_dots", "host_hyphens", "host_digits", "host_is_ip", "has_at",
        "odd_port", "subdomains", "path_len", "query_params", "punycode", "bad_tld", "brand_in_sub",
        "brand_in_path", "sensitive_kw", "is_https", "shortener", "host_entropy", "host_digit_ratio",
        "longest_label", "known_good", "tld_len", "typosquat", "exe_in_path", "pct_encoded")
    private val IPV4 = Regex("\\d{1,3}(\\.\\d{1,3}){3}")

    /** Words an ordinary site rarely puts between hyphens in its own name, but phishing sites do. */
    private val HOST_PRESSURE_WORDS = setOf("login", "signin", "logon", "verify", "verification", "validate", "authenticate", "auth", "secure",
        "account", "password", "confirm", "unlock", "locked", "suspend", "suspended", "restricted", "recover", "recovery", "restore",
        "update", "billing", "refund", "claim", "reward", "prize", "winner", "redelivery", "redeliver")
    /** Extra value after the [N_DENSE_URL] model inputs: 1 when the site's own name holds such a word. The model never reads it. */
    private const val HOST_PRESSURE = 26
    /** Second extra value: 1 when the address borrows a brand's name ([BrandNames.imitated]), not just its letters. */
    const val BRAND_BORROWED = 27
    /** Third: 1 when the site's own name is a misspelled brand ([BrandNames.misspelled]), not just another word close to one. */
    const val BRAND_MISSPELLED = 28

    const val N_HASH_URL = 1 shl 14
    const val N_DENSE_URL = 26
    private val SPLIT_LABEL = Regex("[-_]")
    private val SPLIT_PATH = Regex("[/._\\-=&?]")

    /** MIRROR of ml/features.py::url_tokens. */
    fun hashedTokens(raw: String): Set<String> {
        val p = parse(raw)
        val host = p.host; val path = p.path.lowercase(Locale.ROOT); val query = p.query.lowercase(Locale.ROOT)
        val feats = HashSet<String>()
        val labels = host.split(".").filter { it.isNotEmpty() }
        for (l in labels) for (part in l.split(SPLIT_LABEL)) if (part.isNotEmpty()) feats.add("t:$part")
        if (labels.isNotEmpty()) {
            feats.add("tld:" + labels.last())
            if (labels.size >= 2) feats.add("sld:" + labels[labels.size - 2])
            if (labels.size >= 3) feats.add("sub:" + labels[0])
        }
        val h = "^$host$"
        for (i in 0 until h.length - 2) feats.add("h3:" + h.substring(i, i + 3))
        for (i in 0 until h.length - 3) feats.add("h4:" + h.substring(i, i + 4))
        for (part in ("$path?$query").split(SPLIT_PATH)) if (part.length in 2..24 && !part.all { it.isDigit() }) feats.add("p:$part")
        return feats
    }

    /** MIRROR of ml/features.py::url_features_hashed: indices 0..25 standardised dense (filled by model), rest hashed tokens. */
    fun hashedFeatures(raw: String, model: LinearModel): Map<Int, Float> {
        val out = HashMap<Int, Float>()
        model.standardizedDense(features(raw), out)
        val toks = hashedTokens(raw)
        val v = (1.0 / kotlin.math.sqrt(maxOf(1, toks.size).toDouble())).toFloat()
        for (f in toks) {
            val idx = N_DENSE_URL + ((TextFeaturizer.fnv1a32(f).toLong() and 0xFFFFFFFFL) % (N_HASH_URL - N_DENSE_URL)).toInt()
            out[idx] = (out[idx] ?: 0f) + v
        }
        return out
    }

    data class Parsed(val scheme: String, val host: String, val port: Int, val path: String, val query: String, val reg: String, val sub: String, val tld: String, val labels: List<String>)

    fun entropy(s: String): Double {
        if (s.isEmpty()) return 0.0
        val counts = HashMap<Char, Int>(); for (c in s) counts[c] = (counts[c] ?: 0) + 1
        val n = s.length.toDouble()
        return -counts.values.sumOf { v -> (v / n) * (ln(v / n) / ln(2.0)) }
    }

    fun lev(a: String, b: String): Int {
        if (abs(a.length - b.length) > 2) return 3
        var prev = IntArray(b.length + 1) { it }
        for (i in 1..a.length) {
            val cur = IntArray(b.length + 1); cur[0] = i
            for (j in 1..b.length) cur[j] = min(min(prev[j] + 1, cur[j - 1] + 1), prev[j - 1] + if (a[i - 1] != b[j - 1]) 1 else 0)
            prev = cur
        }
        return prev[b.length]
    }

    /** The list of endings under which anyone can register a name ("co.uk", "go.ke", "github.io"). Set when the app starts. */
    @Volatile internal var suffixes: () -> app.vigil.security.autofill.PublicSuffixes? = { null }

    /**
     * The part of [host] that one owner has, for decisions about trust: "alice.github.io" and not "github.io". [registeredDomain] knows
     * only a few endings, and the link model was trained with it, so it stays as it is.
     */
    fun siteOf(host: String): String = runCatching { suffixes() }.getOrNull()?.let { it.registrable(host) ?: host } ?: registeredDomain(host)

    fun registeredDomain(host: String): String {
        val parts = host.split(".")
        if (parts.size < 2) return host
        val twoLevel = setOf("co", "com", "org", "net", "gov", "edu", "ac", "or", "ne")
        if (parts.size >= 3 && parts[parts.size - 2] in twoLevel && parts.last().length == 2) return parts.takeLast(3).joinToString(".")
        return parts.takeLast(2).joinToString(".")
    }

    /** Lenient parser mirroring urllib.parse.urlsplit semantics we rely on. */
    fun parse(raw: String): Parsed {
        var u = raw.trim()
        if (!u.contains("://")) u = "http://$u"
        val scheme = u.substringBefore("://").lowercase(Locale.ROOT)
        val rest = u.substringAfter("://")
        val authorityEnd = rest.indexOfFirst { it == '/' || it == '?' || it == '#' }.let { if (it < 0) rest.length else it }
        var authority = rest.substring(0, authorityEnd)
        val tail = rest.substring(authorityEnd)
        if (authority.contains('@')) authority = authority.substringAfterLast('@')
        var host = authority; var port = -1
        if (authority.startsWith("[")) { host = authority.substringBefore("]") + "]"; }
        else if (authority.contains(':')) {
            host = authority.substringBefore(':')
            port = authority.substringAfter(':').toIntOrNull() ?: 1 // mirror: unparsable port counts as odd
        }
        host = host.lowercase(Locale.ROOT).trimEnd('.')
        val path = tail.substringBefore('?').substringBefore('#')
        val query = if (tail.contains('?')) tail.substringAfter('?').substringBefore('#') else ""
        val labels = if (host.isEmpty()) emptyList() else host.split(".")
        val reg = registeredDomain(host)
        val sub = if (reg.isNotEmpty() && host.endsWith(reg)) host.dropLast(reg.length).trimEnd('.') else ""
        return Parsed(scheme, host, port, path, query, reg, sub, labels.lastOrNull() ?: "", labels)
    }

    fun features(raw: String): FloatArray {
        var u = raw.trim(); if (!u.contains("://")) u = "http://$u"
        val p = parse(u)
        val host = p.host
        val isIp = if (IPV4.matches(host) || host.contains(':')) 1f else 0f
        val lowpath = (p.path + "?" + p.query).lowercase(Locale.ROOT)
        val regLabel = p.reg.substringBefore('.')
        val brandInSub = if (BRANDS.any { brandIn(it, p.sub) } || BRANDS.any { it != regLabel && brandIn(it, regLabel) }) 1f else 0f
        val brandInPath = if (BRANDS.any { brandIn(it, lowpath) }) 1f else 0f
        val sens = SENSITIVE.count { it in lowpath || it in p.sub }.toFloat()
        var typo = 0f
        if (regLabel.length >= 5 && !isAllowlisted(p)) for (b in BRANDS) if (b.length >= 5 && lev(regLabel, b) in 1..2) { typo = 1f; break }
        val oddPort = if (p.port != -1 && p.port != 80 && p.port != 443) 1f else 0f
        val hostDigits = host.count { it.isDigit() }.toFloat()
        val authorityForAt = u.substringAfter("://").substringBefore('/')
        return floatArrayOf(
            u.length.toFloat(), host.length.toFloat(), host.count { it == '.' }.toFloat(), host.count { it == '-' }.toFloat(),
            hostDigits, isIp, if (authorityForAt.contains('@')) 1f else 0f,
            oddPort, maxOf(0, p.labels.size - 2).toFloat(), p.path.length.toFloat(), p.query.split("&").count { it.isNotEmpty() }.toFloat(),
            if (host.contains("xn--")) 1f else 0f, if (p.tld in BAD_TLDS) 1f else 0f, brandInSub, brandInPath, sens,
            if (p.scheme == "https") 1f else 0f, if (host in SHORTENERS) 1f else 0f, entropy(host).toFloat(),
            if (host.isNotEmpty()) hostDigits / host.length else 0f,
            (p.labels.maxOfOrNull { it.length } ?: 0).toFloat(), if (isAllowlisted(p)) 1f else 0f, p.tld.length.toFloat(), typo,
            if (EXE.any { lowpath.endsWith(it) || "$it?" in lowpath }) 1f else 0f, u.count { it == '%' }.toFloat(),
            if (regLabel.split('-').any { it in HOST_PRESSURE_WORDS }) 1f else 0f, if (BrandNames.imitated(p)) 1f else 0f,
            if (!isAllowlisted(p) && (BrandNames.misspelled(regLabel) || BrandNames.misspelledPart(regLabel) != null)) 1f else 0f
        )
    }
}
