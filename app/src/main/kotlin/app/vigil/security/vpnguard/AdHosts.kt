package app.vigil.security.vpnguard

/**
 * Ad and tracker sites, from the public AdAway blocklist (assets/dns/adaway_hosts.txt, credit and date in
 * assets/dns/adaway_CREDIT.txt). To update it, replace the file and the date, version and SHA-256 in the credit file.
 *
 * The list names exact hosts, and it is used that way: "ads.example.com" on it says nothing about "example.com".
 */
class AdHosts private constructor(private val hosts: Set<String>) {
    val size: Int get() = hosts.size
    operator fun contains(host: String): Boolean = host in hosts

    companion object {
        const val ASSET = "dns/adaway_hosts.txt"
        const val CREDIT_ASSET = "dns/adaway_CREDIT.txt"

        /** Reads a hosts file ("127.0.0.1 ads.example.com # note"), leaving out everything under [NEVER_BLOCK]. */
        fun parse(lines: Sequence<String>): AdHosts {
            val keep = DomainTrie().apply { NEVER_BLOCK.forEach { insert(it) } }
            val out = HashSet<String>(9000)
            for (line in lines) {
                val parts = line.substringBefore('#').trim().split(' ', '\t').filter { it.isNotEmpty() }
                if (parts.size < 2 || parts[0] !in SINKS) continue
                for (n in parts.drop(1)) {
                    val host = n.lowercase().trimEnd('.')
                    if ('.' in host && host.any { it in 'a'..'z' } && !keep.contains(host)) out += host
                }
            }
            return AdHosts(out)
        }

        /** The value of a "Name: value" line in the credit file. */
        fun credit(text: String, field: String): String? =
            text.lineSequence().firstOrNull { it.startsWith("$field: ") }?.substringAfter(": ")?.trim()

        private val SINKS = setOf("127.0.0.1", "0.0.0.0", "::1", "::")

        /**
         * Services that ad lists sometimes name but that people need: blocking them stops payments and sign-ins,
         * notifications, or help chat. Each entry covers its subdomains. This applies only to the ad list; it never
         * protects a site from the phishing or threat lists, or from the person's own block list.
         */
        val NEVER_BLOCK: List<String> = listOf(
            // Fraud and bot checks used by banks, shops and sign-in pages
            "threatmetrix.com", "online-metrix.net", "iovation.com", "iesnare.com", "siftscience.com", "sift.co", "sift.com",
            "forter.com", "riskified.com", "datadome.co", "perimeterx.net", "px-cloud.net", "px-cdn.net", "px-client.net",
            "kaptcha.com", "kount.com", "arkoselabs.com", "funcaptcha.com", "hcaptcha.com", "recaptcha.net", "securedtouch.com",
            "we-stats.com", "areyouahuman.com", "fpjs.io", "fingerprint.com", "stats.paypal.com", "braintreegateway.com",
            // Push notifications
            "push.samsung.com", "push.apple.com", "push.hicloud.com", "dbankcloud.cn", "urbanairship.com", "airship.com", "onesignal.com",
            "braze.com", "braze.eu", "appboy.com", "pushwoosh.com", "jpush.cn", "jpush.io", "jiguang.cn", "getui.net", "getui.com", "gepush.com",
            "igexin.com", "cleverpush.com", "pushcrew.com", "pushengage.com", "growthpush.com", "wonderpush.com", "push.io",
            "push.io.edgekey.net", "xtify.com", "upush.co", "accengage.com", "accengage.net", "moengage.com", "clevertap.com", "wzrkt.com",
            "netmera.com", "leanplum.com", "swrve.com", "kumulos.com", "batch.com", "otherlevels.com", "marketingcloudapis.com",
            "customer.io", "iterable.com", "g5e.com",
            // Help desks and support chat
            "zdassets.com", "zendesk.com", "zopim.com", "intercom.io", "intercomcdn.com", "liveperson.net", "lpsnmedia.net",
            "salesforceliveagent.com", "gladly.com", "subiz.com", "snapabug.appspot.com", "freshchat.com", "helpshift.com",
            // Sign-in and embedded social features, and cookie-choice windows that block the page until answered
            "connect.facebook.net", "rpxnow.com", "onetrust.com", "cookiepro.com", "cookielaw.org", "cookieyes.com",
            "trustarc.com", "truste.com", "uniconsent.com",
        )
    }
}

/** The order in which rules decide about one lookup. Kept apart from storage so the order itself can be tested. */
enum class BlockReason(val label: String) {
    PARENTAL("Parental controls"),
    PERSON("On your block list"),
    THREAT_LIST("Malicious: on ShieldLark's signed threat list"),
    PHISHING("Malicious: on a live phishing list"),
    ADS("Ad or tracker"),
}

object DnsRules {
    /** True if [host] or a site above it is in [sites] ("example.com" covers "www.example.com", not "notexample.com"). */
    fun covered(sites: Set<String>, host: String): Boolean {
        if (sites.isEmpty()) return false
        var h = host
        while (true) {
            if (h in sites) return true
            val dot = h.indexOf('.')
            if (dot < 0) return false
            h = h.substring(dot + 1)
        }
    }

    /**
     * Parental filtering comes first, so the allow list can't be used to get around it. Then the person's own rules, allow
     * before block. Vigil's lists come last, malicious sites before ads.
     */
    fun decide(
        parental: () -> Boolean,
        allowed: () -> Boolean,
        blocked: () -> Boolean,
        threat: () -> Boolean,
        phishing: () -> Boolean,
        ad: () -> Boolean,
        malicious: Boolean,
        ads: Boolean,
    ): BlockReason? = when {
        parental() -> BlockReason.PARENTAL
        allowed() -> null
        blocked() -> BlockReason.PERSON
        malicious && threat() -> BlockReason.THREAT_LIST
        malicious && phishing() -> BlockReason.PHISHING
        ads && ad() -> BlockReason.ADS
        else -> null
    }
}
