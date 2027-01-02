package app.vigil.security.identity

import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import org.jsoup.Jsoup
import java.net.InetAddress
import java.net.Proxy
import java.util.concurrent.TimeUnit

internal object AppNotice {
    const val TLIFE = "com.tmobile.tuesdays"
    const val TMOBILE = "https://www.t-mobile.com/privacy-center/education/do-not-sell.html"
    const val TM_NOTICE = "https://www.t-mobile.com/privacy-center/privacy-notices/t-mobile-privacy-notice"
    private val sale = Regex("""\b(sell|selling|sold|sells|sale|sales|venta|vender|vendemos|venden)\b""")
    private val sharing = Regex("""\b(shar(?:e|ed|es|ing)|disclos(?:e|es|ed|ure)|provid(?:e|es|ed) to|targeted advertising|cross.context behavioral)\b""")
    private val data = Regex("""\b(information|data|details|identifiers?|activity|location|email|preferences|phone number|personal|advertisers?|third parties|datos personales|información personal)\b""")
    private val denial = Regex("""\b(?:(?:we|company|us|our [a-z]+) (?:do not|does not|never|will not|don't|won't|doesn't|have not) (?:ever )?(?:sell|share|disclose)|(?:no|nunca|jamás) (?:vendemos|compartimos|se venden))\b""")
    private val practice = Regex("""\b(?:we|company|us|our [a-z]+) (?:may |can |sometimes |also |do |have |will )?(?:sell|sold|share|disclose|selling|sharing)\b""")
    private val controls = Regex("""\b(opt[ -]?out|do not sell|do not share|privacy choices|privacy settings|withdraw consent|limit the data)\b""")
    private val defaults = Regex("""\b(by default|default setting|enabled by default|automatically enrolled|opted in automatically|automatically opted in|por defecto|de forma predeterminada|por omisión)\b""")
    data class Finding(val tag: String, val wording: String)
    fun review(text: String): List<Finding> {
        val findings = mutableListOf<Finding>()
        var previous = ""
        for (part in text.take(240000).split(Regex("""(?<=[.!?])\s+|[\r\n]+"""))) {
            val quote = part.trim().replace(Regex("""\s+""")," ")
            if (quote.isEmpty()) continue
            if (AdNotice.defaultContext(previous,quote) && previous.endsWith("."))
                findings += Finding("Default mentioned · verify scope","$previous $quote")
            previous = quote
            val line = quote.lowercase().replace('’','\'').replace(Regex("[“”\"]"),"")
            val sells = sale.containsMatchIn(line)
            val shares = sharing.containsMatchIn(line)
            val privacy = data.containsMatchIn(line)
            val choice = controls.containsMatchIn(line)
            val denied = denial.containsMatchIn(line)
            val disclosed = practice.containsMatchIn(line)
            val adRisk = AdNotice.classify(line)
            val tag = when {
                defaults.containsMatchIn(line) && (privacy || choice || shares || sells) -> "Default mentioned · verify scope"
                denied && (disclosed || (shares && sells) || " except " in line || " unless " in line || " but " in line) -> "Mixed terms or exceptions"
                denied -> "Denial in this passage"
                adRisk >= AdNotice.Risk.DEFAULT_ADS -> "Default mentioned · verify scope"
                adRisk == AdNotice.Risk.SALE_CHOICE -> "Privacy control"
                adRisk == AdNotice.Risk.SALE -> "Possible sale or sharing"
                adRisk == AdNotice.Risk.SHARING || adRisk == AdNotice.Risk.AD_SHARING -> "Sharing or disclosure"
                adRisk == AdNotice.Risk.ADS -> "Advertising terms"
                disclosed && sells && privacy -> "Possible sale or sharing"
                disclosed && shares && privacy -> "Sharing or disclosure"
                choice -> "Privacy control"
                sells && privacy -> "Sale terms · check context"
                shares && privacy -> "Sharing terms · check context"
                else -> continue
            }
            val excerpt = if (quote.length <= 640) quote else {
                val hit = listOfNotNull(sale.find(line),sharing.find(line),controls.find(line),defaults.find(line)).minOfOrNull { it.range.first } ?: 0
                val start = (hit - 180).coerceIn(0,quote.length-640)
                (if (start > 0) "…" else "") + quote.substring(start,start+640) + "…"
            }
            findings += Finding(tag,excerpt)
        }
        return findings.distinct().sortedBy { when(it.tag) {
            "Possible sale or sharing","Default mentioned · verify scope","Mixed terms or exceptions" -> 0
            "Sharing or disclosure","Denial in this passage","Privacy control" -> 1
            else -> 2
        } }.map { AdNotice.classify(it.wording) to it }.sortedByDescending { it.first }.map { it.second }
    }

    fun play(packageName: String): String {
        require(packageName.matches(Regex("""[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+""")))
        return "https://play.google.com/store/apps/details?id=$packageName&hl=en"
    }

    fun policyLink(html: String): String? {
        val page = Jsoup.parse(html)
        val anchor = page.select("a[aria-label][href]").firstOrNull {
            it.attr("aria-label").startsWith("Privacy Policy ",true) &&
                it.text().contains("Privacy Policy",true)
        } ?: return null
        // Some official listings still use old HTTP links. Try only their HTTPS equivalent.
        val raw = anchor.attr("href")
        val url = if (raw.startsWith("http://",true) && raw.substring(7).substringAfter('/',"").isNotBlank())
            "https://" + raw.substring(7) else raw
        return runCatching { checked(url).toString() }.getOrNull()
    }

    private fun checked(input: String): HttpUrl {
        val url = input.toHttpUrl()
        require(url.isHttps && url.port == 443 && url.username.isEmpty() && url.password.isEmpty() &&
            url.host.contains('.') && url.host.none { it == ':' } && url.host.last().isLetter() &&
            url.host.substringAfterLast('.') !in setOf("local","lan","internal","localhost","home","onion"))
        return url
    }

    // Filter the actual addresses used by the connection. No cookies, credentials or cross-site redirects.
    internal fun publicAddress(address: InetAddress): Boolean {
        if (address.isSiteLocalAddress || address.isLoopbackAddress || address.isLinkLocalAddress ||
            address.isAnyLocalAddress || address.isMulticastAddress) return false
        val a = address.address.map { it.toInt() and 255 }
        if (a.size == 16) return a[0] in 32..63 && !(a[0] == 32 && a[1] in 1..2)
        return a[0] in 1..223 && !(a[0]==100 && a[1] in 64..127) &&
            !(a[0]==198 && a[1] in 18..19) && !(a[0]==192 && a[1]==0)
    }

    private val client by lazy {
        OkHttpClient.Builder().proxy(Proxy.NO_PROXY).dns(object : Dns {
            override fun lookup(hostname: String) = Dns.SYSTEM.lookup(hostname).filter(::publicAddress)
        }).followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
            .callTimeout(15,TimeUnit.SECONDS).build()
    }

    private fun fetch(input: String, allowed: () -> Boolean): String {
        var url = checked(input)
        repeat(3) {
            check(!PrivacyActivity.paused.value && allowed())
            val request = Request.Builder().url(url).header("Accept-Language","en").build()
            PrivacyActivity.note(if (url.host=="play.google.com") PrivacyActivity.Use.STORE else PrivacyActivity.Use.NOTICE,url.host)
            app.vigil.security.traffic.TrafficWatch.request(request.url.host, "App privacy notice")
            client.newCall(request).execute().use { response ->
                if (response.isRedirect) {
                    val to = requireNotNull(url.resolve(requireNotNull(response.header("Location"))))
                    require(to.host == url.host)
                    url = checked(to.toString())
                } else {
                    require(response.isSuccessful)
                    val body = requireNotNull(response.body)
                    require(body.contentType()?.type == "text")
                    val source = body.source()
                    require(!source.request(4_000_001L))
                    return source.readString(body.contentType()?.charset() ?: Charsets.UTF_8)
                }
            }
        }
        error("Notice moved")
    }
    fun knownPolicy(packageName: String) = when {
        packageName == TLIFE -> TM_NOTICE
        AdSignals.googleAccount(packageName) -> "https://policies.google.com/privacy?hl=en"
        else -> null
    }
    fun find(packageName: String, allowed: () -> Boolean = { true }) = knownPolicy(packageName) ?: policyLink(fetch(play(packageName), allowed))
    fun read(url: String): List<Finding> = inspect(url).first
    fun inspect(url: String, allowed: () -> Boolean = { true }): Pair<List<Finding>,String?> {
        val page = Jsoup.parse(fetch(url, allowed))
        val choice = AdNotice.choice(page, url)
        page.select("script,style,nav,footer,header,form,noscript").remove()
        val body = page.selectFirst("main,article,[role=main]") ?: page.body()
        val text = body.wholeText().replace(Regex("""[ \t]+""")," ")
        require(text.count(Char::isLetter) >= 100)
        return review(text) to choice
    }
}
