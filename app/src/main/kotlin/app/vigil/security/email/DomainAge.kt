package app.vigil.security.email

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import android.os.Looper
import app.vigil.security.BuildConfig
import app.vigil.security.autofill.PublicSuffixes
import app.vigil.security.core.Prefs
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.license.Licensing
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.SiteFacts
import app.vigil.security.ml.UrlFeaturizer
import app.vigil.security.ml.UrlRedirects
import kotlinx.serialization.json.*
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** Check unfamiliar registrable domains only, never an inbox address, a URL or message text.
 * Results are optional context. Unknown and missing records never count against a sender.
 */
object DomainAge {
    private val hostName = Regex("""(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}""")
    private val reserved = setOf("onion", "arpa", "localhost", "local", "internal", "test", "example", "invalid")
    private val pool = ThreadPoolExecutor(0, 2, 30L, TimeUnit.SECONDS, SynchronousQueue())
    internal fun enabled() = app.vigil.security.edition.Edition.FULL && Prefs.senderLookup && Licensing.has(Licensing.Feature.AI_CHECK)

    internal fun domains(hosts: Sequence<String>, suffixes: PublicSuffixes): List<String> =
        hosts.take(24).mapNotNull { raw ->
            val h = raw.lowercase(Locale.ROOT)
            val tld = h.substringAfterLast('.')
            if (h.length !in 4..253 || !hostName.matches(h) || tld in reserved || !suffixes.hasTopLevel(tld) ||
                UrlFeaturizer.sharedHost(h) || h in UrlFeaturizer.SHORTENERS ||
                UrlFeaturizer.hostReputationTier(h) != UrlFeaturizer.ReputationTier.UNKNOWN) return@mapNotNull null
            // If the simple host parser and public-suffix list disagree, do not disclose a tenant label.
            suffixes.registrable(h)?.takeIf { it == UrlFeaturizer.registeredDomain(h) }
        }.distinct().take(5).toList()

    internal fun hosts(text: String, addresses: List<String> = emptyList(), anchors: List<Pair<String,String>> = emptyList()) = sequence {
        for (addr in addresses) if (addr.count { it == '@' } == 1) yield(addr.substringAfter('@'))
        val urls = anchors.asSequence().map { it.first } + ScamAnalyzer.extractUrls(text).asSequence()
        for (url in urls.take(16)) {
            val parsed = UrlRedirects.expand(url)
            for (target in parsed.addresses.take(3)) target.host?.let { yield(it) }
        }
    }

    /** A slow registry can finish in the background. Never stall a warning or queue a backlog. */
    internal fun before(ctx: Context, hosts: Sequence<String>): Map<String, SiteFacts.Registration> = runCatching {
        if (Looper.myLooper() == Looper.getMainLooper() || !enabled()) return emptyMap()
        val names = domains(hosts, UrlFeaturizer.suffixes() ?: return emptyMap())
        val pending = names.filter { SiteFacts.registration(it) == null }
        if (pending.isNotEmpty()) {
            val app = ctx.applicationContext
            runCatching {
                pool.submit {
                    if (enabled()) {
                        val facts = runCatching { fetch(app, pending) }.getOrDefault(emptyMap())
                        if (enabled()) for (name in pending) {
                            // A timeout or malformed response cannot erase evidence found in another check.
                            val result = facts[name]
                            if (result != null || SiteFacts.registration(name) == null)
                                SiteFacts.setRegistration(name, result ?: SiteFacts.Registration(null, null))
                        }
                    }
                }.get(1400, TimeUnit.MILLISECONDS)
            }
        }
        names.associateWith { SiteFacts.registration(it) ?: SiteFacts.Registration(null, null) }
    }.getOrDefault(emptyMap())

    fun days(ctx: Context, domain: String): Int? = before(ctx, sequenceOf(domain))[domain]?.days

    internal fun decode(input: String, requested: List<String>): Map<String, SiteFacts.Registration> {
        val response = Json.parseToJsonElement(input).jsonObject
        val ages = response["ages"]?.jsonObject ?: return emptyMap()
        val community = response["community"] as? JsonObject
        val reports = (response["reported"] as? JsonArray)?.takeIf { list ->
            list.all { it is JsonPrimitive && it.isString && hostName.matches(it.content) }
        }?.map { it.jsonPrimitive.content }
        return requested.filter { it in ages }.associateWith { name ->
            val days = (ages[name] as? JsonPrimitive)?.intOrNull?.takeIf { it in 0..100_000 }
            // The server returns a sparse map. A missing map is different from an empty one.
            val count = when {
                community == null -> null
                name !in community -> 0
                else -> (community[name] as? JsonPrimitive)?.intOrNull?.takeIf { it >= 0 }
            }
            SiteFacts.Registration(days, reports?.contains(name), community = count ?: 0, communityChecked = count != null)
        }
    }

    /** Refresh public registration and complaint data without visiting a link or sending any other fields. */
    internal fun refresh(ctx: Context, requested: List<String>): Map<String, SiteFacts.Registration> {
        if (!enabled() || Looper.myLooper() == Looper.getMainLooper()) return emptyMap()
        val names = domains(requested.asSequence(), UrlFeaturizer.suffixes() ?: return emptyMap())
        if (names.isEmpty()) return emptyMap()
        val records = fetch(ctx, names)
        if (!enabled()) return emptyMap()
        records.forEach { (name, record) ->
            if (record.days != null || record.reported != null || record.community > 0)
                SiteFacts.setRegistration(name, record)
        }
        return records
    }

    private fun fetch(ctx: Context, domains: List<String>): Map<String, SiteFacts.Registration> {
        val body = buildJsonObject {
            put("domains", buildJsonArray { domains.forEach { add(JsonPrimitive(it)) } })
            put("context", true)
        }
        app.vigil.security.identity.PrivacyActivity.note(app.vigil.security.identity.PrivacyActivity.Use.AGE,
            java.net.URI(EnterpriseClient.baseUrl()).host.orEmpty())
        val c = (URL(EnterpriseClient.baseUrl() + "/api/assistant/domain-age").openObservedConnection("Domain age") as HttpURLConnection).apply {
            requestMethod = "POST"
            instanceFollowRedirects = false
            connectTimeout = 2000
            readTimeout = 7000
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("User-Agent", "ShieldLark/" + BuildConfig.VERSION_NAME)
            EnterpriseClient.authHeaders(ctx).forEach { (k, v) -> setRequestProperty(k, v) }
        }
        return try {
            c.outputStream.use { it.write(body.toString().toByteArray()) }
            if (c.responseCode != 200) return emptyMap()
            decode(c.inputStream.bufferedReader().use { it.readText() }, domains)
        } finally { c.disconnect() }
    }
}
