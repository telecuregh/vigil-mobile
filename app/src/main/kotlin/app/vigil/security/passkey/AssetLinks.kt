package app.vigil.security.passkey

import app.vigil.security.traffic.openObservedConnection

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URI
import javax.net.ssl.HttpsURLConnection

/**
 * The signing certificates of the app that asked, as upper-case SHA-256 hex without colons.
 * [allRequired] is true for an app signed by several signers at once: then every one of them must be listed.
 */
class AppSigners(val fingerprints: Set<String>, val allRequired: Boolean)

/**
 * Digital Asset Links: how a website says which Android apps may use its sign-in credentials.
 *
 * Android does not check that an app asking for a passkey for "example.com" has anything to do with example.com; it
 * leaves that to the passkey provider. Without this check any app could ask for, or overwrite, a passkey that belongs
 * to another company's site. The site publishes the answer at https://<site>/.well-known/assetlinks.json.
 */
object AssetLinks {
    const val RELATION = "delegate_permission/common.get_login_creds"

    /** Google's limit on "include" statements in one statement-list tree. */
    const val MAX_INCLUDES = 10

    /** What one statement list says: whether it names the app, and which other lists it points to. */
    class Document(val linked: Boolean, val includes: List<String>)

    fun url(rpId: String): String = "https://$rpId/.well-known/assetlinks.json"

    fun fingerprint(sha256: ByteArray): String {
        val hex = "0123456789ABCDEF"
        return buildString(sha256.size * 2) { for (b in sha256) { append(hex[(b.toInt() ushr 4) and 0xF]); append(hex[b.toInt() and 0xF]) } }
    }

    /** Statement lists write fingerprints as "14:6D:E9:..."; compare without the colons and without regard to case. */
    private fun normalize(fingerprint: String): String = fingerprint.filter { it != ':' && !it.isWhitespace() }.uppercase()

    /** @throws IllegalArgumentException when [json] is not a statement list (a JSON array) */
    fun read(json: String, packageName: String, signers: AppSigners): Document {
        val list = try { Json.parseToJsonElement(json) } catch (e: Exception) { throw IllegalArgumentException("not JSON") }
        if (list !is JsonArray) throw IllegalArgumentException("not a statement list")
        var linked = false
        val includes = ArrayList<String>()
        for (entry in list) {
            val o = entry as? JsonObject ?: continue
            (o["include"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.let { includes += it }
            val relations = (o["relation"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content } ?: continue
            if (RELATION !in relations) continue
            val target = o["target"] as? JsonObject ?: continue
            if ((target["namespace"] as? JsonPrimitive)?.content != "android_app") continue
            if ((target["package_name"] as? JsonPrimitive)?.content != packageName) continue
            val listed = (target["sha256_cert_fingerprints"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content?.let(::normalize) }?.toSet() ?: continue
            if (signers.fingerprints.isEmpty()) continue
            val match = if (signers.allRequired) listed.containsAll(signers.fingerprints) else signers.fingerprints.any { it in listed }
            if (match) linked = true
        }
        return Document(linked, includes)
    }

    /** An included list must be fetched over HTTPS from a named host, like the first one. */
    fun includeAllowed(url: String): Boolean {
        val uri = try { URI(url) } catch (_: Exception) { return false }
        if (!uri.scheme.equals("https", ignoreCase = true) || uri.rawUserInfo != null) return false
        val host = uri.host?.lowercase() ?: return false
        return host.contains('.') && PasskeyOrigins.isValidRpId(host)
    }
}

/** The result of asking a web server for one statement list. */
sealed interface AssetLinkFetch {
    class Ok(val body: String) : AssetLinkFetch
    /** The server answered, but not with a usable list: not found, a redirect, the wrong content type, or too large. */
    data object Unusable : AssetLinkFetch
    /** No answer could be had right now: no connection, a timeout or a server error. */
    data object Unreachable : AssetLinkFetch
}

/** Decides whether a site's statement lists name the calling app. [fetch] does the network part and is replaceable in tests. */
class AssetLinkChecker(private val fetch: (String) -> AssetLinkFetch, private val now: () -> Long = System::currentTimeMillis) {
    enum class Outcome { LINKED, NOT_LINKED, UNREACHABLE }

    fun check(rpId: String, packageName: String, signers: AppSigners, budgetMs: Long = 12_000L): Outcome {
        val deadline = now() + budgetMs
        val queue = ArrayDeque(listOf(AssetLinks.url(rpId)))
        val seen = HashSet<String>()
        var unreachable = false
        var root = true
        // The first list plus at most MAX_INCLUDES included ones.
        while (queue.isNotEmpty() && seen.size <= AssetLinks.MAX_INCLUDES) {
            val url = queue.removeFirst()
            if (!seen.add(url)) continue
            if (now() > deadline) { unreachable = true; break }
            when (val result = fetch(url)) {
                is AssetLinkFetch.Ok -> {
                    val doc = try { AssetLinks.read(result.body, packageName, signers) } catch (_: IllegalArgumentException) { null }
                    if (doc != null) {
                        if (doc.linked) return Outcome.LINKED
                        doc.includes.filter(AssetLinks::includeAllowed).forEach { queue.addLast(it) }
                    } else if (root) return Outcome.NOT_LINKED
                }
                AssetLinkFetch.Unusable -> if (root) return Outcome.NOT_LINKED
                AssetLinkFetch.Unreachable -> if (root) return Outcome.UNREACHABLE else unreachable = true
            }
            root = false
        }
        return if (unreachable) Outcome.UNREACHABLE else Outcome.NOT_LINKED
    }
}

/**
 * Fetches a statement list the way Google's documentation says a verifier must: HTTPS, status 200, content type
 * application/json, and no redirects. The request carries nothing about the person: no cookies, no identifiers, and
 * it goes only to the site the app itself is signing in to.
 */
object AssetLinkHttp {
    private const val MAX_BYTES = 512 * 1024
    private const val TIMEOUT_MS = 5_000

    fun fetch(url: String): AssetLinkFetch {
        val conn = try { URI(url).toURL().openObservedConnection("App and website association") as? HttpsURLConnection } catch (_: Exception) { null } ?: return AssetLinkFetch.Unusable
        return try {
            conn.instanceFollowRedirects = false
            conn.connectTimeout = TIMEOUT_MS
            conn.readTimeout = TIMEOUT_MS
            conn.useCaches = false
            conn.requestMethod = "GET"
            conn.setRequestProperty("Accept", "application/json")
            val code = conn.responseCode
            when {
                code == 408 || code == 429 || code >= 500 -> AssetLinkFetch.Unreachable
                code != 200 -> AssetLinkFetch.Unusable
                !conn.contentType.orEmpty().trim().lowercase().startsWith("application/json") -> AssetLinkFetch.Unusable
                else -> {
                    val out = ByteArrayOutputStream()
                    conn.inputStream.use { input ->
                        val buf = ByteArray(8192)
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            out.write(buf, 0, n)
                            if (out.size() > MAX_BYTES) return AssetLinkFetch.Unusable
                        }
                    }
                    AssetLinkFetch.Ok(String(out.toByteArray(), Charsets.UTF_8))
                }
            }
        } catch (_: IOException) {
            AssetLinkFetch.Unreachable
        } catch (_: RuntimeException) {
            // Malformed responses surface as assorted runtime exceptions on some devices; none of them is a "yes".
            AssetLinkFetch.Unreachable
        } finally {
            conn.disconnect()
        }
    }
}

/**
 * Remembers which app-and-site pairs passed the check, so a sign-in does not need a round trip every time and still
 * works when the site's file cannot be reached for a moment. Only a "yes" is ever remembered, never for long, and a
 * later "no" from the site removes it at once.
 */
object AssetLinkMemo {
    const val FRESH_MS = 24L * 60 * 60 * 1000          // within a day: trusted without asking again
    const val OFFLINE_MS = 7L * 24 * 60 * 60 * 1000    // within a week: accepted only when the site cannot be reached
    const val MAX_ENTRIES = 200

    /** A one-way key, so the stored list does not spell out which sites the person has passkeys for. */
    fun key(rpId: String, packageName: String, signers: AppSigners): String {
        val text = rpId + "\n" + packageName + "\n" + signers.fingerprints.sorted().joinToString(",") + "\n" + signers.allRequired
        return AssetLinks.fingerprint(sha256(text.toByteArray(Charsets.UTF_8)))
    }

    fun isFresh(verifiedAt: Long?, now: Long): Boolean = verifiedAt != null && now - verifiedAt in 0 until FRESH_MS

    fun usableOffline(verifiedAt: Long?, now: Long): Boolean = verifiedAt != null && now - verifiedAt in 0 until OFFLINE_MS

    fun decode(text: String): Map<String, Long> {
        val root = try { Json.parseToJsonElement(text) as? JsonObject } catch (_: Exception) { null } ?: return emptyMap()
        return root.mapNotNull { (k, v) -> (v as? JsonPrimitive)?.longOrNull?.let { k to it } }.toMap()
    }

    fun encode(entries: Map<String, Long>): String = buildJsonObject { entries.forEach { (k, v) -> put(k, v) } }.toString()

    /** [entries] with [key] marked as verified at [now], keeping only the most recent [MAX_ENTRIES] that still matter. */
    fun remember(entries: Map<String, Long>, key: String, now: Long): Map<String, Long> =
        (entries + (key to now)).filterValues { usableOffline(it, now) }.entries.sortedByDescending { it.value }.take(MAX_ENTRIES).associate { it.key to it.value }
}
