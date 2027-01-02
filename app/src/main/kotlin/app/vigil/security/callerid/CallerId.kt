package app.vigil.security.callerid

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import app.vigil.security.BuildConfig
import app.vigil.security.screening.NumberIntel
import app.vigil.security.screening.NumberVerdict
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.license.Licensing
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.HttpsURLConnection

/** What the community and the verified-business directory know about one phone number. */
data class CallerInfo(
    val number: String,
    val name: String?,
    /** "verified" (vetted business), "community" (named by several users) or null. */
    val nameSource: String?,
    val verified: Boolean,
    val businessCategory: String?,
    /** "spam", "suspicious" or "unknown" ("safe" for verified businesses). */
    val spamLevel: String,
    val spamReports: Int,
    val category: String?,
    /** Complaints filed with the FCC about this number as an unwanted/robocall caller. */
    val fccComplaints: Int = 0,
    val autoRejectEligible: Boolean = false,
) {
    val isSpam get() = spamLevel == "spam"
    val isSuspicious get() = spamLevel == "suspicious"
    fun headline() = name ?: when {
        isSpam -> "Likely spam"
        isSuspicious -> "Possible spam"
        else -> "Unknown caller"
    }

    fun sourceLabel(): String? = when {
        verified -> "Verified listing"
        nameSource == "contacts" -> "Saved contact"
        nameSource == "carrier" -> "Carrier name"
        nameSource == "directory" -> "Business listing"
        nameSource == "community" -> "Community name"
        else -> null
    }

    fun reportSummary(): String = buildList {
        if (fccComplaints > 0) add("$fccComplaints historical FCC unwanted-call complaint${if (fccComplaints == 1) "" else "s"}")
        if (spamReports > 0) add("$spamReports spam report${if (spamReports == 1) "" else "s"}" + (category?.let { " ($it)" } ?: ""))
    }.joinToString(" · ")

    fun detail(): String = listOfNotNull(businessCategory, reportSummary()).filter { it.isNotBlank() }.joinToString(" · ")

}

/** Keep the on-device verdict separate so directory failures and names cannot erase risk. */
internal data class NumberReview(val info: CallerInfo, val local: NumberVerdict, val hint: String?)

/**
 * Crowd-sourced caller ID. Only the number being looked up is sent — never contacts, never call history.
 * The Vigil server answers from user reports + its verified-business directory + the scam database.
 */
object CallerId {
    private val json = Json { ignoreUnknownKeys = true }
    private val cache = ConcurrentHashMap<String, Pair<Long, CallerInfo>>()
    private const val TTL_MS = 6 * 3_600_000L

    fun norm(raw: String?, region: String = java.util.Locale.getDefault().country): String = runCatching {
        val util = com.google.i18n.phonenumbers.PhoneNumberUtil.getInstance()
        val parsed = util.parse(raw.orEmpty(), region.uppercase(java.util.Locale.ROOT))
        if (!util.isValidNumber(parsed)) "" else util.format(parsed, com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberFormat.E164)
    }.getOrDefault("")

    // Use the SIM/network region for numbers delivered by Android, even if the UI language is different.
    internal fun canonical(raw: String): String = norm(NumberIntel.normalize(raw)).ifBlank { norm(raw) }

    fun localContact(ctx: Context, raw: String): CallerInfo? {
        val name = contactName(ctx, raw) ?: return null
        return CallerNames.resolve(canonical(raw).ifBlank { raw }, name, null, null, false)
    }

    /** No network, including when opening recent calls or answering Ask Vigil. */
    fun known(ctx: Context, raw: String): CallerInfo? {
        localContact(ctx, raw)?.let { return it }
        if (!Licensing.has(Licensing.Feature.CALLER_ID)) return null
        val number = canonical(raw)
        return cache[number]?.takeIf { System.currentTimeMillis() - it.first in 0 until TTL_MS }?.second
    }

    internal fun review(ctx: Context, input: String): NumberReview? {
        if (input.any { !it.isDigit() && it !in "+ ()-.\t" } || input.count { it == '+' } > 1 ||
            ('+' in input && !input.trimStart().startsWith('+'))) return null
        val n = canonical(input).takeIf { it.isNotEmpty() } ?: return null
        val local = NumberIntel.assessCall(ctx, n)
        val info = known(ctx, n) ?: CallerInfo(n, null, null, false, null, "unknown", 0, null)
        return NumberReview(info, local, localHint(n))
    }

    /** Region and line type from the number itself (libphonenumber metadata bundled in the app; nothing is sent anywhere). */
    fun localHint(number: String): String? = runCatching {
        val u = com.google.i18n.phonenumbers.PhoneNumberUtil.getInstance()
        val p = u.parse(norm(number), "US")
        if (!u.isValidNumber(p)) return@runCatching null
        val place = com.google.i18n.phonenumbers.geocoding.PhoneNumberOfflineGeocoder.getInstance()
            .getDescriptionForNumber(p, java.util.Locale.US).takeIf { it.isNotBlank() }
        val type = when (u.getNumberType(p)) {
            com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberType.MOBILE -> "Mobile"
            com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberType.FIXED_LINE -> "Landline"
            com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberType.FIXED_LINE_OR_MOBILE -> "Mobile or landline"
            com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberType.VOIP -> "Internet (VoIP) line"
            com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberType.TOLL_FREE -> "Toll-free"
            com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberType.PREMIUM_RATE -> "Premium-rate"
            else -> null
        }
        listOfNotNull(place, type).joinToString(" · ").ifBlank { null }
    }.getOrNull()

    /** The area a number was registered in (e.g. "Atlanta, GA"), from the number itself. Never the caller's live location. */
    fun registeredArea(number: String): String? = runCatching {
        val u = com.google.i18n.phonenumbers.PhoneNumberUtil.getInstance()
        val p = u.parse(norm(number), "US")
        com.google.i18n.phonenumbers.geocoding.PhoneNumberOfflineGeocoder.getInstance().getDescriptionForNumber(p, java.util.Locale.US).takeIf { it.isNotBlank() }
    }.getOrNull()

    private fun call(path: String, body: JsonObject, ctx: Context?, timeoutMs: Int = 4000): JsonObject =
        try { callRaw(path, body, ctx, timeoutMs) } catch (e: java.io.IOException) { throw if (e is EnterpriseClient.Offline) e else EnterpriseClient.Offline(e) }

    private fun callRaw(path: String, body: JsonObject, ctx: Context?, timeoutMs: Int): JsonObject {
        val url = EnterpriseClient.baseUrl() + path
        require(url.startsWith("https://")) { "server URL must use https://" }
        val c = (java.net.URL(url).openObservedConnection("Caller ID") as HttpsURLConnection).apply {
            requestMethod = "POST"; connectTimeout = timeoutMs; readTimeout = timeoutMs; doOutput = true
            setRequestProperty("Content-Type", "application/json"); setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}")
            if (ctx != null) EnterpriseClient.authHeaders(ctx).forEach { (k, v) -> setRequestProperty(k, v) }
            if (path == "/api/callerid/report" && ctx != null) app.vigil.security.integrity.PlayIntegrity.headers(ctx).forEach { (k, v) -> setRequestProperty(k, v) }
        }
        c.outputStream.use { it.write(body.toString().toByteArray()) }
        val text = (if (c.responseCode < 400) c.inputStream else c.errorStream)?.use { it.readBytes().toString(Charsets.UTF_8) } ?: "{}"
        val obj = runCatching { json.parseToJsonElement(text).jsonObject }.getOrElse { buildJsonObject { } }
        if (c.responseCode >= 400) throw IllegalStateException(obj["error"]?.jsonPrimitive?.contentOrNull ?: "HTTP ${c.responseCode}")
        return obj
    }

    /** A "verified business" claim is only believed if the server's signature checks out against the key built into this app. */
    private fun verifiedStatementOk(number: String, name: String?, biz: JsonObject): Boolean {
        val keyHex = BuildConfig.LICENSE_PUBKEY_HEX
        if (keyHex.isBlank()) return false
        val sig = biz["sig"]?.jsonPrimitive?.contentOrNull ?: return false
        val issued = biz["issuedAt"]?.jsonPrimitive?.longOrNull ?: return false
        val cat = biz["category"]?.takeIf { it !is JsonNull }?.jsonPrimitive?.contentOrNull.orEmpty()
        return runCatching {
            val msg = "vigil-callerid-v1|$number|${name.orEmpty()}|$cat|$issued".toByteArray()
            val signer = org.bouncycastle.crypto.signers.Ed25519Signer()
            signer.init(false, org.bouncycastle.crypto.params.Ed25519PublicKeyParameters(keyHex.trim().chunked(2).map { it.toInt(16).toByte() }.toByteArray(), 0))
            signer.update(msg, 0, msg.size)
            signer.verifySignature(android.util.Base64.decode(sig, android.util.Base64.DEFAULT))
        }.getOrDefault(false)
    }

    private fun parse(o: JsonObject): CallerInfo {
        val spam = o["spam"]?.jsonObject
        val number = o["number"]!!.jsonPrimitive.content
        val biz = o["business"]?.takeIf { it is JsonObject }?.jsonObject
        val claimedVerified = o["verified"]?.jsonPrimitive?.booleanOrNull == true && biz != null
        val okVerified = claimedVerified && verifiedStatementOk(number, o["name"]?.jsonPrimitive?.contentOrNull, biz!!)
        return CallerInfo(
            number = number,
            name = if (claimedVerified && !okVerified) null else CallerNames.clean(o["name"]?.jsonPrimitive?.contentOrNull),
            nameSource = if (claimedVerified && !okVerified) null else o["nameSource"]?.jsonPrimitive?.contentOrNull,
            verified = okVerified,
            businessCategory = biz?.get("category")?.takeIf { it !is JsonNull }?.jsonPrimitive?.contentOrNull,
            spamLevel = spam?.get("level")?.jsonPrimitive?.contentOrNull ?: "unknown",
            spamReports = spam?.get("reports")?.jsonPrimitive?.intOrNull ?: 0,
            category = spam?.get("category")?.jsonPrimitive?.contentOrNull,
            fccComplaints = spam?.get("fccHistorical")?.jsonPrimitive?.intOrNull ?: spam?.get("fcc")?.jsonPrimitive?.intOrNull ?: 0,
            autoRejectEligible = spam?.get("autoRejectEligible")?.jsonPrimitive?.booleanOrNull == true,
        )
    }

    /** True when the phone has a working internet connection (Android has checked it), so a lookup can't stall. */
    fun online(ctx: Context): Boolean = runCatching {
        val cm = ctx.getSystemService(android.net.ConnectivityManager::class.java)
        cm.getNetworkCapabilities(cm.activeNetwork)?.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
    }.getOrDefault(false)

    /** Single-number lookup. Never call the directory for a saved number, even if its contact lacks a name. */
    internal fun lookupBlocking(ctx: Context, number: String, fast: Boolean = false): CallerInfo? {
        val n = canonical(number)
        localContact(ctx, number)?.let { return it }
        if (n.isBlank() || !Licensing.has(Licensing.Feature.CALLER_ID)) return null
        if (NumberIntel.inContacts(ctx, n) || (n != number && NumberIntel.inContacts(ctx, number))) {
            return CallerInfo(n, null, "contacts", false, null, "unknown", 0, null)
        }
        val now = System.currentTimeMillis()
        if (fast) {
            cache[n]?.takeIf { now - it.first in 0 until TTL_MS }?.let { return it.second }
            if (!online(ctx)) return null
        }
        val response = call("/api/callerid/lookup", buildJsonObject {
            put("numbers", JsonArray(listOf(JsonPrimitive(n))))
        }, ctx, if (fast) 3000 else 4000)
        val info = response["results"]?.jsonArray?.firstOrNull { it.jsonObject["number"]?.jsonPrimitive?.contentOrNull == n }
            ?.let { parse(it.jsonObject) } ?: return null
        if (cache.size >= 256) cache.clear()
        if (info.name != null || info.isSpam || info.isSuspicious) cache[n] = now to info else cache.remove(n)
        return info
    }

    /** Query formatted and international forms. A number-only display label isn't a person's name. */
    fun contactName(ctx: Context, number: String): String? {
        if (number.isBlank() || androidx.core.content.ContextCompat.checkSelfPermission(ctx, android.Manifest.permission.READ_CONTACTS) != android.content.pm.PackageManager.PERMISSION_GRANTED) return null
        val normalized = NumberIntel.normalize(number)
        for (value in listOf(normalized, number).distinct().filter { it.isNotBlank() }) {
            val uri = android.net.Uri.withAppendedPath(android.provider.ContactsContract.PhoneLookup.CONTENT_FILTER_URI, android.net.Uri.encode(value))
            runCatching {
                val columns = arrayOf(android.provider.ContactsContract.PhoneLookup.DISPLAY_NAME, android.provider.ContactsContract.PhoneLookup.NUMBER)
                ctx.contentResolver.query(uri, columns, null, null, null)?.use { c ->
                    while (c.moveToNext()) {
                        // Some Android providers return suffix matches from another country.
                        if (NumberIntel.normalize(c.getString(1)) != normalized) continue
                        CallerNames.clean(c.getString(0), true)?.let { return it }
                    }
                }
            }
        }
        return null
    }

    suspend fun lookup(ctx: Context, number: String): Result<CallerInfo> = withContext(Dispatchers.IO) {
        runCatching {
            localContact(ctx, number)?.let { return@runCatching it }
            require(canonical(number).isNotBlank()) { "Check the number and country code." }
            check(Licensing.has(Licensing.Feature.CALLER_ID)) { "Online caller identification requires an active eligible subscription." }
            if (!online(ctx)) return@runCatching known(ctx, number) ?: error("Offline. Try again when connected.")
            runCatching { lookupBlocking(ctx, number) }.getOrNull() ?: error("Lookup unavailable. Try again.")
        }
    }

    /** verdict = "spam" | "safe". A name is only accepted together with "safe" (people name numbers they actually know). */
    suspend fun report(ctx: Context, number: String, verdict: String, name: String? = null, category: String? = null): Result<CallerInfo> = withContext(Dispatchers.IO) {
        runCatching {
            if (!Licensing.has(Licensing.Feature.CALLER_ID)) throw IllegalStateException("Sharing reports with other ShieldLark users is part of ShieldLark Premium.")
            val n = canonical(number)
            require(n.isNotBlank()) { "Check the number and country code." }
            val r = call("/api/callerid/report", buildJsonObject {
                put("number", n); put("verdict", verdict)
                name?.takeIf { it.isNotBlank() }?.let { put("name", it.trim()) }; category?.let { put("category", it) }
            }, ctx)
            cache.remove(n)
            if (r["number"] != null) parse(r) else lookupBlocking(ctx, n) ?: throw IllegalStateException("Saved — thanks.")
        }
    }
}
