package app.vigil.security.callerid

import android.content.Context
import app.vigil.security.BuildConfig
import app.vigil.security.core.Prefs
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
) {
    val isSpam get() = spamLevel == "spam"
    val isSuspicious get() = spamLevel == "suspicious"
    fun headline(): String = when {
        verified -> "Verified business: ${name ?: number}"
        name != null && isSpam -> "$name — reported as spam"
        name != null -> name
        isSpam -> "Likely spam"
        isSuspicious -> "Possibly spam"
        else -> localHint?.let { "Unknown · $it" } ?: "Unknown caller"
    }
    /** Offline hint for numbers nobody has reported yet: place and line type, e.g. "Atlanta, GA · Mobile". */
    val localHint: String? get() = CallerId.localHint(number)
    fun detail(): String = buildList {
        if (verified) add("Verified by Vigil" + (businessCategory?.let { " · $it" } ?: ""))
        else if (nameSource == "community") add("Name suggested by Vigil users")
        else if (nameSource == "carrier") add("Name from the phone network (caller ID)")
        else if (nameSource == "contacts") add("Saved in your contacts")
        else if (nameSource == "directory") add("Name from public business listings")
        if (fccComplaints > 0) add("$fccComplaints FCC robocall complaint${if (fccComplaints == 1) "" else "s"}")
        if (!verified && name == null) localHint?.let { add(it) }
        if (spamReports > 0) add("$spamReports spam report${if (spamReports == 1) "" else "s"}" + (category?.let { " ($it)" } ?: ""))
    }.joinToString(" · ")
}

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

    fun localContact(ctx: Context, raw: String): CallerInfo? {
        val name = contactName(ctx, raw) ?: return null
        return CallerInfo(norm(raw).ifBlank { raw }, name, "contacts", false, null, "unknown", 0, null)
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
        val c = (java.net.URL(url).openConnection() as HttpsURLConnection).apply {
            requestMethod = "POST"; connectTimeout = timeoutMs; readTimeout = timeoutMs; doOutput = true
            setRequestProperty("Content-Type", "application/json"); setRequestProperty("User-Agent", "Vigil/${BuildConfig.VERSION_NAME}")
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
            name = if (claimedVerified && !okVerified) null else o["name"]?.jsonPrimitive?.contentOrNull,
            nameSource = if (claimedVerified && !okVerified) null else o["nameSource"]?.jsonPrimitive?.contentOrNull,
            verified = okVerified,
            businessCategory = biz?.get("category")?.takeIf { it !is JsonNull }?.jsonPrimitive?.contentOrNull,
            spamLevel = spam?.get("level")?.jsonPrimitive?.contentOrNull ?: "unknown",
            spamReports = spam?.get("reports")?.jsonPrimitive?.intOrNull ?: 0,
            category = spam?.get("category")?.jsonPrimitive?.contentOrNull,
            fccComplaints = spam?.get("fcc")?.jsonPrimitive?.intOrNull ?: 0,
        )
    }

    /** Looks up several numbers in one request. Cached for 6 hours; returns what it could (empty on any network failure). */
    /** True when the phone has a working internet connection (Android has checked it), so a lookup can't stall. */
    fun online(ctx: Context): Boolean = runCatching {
        val cm = ctx.getSystemService(android.net.ConnectivityManager::class.java)
        cm.getNetworkCapabilities(cm.activeNetwork)?.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
    }.getOrDefault(false)

    /** [fast] is for a ringing phone: Android gives call screening only a few seconds, so with no working internet the
     *  lookup is skipped and the on-phone verdict is used, and otherwise it gives up after about 3 seconds. */
    fun lookupBlocking(ctx: Context, numbers: List<String>, fast: Boolean = false): Map<String, CallerInfo> {
        val wanted = numbers.map { norm(it) }.filter { it.length >= 7 }.distinct()
        val out = HashMap<String, CallerInfo>()
        val missing = ArrayList<String>()
        val now = System.currentTimeMillis()
        for (n in wanted) {
            if (contactName(ctx, n) != null) continue   // a saved contact is never sent to the server
            val hit = cache[n]; if (hit != null && now - hit.first < TTL_MS) out[n] = hit.second else missing += n
        }
        // Caller name lookups are a paid service (the carrier databases charge per lookup); Free uses your contacts and on-phone rules.
        if (missing.isNotEmpty() && Licensing.has(Licensing.Feature.CALLER_ID) && (!fast || online(ctx))) runCatching {
            val r = call("/api/callerid/lookup", buildJsonObject { put("numbers", JsonArray(missing.take(20).map { JsonPrimitive(it) })) }, ctx, if (fast) 1500 else 4000)
            for (e in r["results"]?.jsonArray.orEmpty()) { val info = parse(e.jsonObject); if (info.number in missing) { cache[info.number] = now to info; out[info.number] = info } }
        }
        // Your own contacts win for the name (read on this phone only, never uploaded). Spam warnings still show.
        for (n in wanted) {
            val cname = contactName(ctx, n) ?: continue
            val base = out[n] ?: CallerInfo(n, null, null, false, null, "unknown", 0, null)
            if (!base.verified) out[n] = base.copy(name = cname, nameSource = "contacts")
        }
        return out
    }

    /** Name of this number in the phone's own contacts (needs Contacts permission). Never leaves the phone. */
    fun contactName(ctx: Context, number: String): String? {
        if (androidx.core.content.ContextCompat.checkSelfPermission(ctx, android.Manifest.permission.READ_CONTACTS) != android.content.pm.PackageManager.PERMISSION_GRANTED) return null
        val uri = android.net.Uri.withAppendedPath(android.provider.ContactsContract.PhoneLookup.CONTENT_FILTER_URI, android.net.Uri.encode(number))
        return runCatching {
            ctx.contentResolver.query(uri, arrayOf(android.provider.ContactsContract.PhoneLookup.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0)?.takeIf { it.isNotBlank() } else null
            }
        }.getOrNull()
    }

    fun lookupBlocking(ctx: Context, number: String, fast: Boolean = false): CallerInfo? = lookupBlocking(ctx, listOf(number), fast)[norm(number)]

    suspend fun lookup(ctx: Context, number: String): Result<CallerInfo> = withContext(Dispatchers.IO) {
        runCatching {
            localContact(ctx, number)?.let { return@runCatching it }
            require(norm(number).isNotBlank()) { "Enter a valid phone number including country code." }
            check(Licensing.has(Licensing.Feature.CALLER_ID)) { "Online caller identification requires an active eligible subscription." }
            check(online(ctx)) { "No validated internet connection." }
            cache.remove(norm(number))
            lookupBlocking(ctx, number) ?: throw IllegalStateException("Could not reach the Vigil server. Check your connection.")
        }
    }

    /** verdict = "spam" | "safe". A name is only accepted together with "safe" (people name numbers they actually know). */
    suspend fun report(ctx: Context, number: String, verdict: String, name: String? = null, category: String? = null): Result<CallerInfo> = withContext(Dispatchers.IO) {
        runCatching {
            if (!Licensing.has(Licensing.Feature.CALLER_ID)) throw IllegalStateException("Sharing reports with other Vigil users is part of Vigil Premium.")
            val n = norm(number)
            val r = call("/api/callerid/report", buildJsonObject {
                put("number", n); put("verdict", verdict)
                name?.takeIf { it.isNotBlank() }?.let { put("name", it.trim()) }; category?.let { put("category", it) }
            }, ctx)
            cache.remove(n)
            if (r["number"] != null) parse(r) else lookupBlocking(ctx, n) ?: throw IllegalStateException("Saved — thanks.")
        }
    }
}
