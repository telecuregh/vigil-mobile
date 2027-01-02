package app.vigil.security.enterprise

import app.vigil.security.traffic.Outbound
import app.vigil.security.traffic.observedStatus

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import android.os.Build
import android.provider.Settings
import androidx.work.*
import app.vigil.security.BuildConfig
import app.vigil.security.antitheft.DeviceAdmin
import app.vigil.security.antitheft.LocationReporter
import app.vigil.security.core.*
import app.vigil.security.edition.Edition
import app.vigil.security.license.Licensing
import app.vigil.security.vault.VaultStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection

@Serializable
data class OrgPolicy(
    val sensitiveApps: List<String> = emptyList(), val blockedSenderHashes: List<String> = emptyList(), val blockedHostHashes: List<String> = emptyList(),
    val forceSettings: Map<String, Boolean> = emptyMap(), val allowUserDisable: Boolean = false, val minVersionCode: Int = 1,
    val telemetryIntervalMin: Int = 60, val shareIndicators: Boolean = true,
    val reportedSenderHashes: List<String> = emptyList(), val reportedHostHashes: List<String> = emptyList(),
    val reportsUntil: Long = 0L,
)

/**
 * Optional enterprise mode. What leaves the device, and only when enrolled:
 *   - per-sync COUNTS of events by kind × severity (no content, no numbers, no URLs)
 *   - protection status booleans, app + model version
 *   - if the org enables it: SHA-256 hashes of flagged sender numbers / hostnames (so the org can build a shared blocklist)
 * What comes back: policy (forced settings, sensitive apps, blocklists, min version) and commands (lock/wipe vault, force update, message).
 */
object EnterpriseClient {
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    val enrolled = MutableStateFlow(Prefs.orgToken.isNotBlank())
    val lastError = MutableStateFlow<String?>(null)
    /** True when [lastError] is a passing problem (offline, server busy) that the next try usually fixes. */
    val lastErrorTemporary = MutableStateFlow(false)
    /** When this phone last checked in with the console successfully (0 = not yet). */
    val lastOk = MutableStateFlow(0L)
    fun loadLastOk(ctx: Context) { if (lastOk.value == 0L) lastOk.value = syncPrefs(ctx).getLong("okAt", 0L) }
    val policy = MutableStateFlow(Prefs.orgPolicyJson.takeIf { it.isNotBlank() }?.let { runCatching { json.decodeFromString<OrgPolicy>(it) }.getOrNull() } ?: OrgPolicy())

    /** Every console call is blocking network I/O: run it on the IO dispatcher no matter which thread the caller is on. */
    private suspend fun <T> io(block: suspend () -> T): Result<T> = withContext(Dispatchers.IO) { runCatching { block() } }

    fun baseUrl() = Prefs.orgUrl.ifBlank { BuildConfig.ENTERPRISE_URL }.trimEnd('/')
    fun sha256(s: String) = MessageDigest.getInstance("SHA-256").digest(s.trim().lowercase().toByteArray()).joinToString("") { "%02x".format(it) }

    /** Stable per physical device: derived from the Android ID, which survives uninstall/reinstall (same signing key),
     *  so the server recognises a reinstall as the SAME device. Never random. */
    fun deviceUid(ctx: Context): String {
        val aid = Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ANDROID_ID).orEmpty()
        val uid = sha256("vigil-device-v1|$aid").take(32)
        if (Prefs.orgDeviceId != uid) Prefs.orgDeviceId = uid
        return uid
    }

    /** No internet, or Vigil's server can't be reached. Still an IOException, so code that treats "offline" specially keeps working. */
    class Offline(cause: Throwable) : java.io.IOException("No internet connection, or ShieldLark's server can't be reached. This needs the internet; ShieldLark's on-phone protection keeps working offline.", cause)

    /** [proveAs]: this phone's id, on every request that can return a device token or joins a family ([DeviceProof]). */
    private fun post(url: String, body: JsonObject, token: String? = null, licenseKey: String? = null, integrity: Context? = null, proveAs: String? = null): JsonObject =
        try { postRaw(url, body, token, licenseKey, integrity, proveAs, null) } catch (e: java.io.IOException) { throw if (e is Offline) e else Offline(e) }

    private fun postRaw(url: String, body: JsonObject, token: String?, licenseKey: String?, integrity: Context?, proveAs: String?, serverTime: Long?): JsonObject {
        require(url.startsWith("https://")) { "Console URL must use https://" }
        if (url.endsWith("/api/device/activate") || url.endsWith("/api/device/trial")) {
            check(integrity != null && IntegrityGuard.allowsPaid(integrity)) { "Install the official ShieldLark app to activate this plan." }
        }
        val proof = integrity?.let { app.vigil.security.integrity.PlayIntegrity.headers(it) } ?: emptyMap()
        val same = proveAs?.let { DeviceProof.headers("POST", java.net.URL(url).path, it, serverTime ?: System.currentTimeMillis(), DeviceProof::byThisPhone) } ?: emptyMap()
        // Location reporting is not present in the Play edition, including its traffic attribution.
        val locationReport = Edition.FULL && url.endsWith("/api/device/location")
        val c = (java.net.URL(url).openObservedConnection("Device service") as HttpsURLConnection).apply {
            if (url.endsWith("/api/scams/report") || locationReport) instanceFollowRedirects = false
            requestMethod = "POST"; connectTimeout = 15000; readTimeout = 20000; doOutput = true
            setRequestProperty("Content-Type", "application/json"); setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}")
            token?.let { setRequestProperty("Authorization", "Bearer $it") }
            licenseKey?.let { setRequestProperty("X-License-Key", it); Prefs.orgDeviceId.takeIf { h -> h.isNotBlank() }?.let { h -> setRequestProperty("X-Device-Hash", h) } }
            (proof + same).forEach { (k, v) -> setRequestProperty(k, v) }
        }
        c.outputStream.use { it.write(body.toString().toByteArray()) }
        if (locationReport) c.observedStatus(Outbound.LOCATION)
        // This phone's clock is off: once more, with the server's time.
        if (same.isNotEmpty() && serverTime == null) DeviceProof.retryAt(c.responseCode, c.getHeaderField(DeviceProof.SERVER_TIME))?.let { at ->
            c.disconnect()
            return postRaw(url, body, token, licenseKey, integrity, proveAs, at)
        }
        val text = (if (c.responseCode < 400) c.inputStream else c.errorStream)?.use { it.readBytes().toString(Charsets.UTF_8) } ?: "{}"
        val obj = runCatching { json.parseToJsonElement(text).jsonObject }.getOrElse { buildJsonObject { put("error", "bad response ${c.responseCode}") } }
        val err = obj["error"]?.jsonPrimitive?.contentOrNull ?: "HTTP ${c.responseCode}"
        if (c.responseCode == 402) throw PlanRequired(err)
        if (obj["off"]?.jsonPrimitive?.booleanOrNull == true) { app.vigil.security.core.ServiceFlags.setVigilVpn(false); throw VpnServiceOff(err) }
        if (obj["capped"]?.jsonPrimitive?.booleanOrNull == true) { parseUsage(obj["usage"] as? JsonObject)?.let { vpnUsage.value = it }; throw VpnCapReached(err) }
        if (c.responseCode >= 400) throw ServerError(c.responseCode, err)
        if (url.endsWith("/api/device/activate")) {
            val license = Licensing.parse(body.getValue("key").jsonPrimitive.content)
            check(license != null && Licensing.verifySeat(
                license.id, body.getValue("deviceHash").jsonPrimitive.content,
                body.getValue("seatChallenge").jsonPrimitive.content, same[DeviceProof.KEY].orEmpty(),
                obj["seatReceipt"]?.jsonPrimitive?.contentOrNull.orEmpty()
            )) { "Could not confirm access for this phone. Please try again." }
        }
        return obj
    }

    /** The console answered with an error status; [code] says which (401: it doesn't know this phone's token). */
    class ServerError(val code: Int, msg: String) : IllegalStateException(msg)

    /** The server answered 402: this phone's plan doesn't include the service (for example a trial that ended). */
    class PlanRequired(msg: String) : IllegalStateException(msg)
    /** The server refused the Vigil VPN: this phone used its plan's monthly VPN data. [message] says when it comes back. */
    class VpnCapReached(msg: String) : IllegalStateException(msg)
    /** Vigil switched its VPN off (admin console) or hasn't set it up: hide it and don't use the saved profile. */
    class VpnServiceOff(msg: String) : IllegalStateException(msg)

    /** Asks Vigil's server which optional services it offers right now (public, no sign-in) and updates [ServiceFlags]. */
    suspend fun refreshServices(): Result<Boolean> = io {
        val c = (java.net.URL(baseUrl() + "/api/public/features").openObservedConnection("Service availability") as HttpsURLConnection).apply {
            connectTimeout = 10_000; readTimeout = 10_000; setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}")
        }
        val o = c.inputStream.use { json.parseToJsonElement(it.readBytes().toString(Charsets.UTF_8)).jsonObject }
        val on = o["vpn"]?.jsonPrimitive?.booleanOrNull ?: true
        app.vigil.security.core.ServiceFlags.setVigilVpn(on)
        on
    }

    /** This phone's Vigil VPN data this month. [capBytes] null = no limit. [resetsOn] is "YYYY-MM-DD" (the 1st, UTC). */
    data class VpnUsage(val usedBytes: Long, val capBytes: Long?, val capped: Boolean, val resetsOn: String, val trial: Boolean, val message: String?) {
        /** The reset day, for example "Dec 1". */
        val resetsLabel: String get() = runCatching { resetsOn.split("-").let { "${MONTHS[it[1].toInt() - 1]} ${it[2].toInt()}" } }.getOrDefault(resetsOn)
        companion object {
            private val MONTHS = arrayOf("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
            fun gb(b: Long): String = if (b >= 10_000_000_000L) "${b / 1_000_000_000L} GB" else String.format(java.util.Locale.US, "%.1f GB", b / 1e9)
        }
    }
    val vpnUsage = MutableStateFlow<VpnUsage?>(null)
    private fun parseUsage(o: JsonObject?): VpnUsage? = o?.let {
        VpnUsage(it["usedBytes"]?.jsonPrimitive?.longOrNull ?: 0L, it["capBytes"]?.jsonPrimitive?.longOrNull, it["capped"]?.jsonPrimitive?.booleanOrNull == true,
            it["resetsOn"]?.jsonPrimitive?.contentOrNull ?: "", it["trial"]?.jsonPrimitive?.booleanOrNull == true, it["message"]?.jsonPrimitive?.contentOrNull)
    }
    /** Asks the console how much Vigil VPN data this phone used this month (the app itself bypasses the tunnel, so this works while it is down). */
    suspend fun vigilVpnUsage(): Result<VpnUsage> = io {
        parseUsage(postWithAnyAuth("/api/device/vpn/usage", buildJsonObject { }))!!.also { vpnUsage.value = it }
    }

    /** Sign-in headers for Vigil's paid lookups: this phone's device token if it has one, otherwise its activated license key. */
    fun authHeaders(ctx: Context): Map<String, String> {
        val m = linkedMapOf("X-Device-Hash" to deviceUid(ctx))
        val token = Prefs.orgToken
        if (token.isNotBlank()) m["Authorization"] = "Bearer $token"
        else if (Licensing.paid && Prefs.licenseKey.isNotBlank()) m["X-License-Key"] = Prefs.licenseKey
        return m
    }

    private fun syncPrefs(ctx: Context) = ctx.getSharedPreferences("org_sync", Context.MODE_PRIVATE)
    /** The console said no plan covers this phone (402): stop checking in. Asked again a day later, or at once on a paid plan. */
    internal fun pauseForPlan(ctx: Context, work: String) {
        syncPrefs(ctx).edit().putLong("pausedUntil", System.currentTimeMillis() + 86_400_000L).apply()
        WorkManager.getInstance(ctx).cancelUniqueWork(work)
    }
    private fun planPaused(ctx: Context) = !Licensing.paid && System.currentTimeMillis() < syncPrefs(ctx).getLong("pausedUntil", 0L)

    /** Picks device-token auth if enrolled, else a premium license key if one's active, else fails
     *  with a clear message. This is what lets breach monitoring / the IoT scanner work for a
     *  premium buyer who never joined an org — see auth.ts's requireDeviceOrLicense server-side. */
    private fun postWithAnyAuth(path: String, body: JsonObject): JsonObject {
        val orgToken = Prefs.orgToken
        if (orgToken.isNotBlank()) return post(baseUrl() + path, body, token = orgToken)
        val license = Licensing.current.value
        if (license != null && Licensing.paid) return post(baseUrl() + path, body, licenseKey = Prefs.licenseKey)
        throw IllegalStateException(if (Edition.FULL) "Needs a premium license or organization enrollment — see More → Account (license) or More → Organization." else "Needs a paid ShieldLark plan. See More, Account.")
    }

    /**
     * Moves this phone to another server, only after that server accepted it. Kept before the answer, a wrong or false address would stay
     * after the "could not enroll", and every later check-in would hand it this phone's token. The old server's token and the helpers
     * approved by its numbers do not go along.
     */
    private fun useServer(ctx: Context, url: String) {
        if (!ServerTrust.same(url, Prefs.orgUrl)) { Prefs.orgToken = ""; app.vigil.security.remote.HelperApprovals.revokeAll(ctx) }
        Prefs.orgUrl = url
    }

    fun enroll(ctx: Context, url: String, code: String, deviceName: String): Result<String> = runCatching {
        val server = url.trim().trimEnd('/')
        val r = post(server.ifBlank { BuildConfig.ENTERPRISE_URL.trimEnd('/') } + "/api/device/enroll", buildJsonObject {
            put("code", code.trim()); put("edition", Edition.WIRE); put("deviceUid", deviceUid(ctx)); put("name", deviceName); put("model", "${Build.MANUFACTURER} ${Build.MODEL}")
            put("android", Build.VERSION.RELEASE); put("appVersion", BuildConfig.VERSION_NAME)
        }, proveAs = deviceUid(ctx))
        val token = r["token"]!!.jsonPrimitive.content
        useServer(ctx, server)
        // The person typed an organization's code on this phone: from here on its administrator may control it.
        FleetCommandVerifier.setEnrollment(ctx, Enrollment.ORGANIZATION)
        Prefs.orgToken = token; Prefs.orgName = r["orgName"]?.jsonPrimitive?.contentOrNull ?: ""
        r["policy"]?.let { applyPolicy(json.decodeFromJsonElement<OrgPolicy>(it)) }
        r["licenseKey"]?.jsonPrimitive?.contentOrNull?.let { issued ->
            Licensing.activate(issued).onSuccess {
                runCatching { confirmSeat(ctx, issued) }
            }
        }
        enrolled.value = true; lastError.value = null
        EventLog.add(EventKind.SYSTEM, Severity.INFO, Enrollment.LOG_JOINED, Prefs.orgName)
        schedule(ctx); Prefs.orgName
    }

    fun unenroll(ctx: Context) {
        runCatching { post(baseUrl() + "/api/device/unenroll", buildJsonObject {}, Prefs.orgToken) }
        FleetCommandVerifier.setEnrollment(ctx, Enrollment.PERSONAL)
        useServer(ctx, "")   // the license and everything after this belong to ShieldLark's own server again
        Prefs.orgToken = ""; Prefs.orgName = ""; Prefs.orgPolicyJson = ""; policy.value = OrgPolicy(); enrolled.value = false
        WorkManager.getInstance(ctx).cancelUniqueWork("org-sync")
        EventLog.add(EventKind.SYSTEM, Severity.INFO, Enrollment.LOG_LEFT, "")
    }

    fun scheduleLicenseValidation(ctx: Context) {
        val req = PeriodicWorkRequestBuilder<LicenseValidationWorker>(1, TimeUnit.DAYS)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()).build()
        WorkManager.getInstance(ctx).enqueueUniquePeriodicWork("license-validation", ExistingPeriodicWorkPolicy.KEEP, req)
    }

    fun schedule(ctx: Context) {
        // The Google Play edition has no console: no detection counts are sent and no commands or policy are fetched.
        if (!Edition.FULL) { WorkManager.getInstance(ctx).cancelUniqueWork("org-sync"); return }
        if (Prefs.orgToken.isBlank()) return
        if (planPaused(ctx)) return
        val mins = policy.value.telemetryIntervalMin.coerceIn(15, 24 * 60).toLong()
        val req = PeriodicWorkRequestBuilder<SyncWorker>(mins, TimeUnit.MINUTES).setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()).build()
        WorkManager.getInstance(ctx).enqueueUniquePeriodicWork("org-sync", ExistingPeriodicWorkPolicy.UPDATE, req)
    }
    fun syncNow(ctx: Context) { if (Edition.FULL) WorkManager.getInstance(ctx).enqueue(OneTimeWorkRequestBuilder<SyncWorker>().build()) }

    /** Task #16: periodic family-location reporting, entirely separate from org telemetry — only
     *  runs if the user explicitly turned it on (Prefs.familyLocationSharing), on top of already
     *  being enrolled (location can only go to a server you're enrolled with). */
    fun scheduleFamilyLocation(ctx: Context) {
        if (!Edition.FULL) { WorkManager.getInstance(ctx).cancelUniqueWork("family-location"); return }
        if (Prefs.orgToken.isBlank() || !Prefs.familyLocationSharing || !Licensing.has(Licensing.Feature.FAMILY_LOCATION) || planPaused(ctx)) { WorkManager.getInstance(ctx).cancelUniqueWork("family-location"); return }
        val req = PeriodicWorkRequestBuilder<FamilyLocationWorker>(30, TimeUnit.MINUTES).setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()).build()
        WorkManager.getInstance(ctx).enqueueUniquePeriodicWork("family-location", ExistingPeriodicWorkPolicy.UPDATE, req)
    }

    /** Dark web / breach monitoring (task #9), via the server's HaveIBeenPwned integration. Works
     *  with either org enrollment OR a bare premium license — HIBP needs a paid API key the phone
     *  should never hold, so the actual lookup always runs server-side either way. */
    suspend fun checkBreach(email: String): Result<JsonObject> = io {
        postWithAnyAuth("/api/device/breaches/check", buildJsonObject { put("accountType", "email"); put("accountValue", email) })
    }



    // ---- License binding: a license works on ONE device (its seats), and a reinstall on the same phone is remembered ----

    // needToken: only a phone without a working device token asks the console for a new one (a new token replaces the old).
    private fun deviceBody(ctx: Context, key: String?, needToken: Boolean = Prefs.orgToken.isBlank()) = buildJsonObject {
        key?.let { put("key", it.trim()) }
        if (key != null) {
            put("bindSeat", true)
            put("seatChallenge", java.util.UUID.randomUUID().toString().replace("-", ""))
        }
        put("needToken", needToken); put("edition", Edition.WIRE)
        put("deviceHash", deviceUid(ctx)); put("name", Build.MODEL ?: "Android"); put("model", "${Build.MANUFACTURER} ${Build.MODEL}")
        put("android", Build.VERSION.RELEASE); put("appVersion", BuildConfig.VERSION_NAME)
    }

    /** The console registers the phone in its Devices list when a license is activated; this makes the app a managed device too. */
    private fun applyAutoEnrollment(ctx: Context, r: JsonObject) {
        val e = r["enrolled"] as? JsonObject ?: return
        val token = e["token"]?.jsonPrimitive?.contentOrNull
        if (token == null) {
            // Already registered and the console kept this phone's token: resume check-ins.
            if (Prefs.orgToken.isNotBlank()) { schedule(ctx); scheduleFamilyLocation(ctx) }
            return
        }
        // A token from the console replaces the one it had for this phone, so keep the new one even if a token is stored
        // (keeping the old one is what made every check-in fail with "unknown device").
        val first = Prefs.orgToken.isBlank()
        if (Edition.FULL) FleetCommandVerifier.enrollment(ctx)   // settled before the server's answer below changes anything it could be worked out from
        Prefs.orgToken = token; Prefs.orgName = e["orgName"]?.jsonPrimitive?.contentOrNull ?: Prefs.orgName
        e["policy"]?.let { runCatching { applyPolicy(json.decodeFromJsonElement<OrgPolicy>(it)) } }
        enrolled.value = true; lastError.value = null
        if (first) EventLog.add(EventKind.SYSTEM, Severity.INFO, "Device registered with the ShieldLark console", Prefs.orgName)
        schedule(ctx); scheduleFamilyLocation(ctx)
    }

    /**
     * The console refused this phone's token: a licensed phone asks for a new one with its license. True when it got one.
     * If another phone took this one's place, the proof of the key ([DeviceProof]) also brings back its family and helpers.
     */
    private fun relink(ctx: Context): Boolean {
        val key = Prefs.licenseKey.takeIf { it.isNotBlank() } ?: return false
        if (Edition.FULL) FleetCommandVerifier.enrollment(ctx)
        val r = runCatching { post(baseUrl() + "/api/device/activate", deviceBody(ctx, key, needToken = true), integrity = ctx, proveAs = deviceUid(ctx)) }.getOrNull() ?: return false
        val e = r["enrolled"] as? JsonObject ?: return false
        val token = e["token"]?.jsonPrimitive?.contentOrNull ?: return false
        Prefs.orgToken = token
        e["orgName"]?.jsonPrimitive?.contentOrNull?.let { Prefs.orgName = it }
        EventLog.add(EventKind.SYSTEM, Severity.INFO, "Reconnected to the ShieldLark console", Prefs.orgName)
        return true
    }

    /** Activates [key] on this device through the console (enrolls the device there), then unlocks it locally. Needs internet. */
    suspend fun activateLicense(ctx: Context, key: String): Result<app.vigil.security.license.License> = io {
        val local = Licensing.parse(key) ?: throw IllegalArgumentException("Invalid or forged license key")
        if (local.expired) throw IllegalArgumentException("This license expired")
        val r = try { post(baseUrl() + "/api/device/activate", deviceBody(ctx, key), integrity = ctx, proveAs = deviceUid(ctx)) }
        catch (e: java.io.IOException) { throw IllegalStateException("Can't reach the ShieldLark console — connect to the internet to activate your license.") }
        check(r["ok"]?.jsonPrimitive?.booleanOrNull == true) { "License validation not confirmed" }
        val remembered = r["remembered"]?.jsonPrimitive?.booleanOrNull == true
        runCatching { applyAutoEnrollment(ctx, r) }
        Licensing.activate(key).getOrThrow().also {
            check(Licensing.confirmOnline(key)) { "Could not save license validation" }
            EventLog.add(EventKind.SYSTEM, Severity.INFO, if (remembered) "License restored on this device" else "License activated on this device", "${it.tier.label}")
        }
    }

    /** Starts the one free 7-day Premium trial for this phone: the console issues a normal signed key, then it is activated like any other. */
    suspend fun startTrial(ctx: Context): Result<app.vigil.security.license.License> = io {
        val r = try { post(baseUrl() + "/api/device/trial", deviceBody(ctx, null), integrity = ctx, proveAs = deviceUid(ctx)) }
        catch (e: java.io.IOException) { throw IllegalStateException("Can't reach ShieldLark — connect to the internet to start your trial.") }
        val key = r["key"]?.jsonPrimitive?.contentOrNull ?: throw IllegalStateException("Trial unavailable right now.")
        activateLicense(ctx, key).getOrThrow()
    }

    private fun confirmSeat(ctx: Context, key: String) {
        val r = post(baseUrl() + "/api/device/activate", deviceBody(ctx, key), integrity = ctx, proveAs = deviceUid(ctx))
        if (r["ok"]?.jsonPrimitive?.booleanOrNull == true && Licensing.confirmOnline(key)) applyAutoEnrollment(ctx, r)
    }

    /** On launch: re-check the stored license. A reinstall requires the original license key. */
    suspend fun revalidateLicense(ctx: Context) {
        val key = Prefs.licenseKey
        if (key.isBlank()) return
        if (Licensing.current.value?.expired == true) return   // an ended plan or trial: nothing to re-check
        val r = withContext(Dispatchers.IO) { runCatching { post(baseUrl() + "/api/device/activate", deviceBody(ctx, key), integrity = ctx, proveAs = deviceUid(ctx)) } }
        r.getOrNull()?.let { ok -> if (ok["ok"]?.jsonPrimitive?.booleanOrNull == true && Licensing.confirmOnline(key)) runCatching { applyAutoEnrollment(ctx, ok) }; return }
        val err = r.exceptionOrNull() ?: return
        if (err is java.io.IOException) return // offline: keep working
        val m = err.message.orEmpty()
        if (Prefs.licenseKey == key && (m.contains("already activated") || m.contains("revoked") || m.contains("expired"))) { Licensing.deactivate(); EventLog.add(EventKind.SYSTEM, Severity.HIGH, "License removed", m) }
    }


    /** Gets (or refreshes) the Vigil VPN profile. The private key is generated on this phone and never sent; only the public key is. */
    suspend fun getVigilVpn(ctx: Context): Result<String> = io {
        app.vigil.security.vpnguard.VpnConfigStore.init(ctx)
        val existing = app.vigil.security.vpnguard.VpnConfigStore.getServers().firstOrNull { it.name == "ShieldLark VPN" }
        val enc = java.util.Base64.getEncoder()
        val (priv, pub) = if (existing != null && existing.privateKey.isNotBlank())
            existing.privateKey to enc.encodeToString(app.vigil.security.vpnguard.WireGuardTunnel.publicKeyFor(java.util.Base64.getDecoder().decode(existing.privateKey)))
        else app.vigil.security.vpnguard.VpnConfigStore.generateKeyPair()
        deviceUid(ctx)
        val r = postWithAnyAuth("/api/device/vpn", buildJsonObject { put("publicKey", pub) })
        parseUsage(r["usage"] as? JsonObject)?.let { vpnUsage.value = it }
        app.vigil.security.core.ServiceFlags.setVigilVpn(true)
        fun str(k: String) = r[k]?.jsonPrimitive?.contentOrNull ?: throw IllegalStateException("Incomplete VPN reply from the server")
        val profile = app.vigil.security.vpnguard.ServerProfile(
            id = existing?.id ?: java.util.UUID.randomUUID().toString(), name = "ShieldLark VPN", endpoint = str("endpoint"), publicKey = str("serverPublicKey"),
            privateKey = priv, localAddress = str("address"), dns = (r["dns"] as? JsonArray)?.map { it.jsonPrimitive.content } ?: listOf("1.1.1.1"),
            allowedIPs = (r["allowedIPs"] as? JsonArray)?.map { it.jsonPrimitive.content } ?: listOf("0.0.0.0/0", "::/0"),
            keepaliveInterval = r["keepalive"]?.jsonPrimitive?.intOrNull ?: 25, location = "ShieldLark")
        if (existing != null) app.vigil.security.vpnguard.VpnConfigStore.updateServer(profile) else app.vigil.security.vpnguard.VpnConfigStore.addServer(profile)
        app.vigil.security.vpnguard.VpnConfigStore.setActiveServer(profile.id)
        profile.id
    }

    /** Online reputation + look-alike check for one link (needs a license or enrollment). The console looks it up in cached threat lists. */
    suspend fun checkLinkOnline(url: String): Result<JsonObject> = io {
        postWithAnyAuth("/api/device/links/check", buildJsonObject { put("url", app.vigil.security.ml.UrlRedirects.withoutPrivateParts(url)) })
    }

    /** IoT check with per-device verdicts (also stored on the console so admins see outdated firmware / default credentials). */
    /** Anonymous install check-in (about twice a day): lets the console count real installs. No name, number or location. */
    /** Random ID for the install count. Made on this install and not linked to the phone, its license or its owner. */
    private fun installId(ctx: Context): String {
        val sp = ctx.getSharedPreferences("install_count", Context.MODE_PRIVATE)
        return sp.getString("id", null) ?: java.util.UUID.randomUUID().toString().replace("-", "").also { sp.edit().putString("id", it).apply() }
    }

    fun pingInstall(ctx: Context) {
        val last = Prefs.lastInstallPing
        if (System.currentTimeMillis() - last < 12 * 3_600_000L) return
        runCatching {
            val r = post(baseUrl() + "/api/public/ping", buildJsonObject {
                put("deviceHash", installId(ctx)); put("replaces", deviceUid(ctx)); put("model", "${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}".take(60))
                put("android", android.os.Build.VERSION.RELEASE); put("appVersion", app.vigil.security.BuildConfig.VERSION_NAME)
                put("country", java.util.Locale.getDefault().country); put("tier", app.vigil.security.license.Licensing.tier.wire)
                put("enrolled", Prefs.orgToken.isNotBlank())
            })
            Prefs.lastInstallPing = System.currentTimeMillis()
            // Full access granted to this phone from the console's Devices list arrives with the check-in.
            r["grant"]?.jsonPrimitive?.contentOrNull?.let { key -> kotlinx.coroutines.runBlocking { installGrant(ctx, key) } }
        }
    }

    // ---- Short codes and "Request access" (works like the HolySteps console: the admin grants, the phone picks it up) ----

    /** Swaps a short VIGIL-XXXX-XXXX-XXXX code for its full key, then activates it like a scanned or pasted key. */
    suspend fun redeemCode(ctx: Context, code: String): Result<app.vigil.security.license.License> = io {
        check(IntegrityGuard.allowsPaid(ctx)) { "Install the official ShieldLark app to activate this plan." }
        val r = try { post(baseUrl() + "/api/device/redeem-code", buildJsonObject { put("code", code) }) }
        catch (e: java.io.IOException) { throw IllegalStateException("Can't reach ShieldLark. Connect to the internet to activate your code.") }
        val key = r["key"]?.jsonPrimitive?.contentOrNull ?: throw IllegalStateException("That code is not right.")
        activateLicense(ctx, key).getOrThrow()
    }

    /** Where this phone's access request stands: none, pending, granted, declined, revoked or expired. */
    data class AccessReply(val status: String, val activated: Boolean)

    /** [request] = true asks for access (the phone appears in the console's Devices list); false just checks on it.
     *  When the admin has granted it, the key comes back and is activated on this phone. */
    suspend fun requestAccess(ctx: Context, request: Boolean, email: String? = null, name: String? = null): Result<AccessReply> = io {
        val r = try {
            post(baseUrl() + "/api/public/access", buildJsonObject {
                put("deviceHash", installId(ctx)); put("request", request); email?.trim()?.takeIf { it.isNotBlank() }?.let { put("email", it) }
                name?.trim()?.takeIf { it.isNotBlank() }?.let { put("name", it.take(60)) }
                put("model", "${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}".take(60)); put("android", android.os.Build.VERSION.RELEASE)
                put("appVersion", BuildConfig.VERSION_NAME); put("country", java.util.Locale.getDefault().country); put("tier", app.vigil.security.license.Licensing.tier.wire)
            })
        } catch (e: java.io.IOException) { throw IllegalStateException("Can't reach ShieldLark. Connect to the internet and try again.") }
        val status = r["status"]?.jsonPrimitive?.contentOrNull ?: "pending"
        Prefs.accessStatus = status
        val key = r["key"]?.jsonPrimitive?.contentOrNull
        AccessReply(status, key != null && installGrant(ctx, key))
    }

    /** Activates a key granted from the console unless this phone already runs that exact license. Returns true when it turned on. */
    private suspend fun installGrant(ctx: Context, key: String): Boolean {
        val have = app.vigil.security.license.Licensing.current.value
        val granted = app.vigil.security.license.Licensing.parse(key) ?: return false
        if (have != null && have.id == granted.id && !have.expired) return false
        return activateLicense(ctx, key).onSuccess {
            Prefs.accessStatus = "granted"
            EventLog.add(EventKind.SYSTEM, Severity.INFO, "Full access granted by ShieldLark", it.tier.label)
        }.isSuccess
    }

    /** Known smart-device risks and latest-firmware list from the console (what Vigil checks your devices for). */
    suspend fun iotKnownIssues(): Result<JsonObject> = io { postWithAnyAuth("/api/device/iot/known", buildJsonObject { }) }

    suspend fun checkIotDevices(devices: List<app.vigil.security.iot.DiscoveredDevice>): Result<JsonObject> = io {
        // Each device goes as "d0", "d1"…: its address, Bluetooth ID, Wi-Fi name and name stay on the phone.
        val sent = devices.take(100)
        val r = postWithAnyAuth("/api/device/iot/check", buildJsonObject {
            put("devices", JsonArray(sent.mapIndexed { i, d -> buildJsonObject {
                put("id", "d$i"); put("onNetwork", d.onNetwork)
                d.maker?.let { put("maker", it) }; d.model?.let { put("model", it) }; d.firmware?.let { put("firmware", it) }
                put("fingerprints", JsonArray(d.fingerprints.distinct().take(40).map { f -> buildJsonObject { put("matchType", f.matchType); put("value", f.value) } }))
            } }))
        })
        // Put the real IDs back on this phone so the results line up with the devices on screen.
        val back = (r["devices"] as? JsonArray)?.map { el ->
            val o = el as? JsonObject ?: return@map el
            val idx = o["id"]?.jsonPrimitive?.contentOrNull?.removePrefix("d")?.toIntOrNull()
            val dev = idx?.let { sent.getOrNull(it) } ?: return@map el
            JsonObject(o + mapOf("id" to JsonPrimitive(dev.id), "name" to JsonPrimitive(dev.friendlyName ?: "")))
        }
        if (back == null) r else JsonObject(r + ("devices" to JsonArray(back)))
    }

    /** Reports one GPS/network fix to the server (task #3: anti-theft; task #16: family location).
     *  Used by the LOCATE command, a user-facing "find my device" button, and family location sharing.
     *  If the server reports a geofence crossing for THIS device, that's surfaced locally too — a
     *  family member's own phone telling them "you just left School" is a feature, not a privacy issue;
     *  what OTHER family members see is governed entirely server-side by their own consent flag. */
    suspend fun reportLocation(ctx: Context, reason: String): Result<Unit> = io {
        check(Edition.FULL) { "Location reporting unavailable in this edition" }
        val token = Prefs.orgToken; if (token.isBlank()) return@io
        val loc = LocationReporter.getOneShotLocation(ctx) ?: throw IllegalStateException("no location fix available (GPS/network location off, or no permission)")
        val r = post(baseUrl() + "/api/device/location", buildJsonObject { put("lat", loc.latitude); put("lon", loc.longitude); put("accuracyM", loc.accuracy.toDouble()); put("reason", reason); put("observedAt", loc.time)
            put("familyAlertAcks", JsonArray(SyncDelivery.receipts(ctx, token).map { JsonPrimitive(it) })) }, token)
        SyncDelivery.receive(ctx, token, r)
        check(r["locationAccepted"]?.jsonPrimitive?.booleanOrNull != false) { "Location was too old to be accepted" }
        EventLog.add(EventKind.SYSTEM, Severity.INFO, "Location reported ($reason)", "Lat ${loc.latitude}, lon ${loc.longitude}, accuracy ${loc.accuracy}m")
        r["geofenceTransitions"]?.jsonArray?.forEach { t ->
            val obj = t.jsonObject; val name = obj["name"]?.jsonPrimitive?.contentOrNull ?: "a geofence"; val event = obj["event"]?.jsonPrimitive?.contentOrNull ?: "crossed"
            val msg = if (event == "enter") "You entered $name" else "You left $name"
            EventLog.add(EventKind.SYSTEM, Severity.INFO, msg, "")
            Notifier.alert(ctx, msg, "", Severity.INFO, route = "family")
        }
    }.onFailure { EventLog.add(EventKind.SYSTEM, Severity.MEDIUM, "Location report failed", it.message ?: "unknown error") }

    /** Aggregates the local encrypted log into counts; never sends content. */
    suspend fun sync(ctx: Context): Result<Unit> = io {
        if (Prefs.orgToken.isBlank()) return@io
        try { syncOnce(ctx) } catch (e: ServerError) { if (e.code == 401 && relink(ctx)) syncOnce(ctx) else throw e }
        val now = System.currentTimeMillis()
        syncPrefs(ctx).edit().putLong("okAt", now).apply(); lastOk.value = now
        lastError.value = null; lastErrorTemporary.value = false
    }.onFailure { e ->
        lastErrorTemporary.value = e is Offline || (e is ServerError && e.code >= 500) || e is java.io.IOException
        lastError.value = when {
            e is PlanRequired -> e.message
            e is Offline || e is java.io.IOException -> "Couldn't reach ShieldLark's server. ShieldLark tries again by itself."
            e is ServerError && e.code >= 500 -> "ShieldLark's server had a problem (error ${e.code}). ShieldLark tries again by itself."
            e is ServerError && e.code == 401 -> "The console doesn't recognize this phone anymore. Tap Leave, then enroll again with a new code from your administrator."
            e is ServerError && e.code == 403 -> "Your administrator removed this phone from ${Prefs.orgName.ifBlank { "the organization" }}. Tap Leave, then enroll again if they send you a new code."
            else -> e.message ?: "Check-in failed"
        }
    }

    private val checkinLock = kotlinx.coroutines.sync.Mutex()
    private suspend fun syncOnce(ctx: Context) = checkinLock.withLock {
        syncPage(ctx)
    }
    private suspend fun syncPage(ctx: Context) {
        val token = Prefs.orgToken; if (token.isBlank()) return
        val owner = sha256(baseUrl() + "/" + Prefs.orgDeviceId + "/" + Prefs.orgName)
        val history = EventLog.reviewEvents()?.let { UpdateReview.current(it) }
        val page = SyncDelivery.begin(ctx, owner, history.orEmpty())
        val events = page.events
        val counts = events.groupBy { Triple(it.kind, it.severity, it.ts / 86_400_000L) }.map { (k, v) ->
            buildJsonObject { put("kind", k.first.name); put("severity", k.second.name); put("count", v.size); put("ts", v.first().ts) }
        }
        val sharing = policy.value.shareIndicators
        val indicators = if (sharing) events.filter {
            it.severity >= Severity.HIGH && it.source.isNotBlank() && EventLog.TAG_READ_ON_SCREEN !in it.tags
        }.mapNotNull { sharedIndicator(it) }.distinct() else emptyList()
        // Record only already submitted identities, never the original number or site.
        // A dropped response must not lose the ability to withdraw a subsequent correction.
        val ledger = syncPrefs(ctx)
        val prior = if (ledger.getString("reportOwner", null) == owner)
            ledger.getStringSet("reported", null).orEmpty().toSet() else emptySet()
        fun identity(i: JsonObject) = i.getValue("type").jsonPrimitive.content + ":" + i.getValue("hash").jsonPrimitive.content
        val sent = prior + indicators.map(::identity)
        val withdrawn = if (sharing && prior.isNotEmpty()) FleetIndicators.withdrawals(
            prior, history?.asSequence()?.mapNotNull { sharedIndicator(it) }?.map(::identity)?.toSet()
        ).take(2_000) else emptyList()
        if (sent != prior) check(ledger.edit().putString("reportOwner", owner).putStringSet("reported", sent).commit())
        val alertsReady = Notifier.canAlert(ctx)
        val protection = buildJsonObject {
            put("calls", alertsReady && Prefs.callScreening && ctx.hasRole()); put("sms", alertsReady && Prefs.smsScreening && ctx.checkSelfPermission(android.Manifest.permission.RECEIVE_SMS) == android.content.pm.PackageManager.PERMISSION_GRANTED); put("notifs", alertsReady && app.vigil.security.screening.VigilNotificationListener.connected && Licensing.has(Licensing.Feature.NOTIFICATION_GUARD) && Prefs.notifScreening && app.vigil.security.overlay.OverlayGuard.isNotificationListenerEnabled(ctx))
            put("overlay", Licensing.has(Licensing.Feature.OVERLAY_GUARD) && app.vigil.security.overlay.VigilAccessibilityService.connected.value && Prefs.overlayGuard && app.vigil.security.overlay.OverlayGuard.isAccessibilityEnabled(ctx)); put("accessibility", app.vigil.security.overlay.OverlayGuard.isAccessibilityEnabled(ctx))
            put("vault", VaultStore.exists()); put("honeypot", Prefs.honeypotEnabled && Licensing.has(Licensing.Feature.HONEYPOT))
        }
        val acks = pendingAcks.toList()   // removed only once the console has them
        val r = post(baseUrl() + "/api/device/sync", buildJsonObject {
            if (events.isNotEmpty()) put("batchId", page.batch)
            put("indicatorVersion", 2)
            if (!sharing) put("clearContributions", true)
            if (withdrawn.isNotEmpty()) put("withdrawIndicators", JsonArray(withdrawn.map { JsonPrimitive(it) }))
            put("familyAlertAcks", JsonArray(SyncDelivery.receipts(ctx, token).map { JsonPrimitive(it) }))
            put("counts", JsonArray(counts)); put("protection", protection); put("appVersion", BuildConfig.VERSION_NAME); put("modelVersion", "3")
            put("indicators", JsonArray(indicators)); put("acks", JsonArray(acks))
        }, token)
        pendingAcks.removeAll(acks.toSet())
        if (token != Prefs.orgToken) return
        if (r["withdrawalsApplied"]?.jsonPrimitive?.booleanOrNull == true && (withdrawn.isNotEmpty() || !sharing)) {
            val kept = if (sharing) sent - withdrawn.toSet() else emptySet()
            check(ledger.edit().putString("reportOwner", owner).putStringSet("reported", kept).commit())
        }
        SyncDelivery.receive(ctx, token, r)
        SyncDelivery.accept(ctx, page, r)
        r["policy"]?.let { applyPolicy(json.decodeFromJsonElement<OrgPolicy>(it)) }
        val serverTime = r["serverTime"]?.jsonPrimitive?.longOrNull
        r["commands"]?.jsonArray?.forEach { handleCommand(ctx, it.jsonObject, serverTime) }
        // Family notices (someone arrived at / left a place) for phones that aren't sharing their own location.
        (r["familyAlerts"] as? JsonArray)?.forEach { a ->
            val text = (a as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull ?: return@forEach
            EventLog.add(EventKind.FAMILY, Severity.MEDIUM, "Family alert", text)
            runCatching { app.vigil.security.core.Notifier.alert(ctx, "Family alert", text, app.vigil.security.VigilApp.CH_FAMILY, Severity.MEDIUM, "family") }
        }
        (r["familyLicense"] as? JsonPrimitive)?.contentOrNull?.let { runCatching { keepFamilyLicense(ctx, it) }.onFailure { e -> CrashReporter.recordCaught("EnterpriseClient.familyLicense", e) } }
        (r["returnPending"] as? JsonPrimitive)?.booleanOrNull.let { app.vigil.security.family.FamilyReturns.waiting(ctx, it == true) }
        runCatching { app.vigil.security.family.FamilySharing.retry(ctx) }
        if (acksAdded() || page.more) syncNow(ctx)   // report command results promptly
    }

    /** The owner renewed the family's plan: this member's key, which carries its own end date, is replaced by the new one. */
    private suspend fun keepFamilyLicense(ctx: Context, key: String) {
        // Activated like a typed key, so that it counts at once and not only after the next daily check.
        if (Licensing.current.value.let { app.vigil.security.family.FamilyReturns.betterLicense(it, Licensing.parse(key)) }) activateLicense(ctx, key).getOrThrow()
    }

    private val pendingAcks = ArrayList<JsonObject>()
    private var ackMark = 0
    private fun acksAdded() = pendingAcks.size > ackMark.also { ackMark = pendingAcks.size }

    /**
     * Carries out one command from the console, after the phone's own brake ([FleetCommandVerifier], [CommandBrake]) has
     * agreed: the phone's own record must say the person enrolled it in an organization ([Enrollment]; the organization name in
     * the server's replies counts for nothing), everything but a check-in and an update check must be signed by the Vigil server, no command runs twice, none runs when it is too
     * old, and each type has an hourly limit. A refusal is sent back as the command's answer ("refused: ..."), so the
     * console writes it to its audit log.
     */
    private suspend fun handleCommand(ctx: Context, c: JsonObject, serverTime: Long?) {
        val id = c["id"]!!.jsonPrimitive.int; val type = c["type"]!!.jsonPrimitive.content; val payload = c["payload"]?.jsonObject ?: JsonObject(emptyMap())
        val disruptive = type in CommandBrake.DISRUPTIVE
        val console = runCatching { java.net.URI(baseUrl()).host }.getOrNull().orEmpty().ifBlank { "console" }
        val issuedAt = c["issuedAt"]?.jsonPrimitive?.longOrNull
        val verdict = runCatching {
            FleetCommandVerifier.claim(ctx, id.toLong(), type, issuedAt, c["expiresAt"]?.jsonPrimitive?.longOrNull, c["sig"]?.jsonPrimitive?.contentOrNull, serverTime,
                CommandBrake.signedValue(type, payload), c["payloadSig"]?.jsonPrimitive?.contentOrNull)
        }.getOrElse {
            // The check itself failed: a check-in or an update check goes ahead, everything else does not.
            CrashReporter.recordCaught("EnterpriseClient.commandBrake", it)
            if (type !in Enrollment.ALWAYS_OK) CommandBrake.Verdict.Refuse("refused: this phone could not check the command") else CommandBrake.Verdict.Run
        }
        val result: String
        when (verdict) {
            // Another check-in is carrying this very command out right now and will answer for it. Nothing to do or say.
            CommandBrake.Verdict.Busy -> return
            // Answered before: say the same again and do nothing (the console re-sends until it has the answer).
            is CommandBrake.Verdict.Replay -> result = verdict.result
            is CommandBrake.Verdict.Refuse -> {
                result = verdict.result
                FleetCommandVerifier.record(ctx, id.toLong(), type, result, ran = false, issuedAt = issuedAt)
                val why = result.removePrefix("refused: ")
                EventLog.add(EventKind.SECURITY, if (disruptive) Severity.HIGH else Severity.MEDIUM, "ShieldLark refused a command from the console",
                    "${commandLabel(type)} was not carried out: $why.", source = console, tags = listOf("command", "command:$type", "command-refused"))
                // A stale or expired command is routine. A lock, wipe or unenroll that was unsigned, forged or sent too
                // often is worth telling the person about, once.
                val routine = why.startsWith("too old") || why.startsWith("expired") || why.startsWith("personal phones")
                if (disruptive && !routine && AlertDedup.first("command-refused:$type:$why"))
                    Notifier.alert(ctx, "ShieldLark refused a remote command", "\"${commandLabel(type)}\" from ${Prefs.orgName.ifBlank { "the console" }} was not carried out: $why. If your administrator did not send it, tell them.", Severity.HIGH, route = "org")
            }
            CommandBrake.Verdict.Run -> {
                // The brake already noted "being carried out" in the same step that said Run, so a command interrupted
                // halfway is never carried out a second time, and two check-ins at once cannot both run it. Afterwards
                // it is told the result: a command that did nothing does not use up the hourly limit.
                result = runCommand(ctx, type, payload)
                FleetCommandVerifier.finish(ctx, id.toLong(), type, result, issuedAt = issuedAt)
                // Lock, wipe and unenroll (and being located or rung) are security events, so they can be matched with
                // whatever else is happening on the phone. Sync, update and messages stay ordinary system notes.
                when {
                    disruptive -> EventLog.add(EventKind.SECURITY, if (type.startsWith("WIPE")) Severity.HIGH else Severity.MEDIUM, "Your organization sent: ${commandLabel(type)}", result, source = console, tags = listOf("command", "command:$type"))
                    type == "LOCATE" || type == "RING" -> EventLog.add(EventKind.SECURITY, Severity.LOW, "Your organization sent: ${commandLabel(type)}", result, source = console, tags = listOf("command", "command:$type"))
                    else -> EventLog.add(EventKind.SYSTEM, Severity.INFO, "Organization command: $type", result)
                }
            }
        }
        pendingAcks += buildJsonObject { put("id", id); put("result", result) }
    }

    /** Plain words for a command type, for the person who owns the phone. */
    private fun commandLabel(type: String) = when (type) {
        "LOCK_DEVICE" -> "Lock this phone"; "WIPE_DEVICE" -> "Erase this phone"; "LOCK_VAULT" -> "Lock the vault"; "WIPE_VAULT" -> "Erase the vault"
        "UNENROLL" -> "Remove this phone from the organization"; "LOCATE" -> "Locate this phone"; "RING" -> "Ring this phone"
        "MESSAGE" -> "Message"; "FORCE_UPDATE" -> "Update ShieldLark"; "SYNC_NOW" -> "Check in"; else -> type
    }

    private suspend fun runCommand(ctx: Context, type: String, payload: JsonObject): String = runCatching {
        when (type) {
            "LOCK_VAULT" -> { VaultStore.lock(); "locked" }
            "WIPE_VAULT" -> { VaultStore.lock(); java.io.File(ctx.filesDir, "vault").deleteRecursively(); VaultStore.init(ctx); Notifier.alert(ctx, "Vault wiped by your organization", "An administrator remotely erased the vault on this device.", Severity.HIGH); "wiped" }
            "FORCE_UPDATE" -> {
                app.vigil.security.update.UpdateManager.check(ctx, manual = true)
                Notifier.alert(ctx, "Update pushed by your organization", "Tap to review and install the update.", Severity.INFO, route = "updates")
                "update check triggered"
            }
            "SYNC_NOW" -> "ok"
            "MESSAGE" -> { Notifier.alert(ctx, "Message from ${Prefs.orgName.ifBlank { "your organization" }}", payload["text"]?.jsonPrimitive?.contentOrNull ?: "", Severity.MEDIUM); "shown" }
            "UNENROLL" -> { unenroll(ctx); "unenrolled" }
            // Anti-theft (task #3): these act on the WHOLE PHONE via DeviceAdminReceiver, not just Vigil's own vault.
            "LOCATE" -> {
                // Being located is never silent: the person is told every time, whether or not a position could be read.
                Notifier.alert(ctx, "Your organization located this phone", "${Prefs.orgName.ifBlank { "Your organization" }} asked for this phone's location just now.", Severity.MEDIUM, route = "org")
                reportLocation(ctx, "LOCATE").getOrThrow(); "location reported"
            }
            "LOCK_DEVICE" -> { Notifier.alert(ctx, "Device locked by your organization", "An administrator remotely locked this device (anti-theft).", Severity.HIGH); DeviceAdmin.lockNow(ctx) }
            "WIPE_DEVICE" -> DeviceAdmin.wipeDevice(ctx)
            "RING" -> app.vigil.security.antitheft.LostPhoneAlarm.ring(ctx, payload["seconds"]?.jsonPrimitive?.intOrNull ?: 60)
            else -> "unknown command"
        }
    }.getOrElse { "error: ${it.message}" }

    fun applyPolicy(p: OrgPolicy) {
        if (!Edition.FULL) return   // nobody else decides about the settings of a phone with the Google Play edition
        policy.value = p; Prefs.orgPolicyJson = json.encodeToString(p)
        p.forceSettings["callScreening"]?.let { if (it) Prefs.callScreening = true }
        p.forceSettings["smsScreening"]?.let { if (it) Prefs.smsScreening = true }
        p.forceSettings["notifScreening"]?.let { if (it) Prefs.notifScreening = true }
        p.forceSettings["overlayGuard"]?.let { if (it) Prefs.overlayGuard = true }
        if (p.sensitiveApps.isNotEmpty()) Prefs.sensitiveApps = Prefs.sensitiveApps + p.sensitiveApps
        if (p.minVersionCode > BuildConfig.VERSION_CODE) EventLog.add(EventKind.UPDATE, Severity.MEDIUM, "Organization requires a newer ShieldLark", "Minimum versionCode ${p.minVersionCode}, installed ${BuildConfig.VERSION_CODE}")
    }

    // ---- Family self-service (device-owned groups) ----

    private fun getList(url: String, token: String): JsonArray {
        require(url.startsWith("https://")) { "Console URL must use https://" }
        val c = (java.net.URL(url).openObservedConnection("Family service") as HttpsURLConnection).apply {
            requestMethod = "GET"; connectTimeout = 15000; readTimeout = 20000
            setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}")
            setRequestProperty("Authorization", "Bearer $token")
        }
        val text = (if (c.responseCode < 400) c.inputStream else c.errorStream)?.use { it.readBytes().toString(Charsets.UTF_8) } ?: "[]"
        if (c.responseCode >= 400) throw IllegalStateException("HTTP ${c.responseCode}")
        return runCatching { json.parseToJsonElement(text).jsonArray }.getOrElse { JsonArray(emptyList()) }
    }

    suspend fun createFamily(name: String): Result<Long> = io {
        val token = Prefs.orgToken; require(token.isNotBlank()) { "not enrolled" }
        val r = post(baseUrl() + "/api/family/create", buildJsonObject { put("name", name) }, token)
        r["id"]!!.jsonPrimitive.long
    }

    suspend fun inviteToFamily(familyId: Long, email: String? = null): Result<JsonObject> = io {
        val token = Prefs.orgToken; require(token.isNotBlank()) { "not enrolled" }
        post(baseUrl() + "/api/family/$familyId/invite", buildJsonObject { email?.let { put("email", it) }; put("role", "member") }, token)
    }

    suspend fun removeFamilyMember(familyId: Long, deviceId: Long): Result<Unit> = io {
        val token = Prefs.orgToken; require(token.isNotBlank()) { "not enrolled" }
        post(baseUrl() + "/api/family/$familyId/members/$deviceId/remove", buildJsonObject { }, token); Unit
    }

    suspend fun deleteMyData(ctx: Context): Result<Unit> = io {
        val sp = ctx.getSharedPreferences("install_count", Context.MODE_PRIVATE)
        sp.getString("id", null)?.let { id -> post(baseUrl() + "/api/public/ping/forget", buildJsonObject { put("deviceHash", id); put("replaces", deviceUid(ctx)) }) }
        sp.edit().remove("id").apply(); Prefs.lastInstallPing = System.currentTimeMillis()
        val token = Prefs.orgToken
        if (token.isNotBlank()) { post(baseUrl() + "/api/device/delete-my-data", buildJsonObject { }, token); Prefs.orgToken = ""; if (Edition.FULL) FleetCommandVerifier.setEnrollment(ctx, Enrollment.PERSONAL) }
        Unit
    }

    suspend fun joinFamily(token: String): Result<String> = io {
        val orgToken = Prefs.orgToken; require(orgToken.isNotBlank()) { "not enrolled" }
        val r = post(baseUrl() + "/api/family/join", buildJsonObject { put("token", token) }, orgToken, proveAs = Prefs.orgDeviceId.ifBlank { null })
        r["familyName"]?.jsonPrimitive?.contentOrNull ?: "family group"
    }

    /** Whether [familyId] may see where this phone is. Only ever sent because the person used the switch here, or for as long as an SOS runs. */
    fun shareLocationWith(familyId: Long, on: Boolean) {
        val token = Prefs.orgToken; require(token.isNotBlank()) { "not enrolled" }
        // An older server has no such switch and goes by what the phone sends.
        try { post(baseUrl() + "/api/family/$familyId/share-location", buildJsonObject { put("enabled", on) }, token) } catch (e: ServerError) { if (e.code != 404) throw e }
    }

    /** Whether the person who set up Vigil again is who they say. False when there was nothing to answer any more. */
    suspend fun confirmReturn(familyId: Long, who: app.vigil.security.family.FamilyReturns.Someone, yes: Boolean): Result<Boolean> = io {
        val token = Prefs.orgToken; require(token.isNotBlank()) { "not enrolled" }
        try { post(baseUrl() + "/api/family/$familyId/confirm-return", buildJsonObject { put("deviceId", who.deviceId); put("confirm", yes); put("since", who.since) }, token); true }
        catch (e: ServerError) { if (e.code == 404) false else throw e }
    }

    suspend fun getMyFamilies(): Result<List<JsonObject>> = io {
        val token = Prefs.orgToken; require(token.isNotBlank()) { "not enrolled" }
        getList(baseUrl() + "/api/family/mine", token).map { it.jsonObject }
    }

    suspend fun getFamilyMembers(familyId: Long): Result<List<JsonObject>> = io {
        val token = Prefs.orgToken; require(token.isNotBlank()) { "not enrolled" }
        getList(baseUrl() + "/api/family/$familyId/members", token).map { it.jsonObject }
    }

    /** Enrolls an unenrolled device AND joins a family group in one server round-trip.
     * Used when a device receives a vigil://family/join deep link before it has an org token.
     * On success sets Prefs.orgToken / Prefs.orgName, activates license, and schedules sync. */
    suspend fun joinFamilyAndEnroll(ctx: Context, inviteToken: String, serverUrl: String): Result<String> = io {
        val url = serverUrl.trim().trimEnd('/')
        require(url.startsWith("https://")) { "Server URL must use https://" }
        val r = post(url + "/api/family/join-with-enroll", buildJsonObject {
            put("inviteToken", inviteToken)
            put("deviceUid", deviceUid(ctx)); put("edition", Edition.WIRE)
            put("name", Build.MODEL)
            put("model", "${Build.MANUFACTURER} ${Build.MODEL}")
            put("android", Build.VERSION.RELEASE)
            put("appVersion", BuildConfig.VERSION_NAME)
        }, proveAs = deviceUid(ctx))
        val token = r["token"]!!.jsonPrimitive.content
        useServer(ctx, url)
        // A family invite is not an organization's enrollment code: the phone stays the person's own.
        if (Edition.FULL) FleetCommandVerifier.setEnrollment(ctx, Enrollment.PERSONAL)
        Prefs.orgToken = token
        Prefs.orgName = r["orgName"]?.jsonPrimitive?.contentOrNull ?: ""
        r["policy"]?.let { applyPolicy(json.decodeFromJsonElement<OrgPolicy>(it)) }
        r["licenseKey"]?.jsonPrimitive?.contentOrNull?.let { issued ->
            Licensing.activate(issued).onSuccess {
                runCatching { confirmSeat(ctx, issued) }
            }
        }
        enrolled.value = true; lastError.value = null
        EventLog.add(EventKind.SYSTEM, Severity.INFO, "Enrolled via family invite", Prefs.orgName)
        schedule(ctx)
        r["familyName"]?.jsonPrimitive?.contentOrNull ?: "family group"
    }

    /** Public reports have no organization token, licence or device ID. Post only after preview and confirmation. */
    internal fun reportScamToServer(target: app.vigil.security.core.ReportTarget): Boolean {
        val address = BuildConfig.WEBSITE_URL.trimEnd('/') + "/api/scams/report"
        val result = post(address, target.payload())
        check(result["success"]?.jsonPrimitive?.contentOrNull == "true")
        return result["duplicate"]?.jsonPrimitive?.contentOrNull == "true"
    }

    /** Sends one AI answer the person flagged as harmful or wrong. Only that answer goes, and only after they confirm. Blocking. */
    fun reportAiAnswer(answer: String) {
        post(baseUrl() + "/api/assistant/report", buildJsonObject {
            put("answer", answer.take(4000)); put("appVersion", BuildConfig.VERSION_NAME); put("edition", Edition.WIRE)
        })
    }

    // Observations are advisory. Never propagate an email From address as a risky website.
    private fun sharedIndicator(e: SecurityEvent): JsonObject? {
        if (!policy.value.shareIndicators || e.severity < Severity.HIGH || EventLog.TAG_READ_ON_SCREEN in e.tags ||
            e.basis == WarningBasis.POLICY) return null
        val (type, key) = when (e.kind) {
            EventKind.EMAIL -> "host" to (FleetIndicators.mailDestination(e.tags) ?: return null)
            EventKind.LINK -> "host" to (FleetIndicators.destination(e.source) ?: return null)
            EventKind.CALL, EventKind.SMS -> "sender" to senderKey(e.source).takeIf(FleetIndicators::international).orEmpty()
            else -> return null
        }
        if (key.isEmpty() || (if (type == "host") isBlockedHost(key) else isBlockedSender(key))) return null
        return buildJsonObject { put("type", type); put("hash", sha256(key)); put("ts", e.ts) }
    }

    fun senderKey(sender: String): String = FleetIndicators.sender(sender, app.vigil.security.screening.NumberIntel::normalize)
    fun reportedSender(sender: String): Boolean = policy.value.let {
        it.shareIndicators && it.reportsUntil > System.currentTimeMillis() && it.reportedSenderHashes.isNotEmpty() &&
            sha256(senderKey(sender)) in it.reportedSenderHashes
    }
    fun reportedHost(host: String): Boolean = policy.value.let {
        it.shareIndicators && it.reportsUntil > System.currentTimeMillis() && it.reportedHostHashes.isNotEmpty() &&
            sha256(hostKey(host)) in it.reportedHostHashes
    }
    fun hostKey(host: String): String = host.trim().lowercase().trimEnd('.').removePrefix("www.")
    fun isBlockedSender(sender: String) = sender.isNotBlank() && policy.value.blockedSenderHashes.let { b -> sha256(senderKey(sender)) in b || sha256(sender) in b }
    fun isBlockedHost(host: String) = host.isNotBlank() && policy.value.blockedHostHashes.let { b -> sha256(hostKey(host)) in b || sha256(host) in b }
    /** When the org forbids disabling protections, toggles in the UI are locked. */
    fun locked(setting: String) = Edition.FULL && enrolled.value && !policy.value.allowUserDisable && policy.value.forceSettings[setting] == true

    private fun Context.hasRole() = runCatching { getSystemService(android.app.role.RoleManager::class.java).isRoleHeld(android.app.role.RoleManager.ROLE_CALL_SCREENING) }.getOrDefault(false)
}

class SyncWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        if (!Edition.FULL) return Result.success()
        val r = EnterpriseClient.sync(applicationContext)
        val e = r.exceptionOrNull()
        if (e is EnterpriseClient.PlanRequired) { EnterpriseClient.pauseForPlan(applicationContext, "org-sync"); return Result.success() }
        // Removed from the console or not recognized: retrying right away can't fix that (the next scheduled check-in still runs).
        if (e is EnterpriseClient.ServerError && (e.code == 401 || e.code == 403)) return Result.success()
        return if (r.isSuccess) Result.success() else Result.retry()
    }
}

class FamilyLocationWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        if (!Edition.FULL) return Result.success()
        if (!Licensing.has(Licensing.Feature.FAMILY_LOCATION)) { WorkManager.getInstance(applicationContext).cancelUniqueWork("family-location"); return Result.success() }
        // Same rule as the sharing service: no place goes out while this phone cannot show that it does.
        val visible = app.vigil.security.family.FamilyLocationService.noticeCanShow(applicationContext)
        if (Prefs.familyLocationSharing) app.vigil.security.family.FamilySharing.hold(applicationContext, !visible)
        if (!app.vigil.security.family.FamilySharing.mayShare(visible, sos = false)) return Result.success()
        val sent = EnterpriseClient.reportLocation(applicationContext, "family")
        if (sent.exceptionOrNull() is EnterpriseClient.PlanRequired) { EnterpriseClient.pauseForPlan(applicationContext, "family-location"); return Result.success() }
        val ok = sent.isSuccess
        runCatching { app.vigil.security.family.FamilySync.pull(applicationContext, force = true) }   // keep family members' positions current
        return if (ok) Result.success() else Result.retry()
    }
}

class LicenseValidationWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        EnterpriseClient.revalidateLicense(applicationContext)
        return Result.success()
    }
}
