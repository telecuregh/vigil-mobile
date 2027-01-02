package app.vigil.security.family

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import app.vigil.security.BuildConfig
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.enterprise.EnterpriseClient
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import javax.net.ssl.HttpsURLConnection

/** One alert about a family member who agreed to share scam alerts (or a crash). */
data class CaregiverAlert(val id: Long, val deviceName: String, val ts: Long, val severity: String, val kind: String, val title: String, val detail: String?, val acked: Boolean)
data class CaregiverState(val familyId: Long, val familyName: String, val myConsent: Boolean, val protectedNames: List<String>, val alerts: List<CaregiverAlert>)

/**
 * Caregiver mode. A person (typically an older parent) turns it on for THEIR OWN phone; from then on, high-risk scam
 * events (type + number, never message text) are shared with the other members of their Vigil family so someone can
 * step in before money moves. Nobody can switch it on for someone else, and turning it off stops sharing immediately.
 * Alerts reach caregivers within about 15 minutes (Android's background limit) and instantly while their app is open.
 */
object Caregiver {
    private val json = Json { ignoreUnknownKeys = true }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    internal fun http(method: String, path: String, body: JsonObject? = null): JsonElement =
        try { httpRaw(method, path, body) } catch (e: java.io.IOException) { throw if (e is EnterpriseClient.Offline) e else EnterpriseClient.Offline(e) }

    private fun httpRaw(method: String, path: String, body: JsonObject?): JsonElement {
        val token = Prefs.orgToken; require(token.isNotBlank()) { "This phone isn't connected to ShieldLark yet. Activate a license first." }
        val url = EnterpriseClient.baseUrl() + path
        require(url.startsWith("https://")) { "server URL must use https://" }
        val c = (java.net.URL(url).openObservedConnection("Caregiver service") as HttpsURLConnection).apply {
            requestMethod = method; connectTimeout = 10000; readTimeout = 15000
            setRequestProperty("Authorization", "Bearer $token"); setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}")
            if (body != null) { doOutput = true; setRequestProperty("Content-Type", "application/json") }
        }
        if (body != null) c.outputStream.use { it.write(body.toString().toByteArray()) }
        val text = (if (c.responseCode < 400) c.inputStream else c.errorStream)?.use { it.readBytes().toString(Charsets.UTF_8) } ?: "{}"
        val el = runCatching { json.parseToJsonElement(text) }.getOrElse { JsonObject(emptyMap()) }
        val err = (el as? JsonObject)?.get("error")?.jsonPrimitive?.contentOrNull ?: "HTTP ${c.responseCode}"
        if (c.responseCode == 402) throw EnterpriseClient.PlanRequired(err)
        if (c.responseCode >= 400) throw IllegalStateException(err)
        return el
    }

    private fun families(): List<Pair<Long, String>> =
        (http("GET", "/api/family/mine") as? JsonArray).orEmpty().map { it.jsonObject }.mapNotNull { o ->
            val id = o["id"]?.jsonPrimitive?.longOrNull ?: o["family_id"]?.jsonPrimitive?.longOrNull ?: return@mapNotNull null
            id to (o["name"]?.jsonPrimitive?.contentOrNull ?: "Family")
        }

    /** Fire-and-forget: called from EventLog for high-severity scam events when this person opted in. */
    fun reportAlert(severity: Severity, kind: String, title: String, number: String) {
        if (!app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.CAREGIVER)) return   // Family plan feature: nothing is sent on other plans
        scope.launch {
            runCatching {
                val sev = if (severity >= Severity.CRITICAL) "CRITICAL" else "HIGH"
                for ((id, _) in families()) http("POST", "/api/family/$id/caregiver/alert", buildJsonObject {
                    put("severity", sev); put("kind", kind); put("title", title.take(120)); if (number.isNotBlank()) put("detail", number.take(60))
                })
            }
        }
    }

    /** "Protection was turned off" notices: need sharing itself AND their own separate yes, on this person's own phone. */
    fun sharesProtection(): Boolean = app.vigil.security.edition.Edition.FULL && Prefs.caregiverShare && app.vigil.security.guardian.GuardianPrefs.tellFamily &&
        app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.CAREGIVER)

    /** Sends one such notice. Consent is checked again here, because the notice may have waited for a connection. */
    suspend fun reportProtection(kind: String, title: String, detail: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            if (sharesProtection()) for ((id, _) in families()) http("POST", "/api/family/$id/caregiver/alert", buildJsonObject {
                put("severity", "HIGH"); put("kind", kind.take(20)); put("title", title.take(120)); put("detail", detail.take(200))
            })
        }
    }

    /** Returns how many other phones can receive the alerts (one with the Google Play edition can't), or null when an older server doesn't say. */
    suspend fun setConsent(enabled: Boolean): Result<Int?> = withContext(Dispatchers.IO) {
        runCatching {
            val fams = families(); require(fams.isNotEmpty()) { "Join or create a family first (Family screen)." }
            val receivers = fams.map { (id, _) -> (http("POST", "/api/family/$id/caregiver/consent", buildJsonObject { put("enabled", enabled) }) as? JsonObject)?.get("receivers")?.jsonPrimitive?.intOrNull }
            Prefs.caregiverShare = enabled
            // Turning sharing off ends every kind of it; turning it on later does not bring the extra kind back by itself.
            if (!enabled) app.vigil.security.guardian.GuardianPrefs.tellFamily = false
            if (receivers.any { it == null }) null else receivers.sumOf { it ?: 0 }
        }
    }

    suspend fun load(): Result<List<CaregiverState>> = withContext(Dispatchers.IO) {
        runCatching {
            families().map { (id, name) ->
                val o = http("GET", "/api/family/$id/caregiver").jsonObject
                CaregiverState(id, name, o["myConsent"]?.jsonPrimitive?.booleanOrNull == true,
                    o["protectedMembers"]?.jsonArray.orEmpty().map { it.jsonObject["name"]?.jsonPrimitive?.contentOrNull ?: "Family member" },
                    o["alerts"]?.jsonArray.orEmpty().map { it.jsonObject }.map { a -> CaregiverAlert(
                        a["id"]!!.jsonPrimitive.long, a["device_name"]?.jsonPrimitive?.contentOrNull ?: "Family member", a["ts"]!!.jsonPrimitive.long,
                        a["severity"]?.jsonPrimitive?.contentOrNull ?: "HIGH", a["kind"]?.jsonPrimitive?.contentOrNull ?: "SCAM",
                        a["title"]?.jsonPrimitive?.contentOrNull ?: "Alert", a["detail"]?.jsonPrimitive?.contentOrNull, a["ack_by"] != null && a["ack_by"] !is JsonNull) })
            }
        }
    }

    suspend fun ack(familyId: Long, alertId: Long): Result<Unit> = withContext(Dispatchers.IO) { runCatching { http("POST", "/api/family/$familyId/caregiver/alerts/$alertId/ack", buildJsonObject { }); Unit } }

    suspend fun postDrive(summary: JsonObject): Result<Unit> = withContext(Dispatchers.IO) { runCatching { http("POST", "/api/family/drives", summary); Unit } }
    suspend fun postCrash(lat: Double?, lon: Double?, g: Float): Result<Long> = withContext(Dispatchers.IO) {
        runCatching { http("POST", "/api/family/crash", buildJsonObject { lat?.let { put("lat", it) }; lon?.let { put("lon", it) }; put("g", g.toDouble()) }).jsonObject["id"]!!.jsonPrimitive.long }
    }
    suspend fun resolveCrash(id: Long, needsHelp: Boolean): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching { http("POST", "/api/family/crash/$id/resolve", buildJsonObject { put("status", if (needsHelp) "help" else "ok") }); Unit }
    }
    suspend fun loadDrives(familyId: Long): Result<List<JsonObject>> = withContext(Dispatchers.IO) { runCatching { (http("GET", "/api/family/$familyId/drives") as JsonArray).map { it.jsonObject } } }
    suspend fun myFamilyIds(): Result<List<Pair<Long, String>>> = withContext(Dispatchers.IO) { runCatching { families() } }

    /** Called by the 15-minute worker: notifies THIS phone's owner of new alerts about people they look after. */
    fun pollAndNotify(ctx: Context) {
        // Caregiver alerts and remote help are Family plan features: no polling on other plans.
        if (!app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.CAREGIVER)) return
        runCatching { app.vigil.security.remote.RemoteHelp.checkPending(ctx) }
        if (!app.vigil.security.edition.Edition.FULL) return   // the Google Play edition asks only whether someone offers remote help
        val states = runCatching { families().map { (id, name) -> id to http("GET", "/api/family/$id/caregiver").jsonObject } }.getOrNull() ?: return
        val last = Prefs.caregiverLastAlertTs; var newest = last
        for ((_, o) in states) for (a in o["alerts"]?.jsonArray.orEmpty().map { it.jsonObject }) {
            val ts = a["ts"]!!.jsonPrimitive.long; if (ts <= last) continue; if (ts > newest) newest = ts
            if (a["ack_by"] != null && a["ack_by"] !is JsonNull) continue
            val who = a["device_name"]?.jsonPrimitive?.contentOrNull ?: "A family member"
            val crit = a["severity"]?.jsonPrimitive?.contentOrNull == "CRITICAL"
            Notifier.alert(ctx, "$who: ${a["title"]?.jsonPrimitive?.contentOrNull ?: "alert"}", a["detail"]?.jsonPrimitive?.contentOrNull ?: "Open ShieldLark to check in with them.", if (crit) Severity.CRITICAL else Severity.HIGH, route = "caregiver")
        }
        if (newest > last) Prefs.caregiverLastAlertTs = newest
    }
}

class CaregiverPollWorker(ctx: Context, p: androidx.work.WorkerParameters) : androidx.work.CoroutineWorker(ctx, p) {
    override suspend fun doWork(): Result {
        if (Prefs.orgToken.isBlank()) return Result.success()
        app.vigil.security.push.Push.register(applicationContext)
        return runCatching { withContext(Dispatchers.IO) { Caregiver.pollAndNotify(applicationContext) }; Result.success() }.getOrElse { Result.retry() }
    }
    companion object {
        fun schedule(ctx: Context) {
            val req = androidx.work.PeriodicWorkRequestBuilder<CaregiverPollWorker>(15, java.util.concurrent.TimeUnit.MINUTES)
                .setConstraints(androidx.work.Constraints.Builder().setRequiredNetworkType(androidx.work.NetworkType.CONNECTED).build()).build()
            androidx.work.WorkManager.getInstance(ctx).enqueueUniquePeriodicWork("vigil_caregiver_poll", androidx.work.ExistingPeriodicWorkPolicy.KEEP, req)
        }
    }
}
