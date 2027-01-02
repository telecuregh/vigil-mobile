package app.vigil.security.remote

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import app.vigil.security.BuildConfig
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.enterprise.EnterpriseClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import java.io.ByteArrayOutputStream
import javax.net.ssl.HttpsURLConnection

/** [unattendedControl]: with unattended access, whether the other phone approved control (false = view only). */
data class HelpableMember(val deviceId: Long, val name: String, val familyName: String, val unattended: Boolean = false, val unattendedControl: Boolean = false)
/** A family phone and what THIS phone lets it do unattended. [expiresAt] = when the approval runs out (0 = none). */
data class UnattendedDevice(val deviceId: Long, val name: String, val allowed: Boolean, val control: Boolean = false, val expiresAt: Long = 0)
/** [control] = the helper ASKED for control; the owner still chooses on the Allow screen. */
data class PendingHelp(val id: Long, val helperName: String, val control: Boolean)
/** What the helper got back after asking. [note] is set when unattended access was paused and the person has to allow it instead. */
data class HelpRequest(val id: Long, val unattended: Boolean, val note: String?)
/** A session as the server sees it. [control] is what was actually allowed, which can be less than what was asked. */
data class SessionState(val status: String, val control: Boolean)
/** Unattended access is paused for a family (one helper took control of too many phones too fast). */
data class FamilyPause(val familyId: Long, val familyName: String, val reason: String, val by: String, val canResume: Boolean)
class Frame(val seq: Int, val jpeg: ByteArray, val w: Int, val h: Int)

/**
 * Remote help between family members. Rules that never bend: the helped person turns it on themselves, approves EVERY
 * session on their own phone and chooses there whether the helper may only look or may also control, approves Android's
 * screen-sharing dialog, sees a notification with Stop for the whole session, and it ends by itself after 15 minutes
 * (sooner if either side goes quiet). Screens go through the server in memory only.
 */
object RemoteHelp {
    private val json = Json { ignoreUnknownKeys = true }

    private fun open(method: String, path: String, contentType: String? = null, extra: Map<String, String> = emptyMap(), readMs: Int = 15000): HttpsURLConnection {
        val token = Prefs.orgToken; require(token.isNotBlank()) { "This phone isn't connected to ShieldLark yet. Activate a license first." }
        val url = EnterpriseClient.baseUrl() + path
        require(url.startsWith("https://")) { "server URL must use https://" }
        return (java.net.URL(url).openObservedConnection("Remote support") as HttpsURLConnection).apply {
            requestMethod = method; connectTimeout = 10000; readTimeout = readMs
            setRequestProperty("Authorization", "Bearer $token"); setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}")
            contentType?.let { setRequestProperty("Content-Type", it) }; extra.forEach { (k, v) -> setRequestProperty(k, v) }
        }
    }
    private fun readAll(c: HttpsURLConnection): ByteArray = (if (c.responseCode < 400) c.inputStream else c.errorStream)?.use { it.readBytes() } ?: ByteArray(0)
    private fun call(method: String, path: String, body: JsonObject? = null): JsonElement {
        val c = open(method, path, if (body != null) "application/json" else null)
        if (body != null) { c.doOutput = true; c.outputStream.use { it.write(body.toString().toByteArray()) } }
        val text = readAll(c).toString(Charsets.UTF_8)
        val el = runCatching { json.parseToJsonElement(text) }.getOrElse { JsonNull }
        if (c.responseCode >= 400) throw IllegalStateException((el as? JsonObject)?.get("error")?.jsonPrimitive?.contentOrNull ?: "HTTP ${c.responseCode}")
        return el
    }

    // ---- the person being helped ----
    suspend fun getConsent(): Result<Boolean> = withContext(Dispatchers.IO) { runCatching { call("GET", "/api/remote/consent").jsonObject["enabled"]?.jsonPrimitive?.boolean ?: false } }
    suspend fun setConsent(on: Boolean): Result<Unit> = withContext(Dispatchers.IO) { runCatching { call("POST", "/api/remote/consent", buildJsonObject { put("enabled", on) }); Unit } }
    suspend fun pending(): Result<PendingHelp?> = withContext(Dispatchers.IO) { runCatching {
        (call("GET", "/api/remote/pending") as? JsonObject)?.takeIf { (it["unattended"]?.jsonPrimitive?.intOrNull ?: 0) == 0 }?.let { PendingHelp(it["id"]!!.jsonPrimitive.long, it["helper_name"]?.jsonPrimitive?.contentOrNull ?: "A family member", (it["control"]?.jsonPrimitive?.intOrNull ?: 0) == 1) }
    } }
    /** The owner's answer. [control] is their explicit choice: true only for "View and control". Returns what the server
     *  recorded as allowed (control is never more than what the helper asked for). */
    suspend fun respond(id: Long, accept: Boolean, control: Boolean = false): Result<Boolean> = withContext(Dispatchers.IO) { runCatching {
        val r = call("POST", "/api/remote/$id/respond", buildJsonObject { put("accept", accept); put("control", accept && control) })
        (r as? JsonObject)?.get("control")?.jsonPrimitive?.booleanOrNull == true
    } }
    suspend fun stop(id: Long) = withContext(Dispatchers.IO) { runCatching { call("POST", "/api/remote/$id/stop", buildJsonObject { }) } }

    /** Uploads one screen image; returns the taps/swipes waiting for this phone, or null if the session is over. */
    fun uploadFrame(id: Long, jpeg: ByteArray, w: Int, h: Int): List<JsonObject>? {
        val c = open("POST", "/api/remote/$id/frame", "image/jpeg", mapOf("X-W" to "$w", "X-H" to "$h"))
        c.doOutput = true; c.outputStream.use { it.write(jpeg) }
        val el = runCatching { json.parseToJsonElement(readAll(c).toString(Charsets.UTF_8)).jsonObject }.getOrNull() ?: return null
        if (c.responseCode >= 400 || el["status"]?.jsonPrimitive?.contentOrNull != "active") return null
        return el["events"]?.jsonArray.orEmpty().map { it.jsonObject }
    }

    /** Called from the poll worker / push: if someone is asking to help this phone, show a prompt notification. */
    fun checkPending(ctx: Context) {
        val p = runCatching { call("GET", "/api/remote/pending") as? JsonObject }.getOrNull() ?: return
        val who = p["helper_name"]?.jsonPrimitive?.contentOrNull ?: "A family member"
        if ((p["unattended"]?.jsonPrimitive?.intOrNull ?: 0) == 1) {
            // The Google Play edition never opens this phone to anyone without a tap on Allow, whatever the server says.
            if (!app.vigil.security.edition.Edition.FULL) { p["id"]?.jsonPrimitive?.longOrNull?.let { runCatching { call("POST", "/api/remote/$it/stop", buildJsonObject { }) } }; return }
            // The phone decides for itself whether this helper may connect (UnattendedStream checks its own list).
            p["id"]?.jsonPrimitive?.longOrNull?.let { UnattendedStream.start(ctx, it, who, p["helper_device_id"]?.jsonPrimitive?.longOrNull, (p["control"]?.jsonPrimitive?.intOrNull ?: 0) == 1) }
            return
        }
        Notifier.alert(ctx, "$who wants to help with your phone", "Tap to review. Nothing is shared unless you allow it.", Severity.HIGH, route = "remotehelp", id = app.vigil.security.core.NoticeIds.REMOTE_ASK)
    }

    // ---- unattended access (set on the phone that will be reached) ----
    suspend fun unattendedList(): Result<List<UnattendedDevice>> = withContext(Dispatchers.IO) { runCatching {
        (call("GET", "/api/remote/unattended") as? JsonArray).orEmpty().map { it.jsonObject }.map {
            UnattendedDevice(it["device_id"]!!.jsonPrimitive.long, it["name"]?.jsonPrimitive?.contentOrNull ?: "Phone", (it["allowed"]?.jsonPrimitive?.intOrNull ?: 0) == 1,
                (it["control"]?.jsonPrimitive?.intOrNull ?: 0) == 1, it["expires_at"]?.jsonPrimitive?.longOrNull ?: 0L)
        } } }
    /**
     * Approves (or confirms again, or removes) one helper phone for unattended access to THIS phone. [control] false = the
     * helper may only look. The approval is also written to this phone's own list, which is what an incoming connection
     * is checked against; both the server's copy and this phone's copy end after 30 days.
     */
    suspend fun setUnattended(ctx: Context, helperDeviceId: Long, name: String, enabled: Boolean, control: Boolean): Result<Unit> = withContext(Dispatchers.IO) { runCatching {
        // Taking access away is recorded on this phone first, so it holds even if the server can't be reached.
        if (!enabled) UnattendedStream.revokeLocally(ctx, helperDeviceId)
        call("POST", "/api/remote/unattended", buildJsonObject { put("helperDeviceId", helperDeviceId); put("enabled", enabled); if (enabled) put("control", control) })
        if (enabled) UnattendedStream.approveLocally(ctx, helperDeviceId, name, control)
        Unit } }

    /** Families of this phone where unattended access is paused right now (empty when none). */
    suspend fun pauses(): Result<List<FamilyPause>> = withContext(Dispatchers.IO) { runCatching {
        (call("GET", "/api/remote/brake") as? JsonArray).orEmpty().map { it.jsonObject }.map {
            FamilyPause(it["familyId"]!!.jsonPrimitive.long, it["familyName"]?.jsonPrimitive?.contentOrNull ?: "Family", it["reason"]?.jsonPrimitive?.contentOrNull ?: "",
                it["by"]?.jsonPrimitive?.contentOrNull ?: "A family member", it["canResume"]?.jsonPrimitive?.booleanOrNull == true)
        } } }
    suspend fun resume(familyId: Long): Result<Unit> = withContext(Dispatchers.IO) { runCatching { call("POST", "/api/remote/brake/resume", buildJsonObject { put("familyId", familyId) }); Unit } }

    // ---- the helper ----
    suspend fun helpable(): Result<List<HelpableMember>> = withContext(Dispatchers.IO) { runCatching {
        (call("GET", "/api/remote/helpable") as? JsonArray).orEmpty().map { it.jsonObject }.map {
            HelpableMember(it["device_id"]!!.jsonPrimitive.long, it["name"]?.jsonPrimitive?.contentOrNull ?: "Phone", it["family_name"]?.jsonPrimitive?.contentOrNull ?: "Family",
                (it["unattended"]?.jsonPrimitive?.intOrNull ?: 0) == 1, (it["unattended_control"]?.jsonPrimitive?.intOrNull ?: 0) == 1)
        } } }
    suspend fun request(target: Long, control: Boolean): Result<HelpRequest> = withContext(Dispatchers.IO) { runCatching {
        // attended: the other person must tap Allow, also when they approved this phone in advance.
        val o = call("POST", "/api/remote/request", buildJsonObject { put("targetDeviceId", target); put("control", control); if (!app.vigil.security.edition.Edition.FULL) put("attended", true) }).jsonObject
        val open = o["unattended"]?.jsonPrimitive?.booleanOrNull == true
        if (!app.vigil.security.edition.EditionRules.mayConnect(open, app.vigil.security.edition.Edition.FULL)) {
            runCatching { call("POST", "/api/remote/${o["id"]!!.jsonPrimitive.long}/stop", buildJsonObject { }) }
            throw IllegalStateException("That phone is set up to open without asking, which this edition of ShieldLark doesn't do. Nothing was opened.")
        }
        HelpRequest(o["id"]!!.jsonPrimitive.long, o["unattended"]?.jsonPrimitive?.booleanOrNull == true, if (o["held"]?.jsonPrimitive?.booleanOrNull == true) o["reason"]?.jsonPrimitive?.contentOrNull else null) } }
    suspend fun status(id: Long): Result<SessionState> = withContext(Dispatchers.IO) { runCatching {
        val o = call("GET", "/api/remote/$id").jsonObject
        SessionState(o["status"]?.jsonPrimitive?.contentOrNull ?: "ended", o["control"]?.jsonPrimitive?.booleanOrNull == true) } }
    /** Long-polls for a newer screen. null = nothing new yet; throws when the session has ended. */
    suspend fun nextFrame(id: Long, after: Int): Frame? = withContext(Dispatchers.IO) {
        val c = open("GET", "/api/remote/$id/frame?after=$after", readMs = 15000)
        when (c.responseCode) {
            200 -> Frame(c.getHeaderField("X-Seq")?.toIntOrNull() ?: (after + 1), readAll(c), c.getHeaderField("X-W")?.toIntOrNull() ?: 0, c.getHeaderField("X-H")?.toIntOrNull() ?: 0)
            204 -> { readAll(c); null }
            else -> { readAll(c); throw IllegalStateException("ended") }
        }
    }
    suspend fun input(id: Long, ev: JsonObject): Result<Unit> = withContext(Dispatchers.IO) { runCatching { call("POST", "/api/remote/$id/input", ev); Unit } }
}
