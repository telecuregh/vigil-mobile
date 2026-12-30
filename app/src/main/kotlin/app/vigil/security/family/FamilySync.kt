package app.vigil.security.family

import android.content.Context
import android.util.Log
import app.vigil.security.core.Prefs
import kotlinx.serialization.json.*

/**
 * Connects the Family Location map to the real family group on the Vigil server:
 *  - pulls the latest position of every family member who shares location (so the map and the
 *    "who is at Home / School" view show other phones, not just this one);
 *  - copies this phone's geofences to the family so the server can alert everyone when someone
 *    arrives or leaves, even while this phone is idle.
 * Members are identified by their family device id ("dev-<id>"), so repeated pulls update one entry.
 */
object FamilySync {
    private const val TAG = "FamilySync"
    @Volatile private var lastPull = 0L
    @Volatile private var profileSent = ""

    /** Members currently streaming live (memberId -> live until, epoch ms). */
    val liveUntil = kotlinx.coroutines.flow.MutableStateFlow<Map<String, Long>>(emptyMap())

    /** Sends this person's family display name to the server (once per change). */
    fun syncProfile() {
        val name = Prefs.familyDisplayName.trim()
        val phone = Prefs.ownNumber.trim()
        val sig = "$name|$phone"
        if (name.isBlank() || sig == profileSent || Prefs.orgToken.isBlank()) return
        runCatching { Caregiver.http("POST", "/api/family/profile", buildJsonObject { put("displayName", name); put("phone", phone) }); profileSent = sig }
    }

    /** Asks a family member's phone to share every few seconds for the next 5 minutes (someone is watching). */
    fun requestLive(memberId: String): Boolean {
        val devId = memberId.removePrefix("dev-").toLongOrNull() ?: return false
        if (Prefs.orgToken.isBlank()) return false
        return runCatching {
            var ok = false
            for ((famId, _) in familyIds()) {
                val r = runCatching { Caregiver.http("POST", "/api/family/$famId/live/$devId") as? JsonObject }.getOrNull() ?: continue
                r["liveUntil"]?.jsonPrimitive?.longOrNull?.let { liveUntil.value = liveUntil.value + (memberId to it) }
                ok = true; break
            }
            ok
        }.getOrDefault(false)
    }

    private fun familyIds(): List<Pair<Long, Boolean>> =
        (Caregiver.http("GET", "/api/family/mine") as? JsonArray).orEmpty().mapNotNull { e ->
            val o = e.jsonObject
            val id = o["id"]?.jsonPrimitive?.longOrNull ?: return@mapNotNull null
            val admin = o["isOwner"]?.jsonPrimitive?.booleanOrNull == true || o["role"]?.jsonPrimitive?.contentOrNull == "admin"
            id to admin
        }

    /** Pulls family members' latest locations. Cheap; call when the map is open or after this phone reports. */
    fun pull(ctx: Context, force: Boolean = false) {
        if (Prefs.orgToken.isBlank()) return
        val now = System.currentTimeMillis()
        if (!force && now - lastPull < 30_000) return
        lastPull = now
        syncProfile()
        try {
            for ((famId, _) in familyIds()) {
                val arr = Caregiver.http("GET", "/api/family/$famId/locations") as? JsonArray ?: continue
                for (e in arr) {
                    val o = e.jsonObject
                    val devId = o["device_id"]?.jsonPrimitive?.longOrNull ?: continue
                    val lat = o["lat"]?.jsonPrimitive?.doubleOrNull ?: continue
                    val lon = o["lon"]?.jsonPrimitive?.doubleOrNull ?: continue
                    val ts = o["ts"]?.jsonPrimitive?.longOrNull ?: continue
                    val name = o["name"]?.jsonPrimitive?.contentOrNull ?: "Family member"
                    val memberId = "dev-$devId"
                    o["live_until"]?.jsonPrimitive?.longOrNull?.let { liveUntil.value = liveUntil.value + (memberId to it) }
                    val phone = o["phone"]?.jsonPrimitive?.contentOrNull.orEmpty()
                    val existing = FamilyLocationStore.getMember(memberId)
                    if (existing == null) FamilyLocationStore.addMember(FamilyMember(id = memberId, name = name, phone = phone, sharingConsent = true))
                    else if (existing.name != name || existing.phone != phone) FamilyLocationStore.updateMember(existing.copy(name = name, phone = phone))
                    val last = FamilyLocationStore.getLatestLocation(memberId)
                    if (last == null || ts > last.timestamp) {
                        val far = last == null || kotlin.math.abs(last.latitude - lat) + kotlin.math.abs(last.longitude - lon) > 0.0005
                        val addr = if (far) runCatching { kotlinx.coroutines.runBlocking { FamilyLocationStore.reverseGeocode(ctx, lat, lon) } }.getOrDefault("") else last?.address.orEmpty()
                        val p = LocationPoint(memberId = memberId, latitude = lat, longitude = lon,
                            accuracy = o["accuracy_m"]?.jsonPrimitive?.floatOrNull ?: 0f, address = addr, timestamp = ts)
                        FamilyLocationStore.insertLocation(p)
                        // Updates the "inside Home / School" view; the server sends the arrive/leave alerts.
                        GeofenceManager.checkLocation(ctx, p, notify = false)
                    }
                }
            }
        } catch (t: Throwable) { Log.d(TAG, "pull failed: ${t.message}") }
    }

    /** Copies a geofence to every family this phone administers (server alerts the whole family on crossings). */
    fun pushGeofence(g: Geofence) {
        if (Prefs.orgToken.isBlank()) return
        runCatching {
            for ((famId, admin) in familyIds()) if (admin) Caregiver.http("POST", "/api/family/$famId/geofences", buildJsonObject {
                put("name", g.name); put("lat", g.latitude); put("lon", g.longitude); put("radiusM", g.radiusMeters.toInt().coerceAtLeast(50))
                put("alertOnEnter", g.alertOnEnter); put("alertOnExit", g.alertOnExit)
            })
        }.onFailure { Log.d(TAG, "geofence push failed: ${it.message}") }
    }

    /** Removes the matching server geofence (same name and spot). */
    fun deleteGeofence(g: Geofence) {
        if (Prefs.orgToken.isBlank()) return
        runCatching {
            for ((famId, admin) in familyIds()) {
                if (!admin) continue
                val list = Caregiver.http("GET", "/api/family/$famId/geofences") as? JsonArray ?: continue
                list.map { it.jsonObject }.filter {
                    it["name"]?.jsonPrimitive?.contentOrNull == g.name &&
                        kotlin.math.abs((it["lat"]?.jsonPrimitive?.doubleOrNull ?: 0.0) - g.latitude) < 1e-4 &&
                        kotlin.math.abs((it["lon"]?.jsonPrimitive?.doubleOrNull ?: 0.0) - g.longitude) < 1e-4
                }.forEach { f -> f["id"]?.jsonPrimitive?.longOrNull?.let { Caregiver.http("POST", "/api/family/$famId/geofences/$it/delete") } }
            }
        }.onFailure { Log.d(TAG, "geofence delete failed: ${it.message}") }
    }
}
