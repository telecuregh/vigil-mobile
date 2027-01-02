package app.vigil.security.family

import android.content.Context
import android.util.Log
import app.vigil.security.core.Prefs
import kotlinx.serialization.json.*

/**
 * Connects the Family Location map to the real family group on the Vigil server:
 *  - pulls the latest position of every family member who shares location (so the map and the
 *    "who is at Home / School" view show other phones, not just this one);
 *  - shared zones are managed separately by family and remote ID, never by label or proximity.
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
                    if (existing == null) FamilyLocationStore.addMember(FamilyMember(id = memberId, name = name, phone = phone, sharingConsent = false))
                    else if (existing.name != name || existing.phone != phone || existing.sharingConsent) FamilyLocationStore.updateMember(existing.copy(name = name, phone = phone, sharingConsent = false))
                    val last = FamilyLocationStore.getLatestLocation(memberId)
                    if (last == null || ts > last.timestamp) {
                        val far = last == null || kotlin.math.abs(last.latitude - lat) + kotlin.math.abs(last.longitude - lon) > 0.0005
                        val addr = if (far) runCatching { kotlinx.coroutines.runBlocking { FamilyLocationStore.reverseGeocode(ctx, lat, lon) } }.getOrDefault("") else last?.address.orEmpty()
                        val p = LocationPoint(memberId = memberId, latitude = lat, longitude = lon,
                            accuracy = o["accuracy_m"]?.jsonPrimitive?.floatOrNull ?: 0f, address = addr, timestamp = ts)
                        FamilyLocationStore.insertLocation(p)
                        // Only a shared copy is evaluated by the server. Local zones must notify here.
                        GeofenceManager.checkLocation(ctx, p, notify = true)
                    }
                }
            }
        } catch (t: Throwable) { Log.d(TAG, "pull failed: ${t.message}") }
    }

    data class SharedZone(val id: Long, val name: String, val latitude: Double, val longitude: Double, val radius: Int) {
        fun matches(g: Geofence) = name == g.name && latitude == g.latitude && longitude == g.longitude &&
            radius == g.radiusMeters.toInt().coerceAtLeast(50)
        val description get() = "$name · $latitude, $longitude · $radius m"
    }
    data class Audience(val id: Long, val name: String, val zones: List<SharedZone>)

    fun audiences(): List<Audience> {
        val families = Caregiver.http("GET", "/api/family/mine").jsonArray
        return families.mapNotNull { entry ->
            val o = entry.jsonObject
            if (o["isOwner"]?.jsonPrimitive?.booleanOrNull != true && o["role"]?.jsonPrimitive?.contentOrNull != "admin") return@mapNotNull null
            val id = o.getValue("id").jsonPrimitive.long
            val zones = Caregiver.http("GET", "/api/family/$id/geofences").jsonArray.map {
                val z = it.jsonObject
                SharedZone(z.getValue("id").jsonPrimitive.long, z.getValue("name").jsonPrimitive.content,
                    z.getValue("lat").jsonPrimitive.double, z.getValue("lon").jsonPrimitive.double,
                    z.getValue("radius_m").jsonPrimitive.int)
            }
            Audience(id, o.getValue("name").jsonPrimitive.content, zones)
        }
    }

    fun publish(familyId: Long, g: Geofence): Long {
        val response = Caregiver.http("POST", "/api/family/$familyId/geofences", buildJsonObject {
            put("name", g.name); put("lat", g.latitude); put("lon", g.longitude); put("radiusM", g.radiusMeters.toInt().coerceAtLeast(50))
            put("alertOnEnter", g.alertOnEnter); put("alertOnExit", g.alertOnExit)
        })
        return response.jsonObject.getValue("id").jsonPrimitive.long
    }

    fun unpublish(familyId: Long, zoneId: Long) {
        Caregiver.http("POST", "/api/family/$familyId/geofences/$zoneId/delete")
    }
}
