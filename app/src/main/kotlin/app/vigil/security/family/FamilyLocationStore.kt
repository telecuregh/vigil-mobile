package app.vigil.security.family

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import java.util.UUID

// ── Data classes ────────────────────────────────────────────────────────────────

data class FamilyMember(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val phone: String,
    val deviceToken: String = UUID.randomUUID().toString(),
    val avatarColor: Long = AVATAR_COLORS.random(),
    /** True only after the member (or the user, for themselves) has actually agreed to share. Defaults to false. */
    val sharingConsent: Boolean = false,
    val addedAt: Long = System.currentTimeMillis(),
    val isSelf: Boolean = false,
) {
    companion object {
        val AVATAR_COLORS = listOf(
            0xFF4FC3F7, 0xFFAED581, 0xFFFFB74D, 0xFFE57373,
            0xFF9575CD, 0xFF4DD0E1, 0xFFF06292, 0xFFFFD54F,
            0xFF81C784, 0xFFBA68C8, 0xFF7986CB, 0xFFFF8A65,
        )
    }
}

/** Live-map imports are never an address book. Even an older imported member with consent=true
 * needs a separately selected SOS contact before receiving emergency texts. */
internal fun FamilyMember.receivesSos() = !isSelf && !id.startsWith("dev-") && phone.isNotBlank() && sharingConsent

data class LocationPoint(
    val id: Long = 0,
    val memberId: String,
    val latitude: Double,
    val longitude: Double,
    val altitude: Double = 0.0,
    val accuracy: Float = 0f,
    val speed: Float = 0f,           // m/s
    val bearing: Float = 0f,
    val batteryPct: Int = -1,
    val isCharging: Boolean = false,
    val address: String = "",
    val timestamp: Long = System.currentTimeMillis(),
)

data class Geofence(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val latitude: Double,
    val longitude: Double,
    val radiusMeters: Float = 200f,
    val icon: String = "home",       // home | school | work | gym | custom
    val alertOnEnter: Boolean = true,
    val alertOnExit: Boolean = true,
    val alertForMembers: Set<String> = emptySet(), // empty = all members
    val enabled: Boolean = true,
    val createdAt: Long = System.currentTimeMillis(),
)

enum class GeofenceEvent { ENTER, EXIT, DWELL }

data class GeofenceTransition(
    val id: Long = 0,
    val geofenceId: String,
    val memberId: String,
    val event: GeofenceEvent,
    val latitude: Double,
    val longitude: Double,
    val timestamp: Long = System.currentTimeMillis(),
)

// ── SQLite helper ───────────────────────────────────────────────────────────────

private class DbHelper(ctx: Context) : SQLiteOpenHelper(ctx, "family_location.db", null, 3) {
    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("""
            CREATE TABLE members (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                phone TEXT NOT NULL,
                device_token TEXT NOT NULL,
                avatar_color INTEGER NOT NULL,
                sharing_consent INTEGER NOT NULL DEFAULT 1,
                added_at INTEGER NOT NULL,
                is_self INTEGER NOT NULL DEFAULT 0
            )
        """)
        db.execSQL("""
            CREATE TABLE locations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                member_id TEXT NOT NULL,
                latitude REAL NOT NULL,
                longitude REAL NOT NULL,
                altitude REAL NOT NULL DEFAULT 0,
                accuracy REAL NOT NULL DEFAULT 0,
                speed REAL NOT NULL DEFAULT 0,
                bearing REAL NOT NULL DEFAULT 0,
                battery_pct INTEGER NOT NULL DEFAULT -1,
                is_charging INTEGER NOT NULL DEFAULT 0,
                address TEXT NOT NULL DEFAULT '',
                timestamp INTEGER NOT NULL,
                FOREIGN KEY(member_id) REFERENCES members(id) ON DELETE CASCADE
            )
        """)
        db.execSQL("CREATE INDEX idx_loc_member ON locations(member_id)")
        db.execSQL("CREATE INDEX idx_loc_ts ON locations(timestamp)")
        db.execSQL("""
            CREATE TABLE geofences (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                latitude REAL NOT NULL,
                longitude REAL NOT NULL,
                radius_meters REAL NOT NULL DEFAULT 200,
                icon TEXT NOT NULL DEFAULT 'home',
                alert_enter INTEGER NOT NULL DEFAULT 1,
                alert_exit INTEGER NOT NULL DEFAULT 1,
                alert_members TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            )
        """)
        db.execSQL("""
            CREATE TABLE geofence_transitions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                geofence_id TEXT NOT NULL,
                member_id TEXT NOT NULL,
                event TEXT NOT NULL,
                latitude REAL NOT NULL,
                longitude REAL NOT NULL,
                timestamp INTEGER NOT NULL,
                FOREIGN KEY(geofence_id) REFERENCES geofences(id) ON DELETE CASCADE,
                FOREIGN KEY(member_id) REFERENCES members(id) ON DELETE CASCADE
            )
        """)
        db.execSQL("CREATE INDEX idx_gt_ts ON geofence_transitions(timestamp)")
    }

    override fun onUpgrade(db: SQLiteDatabase, old: Int, new: Int) {
        if (old < 2) {
            db.execSQL("ALTER TABLE locations ADD COLUMN altitude REAL NOT NULL DEFAULT 0")
            db.execSQL("ALTER TABLE locations ADD COLUMN bearing REAL NOT NULL DEFAULT 0")
        }
        if (old < 3) {
            db.execSQL("""
                CREATE TABLE IF NOT EXISTS geofence_transitions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    geofence_id TEXT NOT NULL,
                    member_id TEXT NOT NULL,
                    event TEXT NOT NULL,
                    latitude REAL NOT NULL,
                    longitude REAL NOT NULL,
                    timestamp INTEGER NOT NULL
                )
            """)
            db.execSQL("CREATE INDEX IF NOT EXISTS idx_gt_ts ON geofence_transitions(timestamp)")
        }
    }

    override fun onConfigure(db: SQLiteDatabase) {
        db.setForeignKeyConstraintsEnabled(true)
    }
}

// ── Store (singleton) ───────────────────────────────────────────────────────────

object FamilyLocationStore {
    private lateinit var db: DbHelper
    private val _members = MutableStateFlow<List<FamilyMember>>(emptyList())
    val members: StateFlow<List<FamilyMember>> get() = _members
    private val _geofences = MutableStateFlow<List<Geofence>>(emptyList())
    val geofences: StateFlow<List<Geofence>> get() = _geofences

    @Volatile private var ready = false

    fun init(ctx: Context) {
        db = DbHelper(ctx.applicationContext)
        ready = true
        refreshMembers()
        refreshGeofences()
    }

    /** DB access must never crash the UI or the location service: failures return the default and are logged. */
    private inline fun <T> safe(default: T, block: () -> T): T {
        if (!ready) return default
        return try { block() } catch (e: Exception) { android.util.Log.e("FamilyStore", "DB operation failed", e); default }
    }

    /** The local "me" row, created on first use. Sharing consent is on for yourself: you are the one turning sharing on. */
    @Synchronized
    fun ensureSelf(name: String = "Me", phone: String = ""): FamilyMember {
        getSelf()?.let { return it }
        val me = FamilyMember(name = name, phone = phone, isSelf = true, sharingConsent = true)
        addMember(me)
        return me
    }

    // ── Members ─────────────────────────────────────────────────────────────────

    fun addMember(m: FamilyMember) {
        val cv = ContentValues().apply {
            put("id", m.id); put("name", m.name); put("phone", m.phone)
            put("device_token", m.deviceToken); put("avatar_color", m.avatarColor)
            put("sharing_consent", if (m.sharingConsent) 1 else 0)
            put("added_at", m.addedAt); put("is_self", if (m.isSelf) 1 else 0)
        }
        safe(Unit) { db.writableDatabase.insertWithOnConflict("members", null, cv, SQLiteDatabase.CONFLICT_REPLACE) }
        refreshMembers()
    }

    fun updateMember(m: FamilyMember) {
        val cv = ContentValues().apply {
            put("name", m.name); put("phone", m.phone)
            put("sharing_consent", if (m.sharingConsent) 1 else 0)
            put("avatar_color", m.avatarColor)
        }
        safe(Unit) { db.writableDatabase.update("members", cv, "id=?", arrayOf(m.id)) }
        refreshMembers()
    }

    fun removeMember(id: String) {
        safe(Unit) {
            db.writableDatabase.delete("members", "id=?", arrayOf(id))
            db.writableDatabase.delete("locations", "member_id=?", arrayOf(id))
        }
        refreshMembers()
    }

    fun getMember(id: String): FamilyMember? = safe(null) {
        db.readableDatabase.rawQuery("SELECT * FROM members WHERE id=?", arrayOf(id)).use { c ->
            if (c.moveToFirst()) cursorToMember(c) else null
        }
    }

    fun getSelf(): FamilyMember? = safe(null) {
        db.readableDatabase.rawQuery("SELECT * FROM members WHERE is_self=1 LIMIT 1", null).use { c ->
            if (c.moveToFirst()) cursorToMember(c) else null
        }
    }

    fun getMemberByToken(token: String): FamilyMember? = safe(null) {
        db.readableDatabase.rawQuery("SELECT * FROM members WHERE device_token=?", arrayOf(token)).use { c ->
            if (c.moveToFirst()) cursorToMember(c) else null
        }
    }

    private fun refreshMembers() {
        _members.value = safe(_members.value) {
            val list = mutableListOf<FamilyMember>()
            db.readableDatabase.rawQuery("SELECT * FROM members ORDER BY is_self DESC, name ASC", null).use { c ->
                while (c.moveToNext()) list += cursorToMember(c)
            }
            list
        }
    }

    private fun cursorToMember(c: android.database.Cursor) = FamilyMember(
        id = c.getString(c.getColumnIndexOrThrow("id")),
        name = c.getString(c.getColumnIndexOrThrow("name")),
        phone = c.getString(c.getColumnIndexOrThrow("phone")),
        deviceToken = c.getString(c.getColumnIndexOrThrow("device_token")),
        avatarColor = c.getLong(c.getColumnIndexOrThrow("avatar_color")),
        sharingConsent = c.getInt(c.getColumnIndexOrThrow("sharing_consent")) == 1,
        addedAt = c.getLong(c.getColumnIndexOrThrow("added_at")),
        isSelf = c.getInt(c.getColumnIndexOrThrow("is_self")) == 1,
    )

    // ── Locations ───────────────────────────────────────────────────────────────

    fun insertLocation(loc: LocationPoint) {
        val cv = ContentValues().apply {
            put("member_id", loc.memberId); put("latitude", loc.latitude)
            put("longitude", loc.longitude); put("altitude", loc.altitude)
            put("accuracy", loc.accuracy); put("speed", loc.speed)
            put("bearing", loc.bearing); put("battery_pct", loc.batteryPct)
            put("is_charging", if (loc.isCharging) 1 else 0)
            put("address", loc.address); put("timestamp", loc.timestamp)
        }
        safe(Unit) { db.writableDatabase.insert("locations", null, cv) }
        _locationTick.value = _locationTick.value + 1
    }

    private val _locationTick = MutableStateFlow(0)
    /** Increments on every stored fix, so screens can re-query the latest position / history. */
    val locationTick: StateFlow<Int> get() = _locationTick

    fun getLatestLocation(memberId: String): LocationPoint? = safe(null) {
        db.readableDatabase.rawQuery(
            "SELECT * FROM locations WHERE member_id=? ORDER BY timestamp DESC LIMIT 1",
            arrayOf(memberId)
        ).use { c -> if (c.moveToFirst()) cursorToLocation(c) else null }
    }

    fun getLocationHistory(memberId: String, sinceMs: Long): List<LocationPoint> = safe(emptyList()) {
        val list = mutableListOf<LocationPoint>()
        db.readableDatabase.rawQuery(
            "SELECT * FROM locations WHERE member_id=? AND timestamp>=? ORDER BY timestamp ASC",
            arrayOf(memberId, sinceMs.toString())
        ).use { c -> while (c.moveToNext()) list += cursorToLocation(c) }
        list
    }

    /** Delete every stored fix for one member (privacy: "clear my history"). */
    fun clearHistory(memberId: String) {
        safe(Unit) { db.writableDatabase.delete("locations", "member_id=?", arrayOf(memberId)) }
        _locationTick.value = _locationTick.value + 1
    }

    /** Prune entries older than 7 days. */
    fun pruneOldLocations() = safe(Unit) {
        val cutoff = System.currentTimeMillis() - 7 * 24 * 3600_000L
        db.writableDatabase.delete("locations", "timestamp<?", arrayOf(cutoff.toString()))
        db.writableDatabase.delete("geofence_transitions", "timestamp<?", arrayOf(cutoff.toString()))
        Unit
    }

    private fun cursorToLocation(c: android.database.Cursor) = LocationPoint(
        id = c.getLong(c.getColumnIndexOrThrow("id")),
        memberId = c.getString(c.getColumnIndexOrThrow("member_id")),
        latitude = c.getDouble(c.getColumnIndexOrThrow("latitude")),
        longitude = c.getDouble(c.getColumnIndexOrThrow("longitude")),
        altitude = c.getDouble(c.getColumnIndexOrThrow("altitude")),
        accuracy = c.getFloat(c.getColumnIndexOrThrow("accuracy")),
        speed = c.getFloat(c.getColumnIndexOrThrow("speed")),
        bearing = c.getFloat(c.getColumnIndexOrThrow("bearing")),
        batteryPct = c.getInt(c.getColumnIndexOrThrow("battery_pct")),
        isCharging = c.getInt(c.getColumnIndexOrThrow("is_charging")) == 1,
        address = c.getString(c.getColumnIndexOrThrow("address")),
        timestamp = c.getLong(c.getColumnIndexOrThrow("timestamp")),
    )

    // ── Geofences ───────────────────────────────────────────────────────────────

    fun addGeofence(g: Geofence) {
        val cv = ContentValues().apply {
            put("id", g.id); put("name", g.name)
            put("latitude", g.latitude); put("longitude", g.longitude)
            put("radius_meters", g.radiusMeters); put("icon", g.icon)
            put("alert_enter", if (g.alertOnEnter) 1 else 0)
            put("alert_exit", if (g.alertOnExit) 1 else 0)
            put("alert_members", g.alertForMembers.joinToString(","))
            put("enabled", if (g.enabled) 1 else 0)
            put("created_at", g.createdAt)
        }
        safe(Unit) { db.writableDatabase.insertWithOnConflict("geofences", null, cv, SQLiteDatabase.CONFLICT_REPLACE) }
        refreshGeofences()
    }

    fun updateGeofence(g: Geofence) {
        val cv = ContentValues().apply {
            put("name", g.name); put("latitude", g.latitude); put("longitude", g.longitude)
            put("radius_meters", g.radiusMeters); put("icon", g.icon)
            put("alert_enter", if (g.alertOnEnter) 1 else 0)
            put("alert_exit", if (g.alertOnExit) 1 else 0)
            put("alert_members", g.alertForMembers.joinToString(","))
            put("enabled", if (g.enabled) 1 else 0)
        }
        safe(Unit) { db.writableDatabase.update("geofences", cv, "id=?", arrayOf(g.id)) }
        refreshGeofences()
    }

    fun removeGeofence(id: String) {
        safe(Unit) { db.writableDatabase.delete("geofences", "id=?", arrayOf(id)) }
        refreshGeofences()
    }

    fun getGeofence(id: String): Geofence? = safe(null) {
        db.readableDatabase.rawQuery("SELECT * FROM geofences WHERE id=?", arrayOf(id)).use { c ->
            if (c.moveToFirst()) cursorToGeofence(c) else null
        }
    }

    private fun refreshGeofences() {
        _geofences.value = safe(_geofences.value) {
            val list = mutableListOf<Geofence>()
            db.readableDatabase.rawQuery("SELECT * FROM geofences ORDER BY name ASC", null).use { c ->
                while (c.moveToNext()) list += cursorToGeofence(c)
            }
            list
        }
    }

    private fun cursorToGeofence(c: android.database.Cursor): Geofence {
        val membersStr = c.getString(c.getColumnIndexOrThrow("alert_members"))
        return Geofence(
            id = c.getString(c.getColumnIndexOrThrow("id")),
            name = c.getString(c.getColumnIndexOrThrow("name")),
            latitude = c.getDouble(c.getColumnIndexOrThrow("latitude")),
            longitude = c.getDouble(c.getColumnIndexOrThrow("longitude")),
            radiusMeters = c.getFloat(c.getColumnIndexOrThrow("radius_meters")),
            icon = c.getString(c.getColumnIndexOrThrow("icon")),
            alertOnEnter = c.getInt(c.getColumnIndexOrThrow("alert_enter")) == 1,
            alertOnExit = c.getInt(c.getColumnIndexOrThrow("alert_exit")) == 1,
            alertForMembers = if (membersStr.isBlank()) emptySet() else membersStr.split(",").toSet(),
            enabled = c.getInt(c.getColumnIndexOrThrow("enabled")) == 1,
            createdAt = c.getLong(c.getColumnIndexOrThrow("created_at")),
        )
    }

    // ── Geofence transitions ────────────────────────────────────────────────────

    fun insertTransition(t: GeofenceTransition) {
        val cv = ContentValues().apply {
            put("geofence_id", t.geofenceId); put("member_id", t.memberId)
            put("event", t.event.name); put("latitude", t.latitude)
            put("longitude", t.longitude); put("timestamp", t.timestamp)
        }
        safe(Unit) { db.writableDatabase.insert("geofence_transitions", null, cv) }
    }

    fun getRecentTransitions(limit: Int = 50): List<GeofenceTransition> = safe(emptyList()) {
        val list = mutableListOf<GeofenceTransition>()
        db.readableDatabase.rawQuery(
            "SELECT * FROM geofence_transitions ORDER BY timestamp DESC LIMIT ?",
            arrayOf(limit.toString())
        ).use { c ->
            while (c.moveToNext()) {
                list += GeofenceTransition(
                    id = c.getLong(c.getColumnIndexOrThrow("id")),
                    geofenceId = c.getString(c.getColumnIndexOrThrow("geofence_id")),
                    memberId = c.getString(c.getColumnIndexOrThrow("member_id")),
                    event = runCatching { GeofenceEvent.valueOf(c.getString(c.getColumnIndexOrThrow("event"))) }.getOrDefault(GeofenceEvent.DWELL),
                    latitude = c.getDouble(c.getColumnIndexOrThrow("latitude")),
                    longitude = c.getDouble(c.getColumnIndexOrThrow("longitude")),
                    timestamp = c.getLong(c.getColumnIndexOrThrow("timestamp")),
                )
            }
        }
        list
    }

    suspend fun reverseGeocode(ctx: Context, lat: Double, lng: Double): String = withContext(Dispatchers.IO) {
        try {
            if (!android.location.Geocoder.isPresent()) return@withContext ""
            val geocoder = android.location.Geocoder(ctx)
            @Suppress("DEPRECATION")
            val results = geocoder.getFromLocation(lat, lng, 1)
            if (!results.isNullOrEmpty()) {
                val a = results[0]
                buildString {
                    a.thoroughfare?.let { append(it) }
                    a.subThoroughfare?.let { if (isNotEmpty()) append(" "); append(it) }
                    a.locality?.let { if (isNotEmpty()) append(", "); append(it) }
                    a.adminArea?.let { if (isNotEmpty()) append(", "); append(it) }
                }
            } else ""
        } catch (_: Exception) { "" }
    }
}
