package app.vigil.security.family

import app.vigil.security.core.Quiet.hush
import app.vigil.security.i18n.tr
import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.location.Location
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import app.vigil.security.R
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import app.vigil.security.ui.MainActivity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * Software-based geofencing that works entirely locally without Google Play Services
 * GeofencingClient. We track the last-known state (inside/outside) per member per
 * geofence and fire transitions on change — no background service needed beyond
 * [FamilyLocationService] which calls [checkLocation] on every fix.
 */
object GeofenceManager {
    private const val TAG = "GeofenceMgr"
    private const val CHANNEL_ID = "vigil_geofence"
    private const val DWELL_THRESHOLD_MS = 300_000L  // 5 min dwell before DWELL event

    // Key = "memberId:geofenceId" → true if inside
    private val lastFix = mutableMapOf<String, Long>()
    private val stateMap = mutableMapOf<String, Boolean>()
    // Key = "memberId:geofenceId" → timestamp entered
    private val enterTimeMap = mutableMapOf<String, Long>()
    // Key = "memberId:geofenceId" → whether DWELL already fired
    private val dwellFiredMap = mutableMapOf<String, Boolean>()

    private val _recentEvents = MutableStateFlow<List<GeofenceTransition>>(emptyList())
    val recentEvents: StateFlow<List<GeofenceTransition>> get() = _recentEvents

    fun init(ctx: Context) {
        runCatching { ensureChannel(ctx) }
        _recentEvents.value = FamilyLocationStore.getRecentTransitions(50)
    }

    /**
     * Called by FamilyLocationService for every location point (self or family member).
     * Checks all enabled geofences and fires enter/exit/dwell events.
     */
    @Synchronized
    fun checkLocation(ctx: Context, loc: LocationPoint, notify: Boolean = true) {
        if (loc.latitude !in -90.0..90.0 || loc.longitude !in -180.0..180.0 ||
            !loc.accuracy.isFinite() || loc.accuracy < 0f || loc.accuracy > 150f ||
            loc.timestamp <= 0L || loc.timestamp > System.currentTimeMillis() + 60_000L) return
        val geofences = FamilyLocationStore.geofences.value.filter { it.enabled }
        if (geofences.isEmpty()) return

        val member = FamilyLocationStore.getMember(loc.memberId)
        val memberName = if (member?.isSelf == true) "You" else (member?.name ?: "Family member")

        for (fence in geofences) {
            // Filter: if geofence is scoped to specific members, check membership
            if (fence.alertForMembers.isNotEmpty() && loc.memberId !in fence.alertForMembers) continue

            val key = "${loc.memberId}:${fence.id}"
            if (loc.timestamp <= (lastFix[key] ?: 0L)) continue
            lastFix[key] = loc.timestamp
            val distance = distanceBetween(loc.latitude, loc.longitude, fence.latitude, fence.longitude)
            val acc = if (loc.accuracy > 0f) loc.accuracy else 30f
            if (acc > 150f) continue    // too rough a fix to say anyone arrived or left
            val wasInside = stateMap[key]
            // Hysteresis: once inside you must be clearly outside (radius + 50 m or the fix's error) before "left" is sent,
            // so a jumpy fix near the edge never sends arrive/leave over and over.
            val isInside = if (wasInside == true) distance <= fence.radiusMeters + maxOf(50f, acc)
                           else distance + minOf(acc, fence.radiusMeters / 2f) <= fence.radiusMeters

            when {
                // First observation — set initial state, no event
                wasInside == null -> {
                    stateMap[key] = isInside
                    if (isInside) enterTimeMap[key] = loc.timestamp
                }

                // Transition: outside → inside
                !wasInside && isInside -> {
                    stateMap[key] = true
                    enterTimeMap[key] = loc.timestamp
                    dwellFiredMap[key] = false

                    if (fence.alertOnEnter) {
                        val t = GeofenceTransition(
                            geofenceId = fence.id,
                            memberId = loc.memberId,
                            event = GeofenceEvent.ENTER,
                            latitude = loc.latitude,
                            longitude = loc.longitude,
                            timestamp = loc.timestamp,
                        )
                        FamilyLocationStore.insertTransition(t)
                        if (notify) notifyTransition(ctx, memberName, fence.name, GeofenceEvent.ENTER, fence.icon)
                        refreshRecent()
                        EventLog.add(EventKind.FAMILY, Severity.INFO,
                            "$memberName arrived at ${fence.name}", "")
                    }
                }

                // Transition: inside → outside
                wasInside && !isInside -> {
                    stateMap[key] = false
                    enterTimeMap.remove(key)
                    dwellFiredMap.remove(key)

                    if (fence.alertOnExit) {
                        val t = GeofenceTransition(
                            geofenceId = fence.id,
                            memberId = loc.memberId,
                            event = GeofenceEvent.EXIT,
                            latitude = loc.latitude,
                            longitude = loc.longitude,
                            timestamp = loc.timestamp,
                        )
                        FamilyLocationStore.insertTransition(t)
                        if (notify) notifyTransition(ctx, memberName, fence.name, GeofenceEvent.EXIT, fence.icon)
                        refreshRecent()
                        EventLog.add(EventKind.FAMILY, Severity.INFO,
                            "$memberName left ${fence.name}", "")
                    }
                }

                // Still inside — check for dwell
                wasInside && isInside -> {
                    val enter = enterTimeMap[key] ?: loc.timestamp
                    val dwellFired = dwellFiredMap[key] ?: false
                    if (!dwellFired && (loc.timestamp - enter) >= DWELL_THRESHOLD_MS) {
                        dwellFiredMap[key] = true
                        val t = GeofenceTransition(
                            geofenceId = fence.id,
                            memberId = loc.memberId,
                            event = GeofenceEvent.DWELL,
                            latitude = loc.latitude,
                            longitude = loc.longitude,
                            timestamp = loc.timestamp,
                        )
                        FamilyLocationStore.insertTransition(t)
                        refreshRecent()
                    }
                }
            }
        }
    }

    /** Is member currently inside the given geofence? */
    @Synchronized
    fun isMemberInside(memberId: String, geofenceId: String): Boolean =
        stateMap["$memberId:$geofenceId"] == true

    /** Get all geofences a member is currently inside. */
    @Synchronized
    fun geofencesContaining(memberId: String): List<Geofence> {
        return FamilyLocationStore.geofences.value.filter { fence ->
            stateMap["$memberId:${fence.id}"] == true
        }
    }

    // ── Helpers ─────────────────────────────────────────────────────────────────

    private fun distanceBetween(lat1: Double, lng1: Double, lat2: Double, lng2: Double): Float {
        val results = FloatArray(1)
        Location.distanceBetween(lat1, lng1, lat2, lng2, results)
        return results[0]
    }

    private fun refreshRecent() {
        _recentEvents.value = FamilyLocationStore.getRecentTransitions(50)
    }

    // ── Notifications ───────────────────────────────────────────────────────────

    private fun ensureChannel(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, tr("Geofence Alerts"), NotificationManager.IMPORTANCE_HIGH).apply {
                    description = tr("Alerts when family members arrive or leave safe zones")
                }
            )
        }
    }

    private fun notifyTransition(ctx: Context, memberName: String, placeName: String, event: GeofenceEvent, icon: String) {
        if (android.os.Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
        runCatching { ensureChannel(ctx) }
        val emoji = when (icon) {
            "home" -> "🏠"
            "school" -> "🏫"
            "work" -> "🏢"
            "gym" -> "🏋️"
            else -> "📍"
        }

        val verb = when (event) {
            GeofenceEvent.ENTER -> "arrived at"
            GeofenceEvent.EXIT -> "left"
            GeofenceEvent.DWELL -> "is at"
        }

        val notif = NotificationCompat.Builder(ctx, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(tr("$emoji $memberName $verb $placeName"))
            .setContentText(tr(when (event) {
                GeofenceEvent.ENTER -> if (memberName == "You") "You arrived at $placeName" else "$memberName just arrived at $placeName"
                GeofenceEvent.EXIT -> "$memberName just left $placeName"
                GeofenceEvent.DWELL -> "$memberName has been at $placeName for a while"
            }))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .hush(ctx, "$memberName $verb $placeName")
            .setContentIntent(
                PendingIntent.getActivity(
                    ctx, 0,
                    Intent(ctx, MainActivity::class.java).putExtra("route", "family_location"),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                )
            )
            .build()

        runCatching { nm.notify(app.vigil.security.core.NoticeIds.FAMILY_TAG, "geofence_${memberName}_${placeName}_${event}".hashCode(), notif) }
    }

    /** Reset all tracked state — call when the user signs out or disables family sharing. */
    @Synchronized
    fun reset() {
        lastFix.clear()
        stateMap.clear()
        enterTimeMap.clear()
        dwellFiredMap.clear()
    }
}
