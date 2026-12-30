package app.vigil.security.parental

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import androidx.core.content.ContextCompat
import app.vigil.security.core.CrashReporter
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.util.Calendar
import java.util.TimeZone

/** What the phone says about the time at one moment. [network]: the time from the internet, or null when it is not known right now. */
data class ClockReading(val wallMs: Long, val sinceBootMs: Long, val boot: Int, val zone: String, val networkMs: Long? = null,
                        /** Android sets the zone itself. */ val autoZone: Boolean = false)

/** [offMs]: what to add to the phone's clock to get the time that counts. [refusedZone]: a zone set by hand that does not count. */
@Serializable
data class ClockState(val offMs: Long, val zone: String, val lastWallMs: Long, val lastSinceBootMs: Long, val lastBoot: Int, val refusedZone: String = "")

/**
 * The time bedtime and daily limits go by. A child can set the phone's clock or time zone by hand, and Settings must stay open, so a
 * jump of the clock is measured against the time since the last restart and taken back out. The clock is believed again when the
 * internet's time agrees, or when a parent says so behind the PIN.
 */
object ClockRules {
    /** Below this it is ordinary drift. */
    const val DRIFT_MS = 2_000L
    /** From here on the parent is told. */
    const val CHANGED_MS = 2 * 60_000L

    fun start(r: ClockReading) = ClockState(r.networkMs?.let { it - r.wallMs } ?: 0, r.zone, r.wallMs, r.sinceBootMs, r.boot)

    fun step(s: ClockState, r: ClockReading): ClockState {
        var off = s.offMs
        if (r.networkMs != null) off = r.networkMs - r.wallMs
        else if (r.boot == s.lastBoot) {
            val jump = (r.wallMs - s.lastWallMs) - (r.sinceBootMs - s.lastSinceBootMs)
            if (jump > DRIFT_MS || jump < -DRIFT_MS) off -= jump
        } else if (r.wallMs + off < s.lastWallMs + s.offMs) off = s.lastWallMs + s.offMs - r.wallMs   // time never runs back over a restart
        if (off in -DRIFT_MS..DRIFT_MS) off = 0
        else if (off - s.offMs in -DRIFT_MS..DRIFT_MS) off = s.offMs   // two readings a moment apart differ by milliseconds
        // A zone Android worked out counts. One set by hand does not, also when "automatic" is switched on afterwards and just keeps it.
        val refused = if (r.zone == s.zone) "" else if (r.autoZone && r.zone != s.refusedZone) "" else r.zone
        return ClockState(off, if (refused.isEmpty()) r.zone else s.zone, r.wallMs, r.sinceBootMs, r.boot, refused)
    }

    fun now(s: ClockState, wallMs: Long): Long = wallMs + s.offMs
    /** Someone changed the time or the zone by hand, and it does not count. */
    fun changed(s: ClockState): Boolean = s.offMs > CHANGED_MS || s.offMs < -CHANGED_MS || s.refusedZone.isNotEmpty()

    fun calendar(ms: Long, zone: String): Calendar = Calendar.getInstance(TimeZone.getTimeZone(zone)).apply { timeInMillis = ms }

    /** Whether [schedule] applies at [cal]. */
    fun inSchedule(schedule: ScreenTimeManager.Schedule, cal: Calendar): Boolean {
        if (!schedule.enabled) return false
        val nowMinutes = cal.get(Calendar.HOUR_OF_DAY) * 60 + cal.get(Calendar.MINUTE)
        val startMinutes = schedule.startHour * 60 + schedule.startMinute
        val endMinutes = schedule.endHour * 60 + schedule.endMinute
        val dow = cal.get(Calendar.DAY_OF_WEEK)

        return if (startMinutes <= endMinutes) {
            // Same-day window (e.g. 08:00 - 15:00): the start day decides.
            dow in schedule.daysOfWeek && nowMinutes in startMinutes until endMinutes
        } else {
            // Crosses midnight (e.g. 21:00 - 07:00): evening part belongs to today's schedule,
            // the after-midnight part belongs to the schedule that started yesterday.
            val yesterday = if (dow == Calendar.SUNDAY) Calendar.SATURDAY else dow - 1
            (dow in schedule.daysOfWeek && nowMinutes >= startMinutes) ||
                (yesterday in schedule.daysOfWeek && nowMinutes < endMinutes)
        }
    }
}

/** [ClockRules] on this phone. Works only while parental controls are on; otherwise the phone's own clock is the time. */
object ParentalClock {
    private const val STORE = "clock"
    private const val KEY = "state"
    private val json = Json { ignoreUnknownKeys = true }
    @Volatile private var state: ClockState? = null
    private var loaded = false
    private var savedAt = 0L
    private var registered = false

    private fun read(ctx: Context): ClockReading {
        // Android's own record of the internet's time, which nobody can set by hand. Before Android 13 there is none to ask, so an online
        // phone that keeps its clock automatic is believed.
        val network = if (Build.VERSION.SDK_INT >= 33) runCatching { SystemClock.currentNetworkTimeClock().millis() }.getOrNull()
            else System.currentTimeMillis().takeIf { setting(ctx, Settings.Global.AUTO_TIME) && online(ctx) }
        return ClockReading(System.currentTimeMillis(), SystemClock.elapsedRealtime(), runCatching { Settings.Global.getInt(ctx.contentResolver, Settings.Global.BOOT_COUNT) }.getOrDefault(0),
            TimeZone.getDefault().id, network, setting(ctx, Settings.Global.AUTO_TIME_ZONE))
    }
    private fun setting(ctx: Context, name: String) = runCatching { Settings.Global.getInt(ctx.contentResolver, name, 0) == 1 }.getOrDefault(false)
    private fun online(ctx: Context) = runCatching {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        cm.getNetworkCapabilities(cm.activeNetwork)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
    }.getOrDefault(false)

    private fun save(ctx: Context, s: ClockState?) { state = s; savedAt = SystemClock.elapsedRealtime(); SecureKv.putString(ctx, STORE, KEY, s?.let { json.encodeToString(it) }.orEmpty()) }

    /** Looks at the clock. Called at every check of the limits, at Android's "time was set", and before each decision. True when a change by hand was just noticed. */
    @Synchronized fun look(ctx: Context, controlsOn: Boolean): Boolean {
        if (!loaded) { state = SecureKv.getString(ctx, STORE, KEY)?.takeIf { it.isNotEmpty() }?.let { runCatching { json.decodeFromString<ClockState>(it) }.getOrNull() }; loaded = true }
        if (!controlsOn) { if (state != null) save(ctx, null); return false }
        val r = read(ctx); val old = state
        val next = if (old == null) ClockRules.start(r) else ClockRules.step(old, r)
        state = next
        // Written down when something changed, and now and then so that a restart finds a recent time.
        if (old == null || next.offMs != old.offMs || next.zone != old.zone || next.refusedZone != old.refusedZone || next.lastBoot != old.lastBoot || SystemClock.elapsedRealtime() - savedAt > 5 * 60_000L) save(ctx, next)
        return old != null && ClockRules.changed(next) && !ClockRules.changed(old)
    }

    fun now(): Long = state?.let { ClockRules.now(it, System.currentTimeMillis()) } ?: System.currentTimeMillis()
    /** What Android's own records, which follow the phone's clock, are off by. */
    fun offMs(): Long = state?.offMs ?: 0L
    fun calendar(ms: Long = now()): Calendar = state?.let { ClockRules.calendar(ms, it.zone) } ?: Calendar.getInstance().apply { timeInMillis = ms }
    fun changed(): Boolean = state?.let(ClockRules::changed) == true

    /** The parent, behind the PIN: the time the phone shows now is right. */
    @Synchronized fun accept(ctx: Context) { save(ctx, ClockRules.start(read(ctx)).copy(offMs = 0)) }

    /** Android tells only running apps about a new time, so the regular checks compare as well. */
    @Synchronized fun listen(ctx: Context) {
        if (registered) return
        registered = true
        runCatching {
            ContextCompat.registerReceiver(ctx.applicationContext, object : BroadcastReceiver() {
                override fun onReceive(c: Context, i: Intent) = ParentalWatch.checkSoon()
            }, IntentFilter().apply { addAction(Intent.ACTION_TIME_CHANGED); addAction(Intent.ACTION_TIMEZONE_CHANGED) }, ContextCompat.RECEIVER_NOT_EXPORTED)
        }.onFailure { CrashReporter.recordCaught("ParentalClock.listen", it) }
    }
}
