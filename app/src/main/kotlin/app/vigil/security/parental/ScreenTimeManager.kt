package app.vigil.security.parental

import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.net.Uri
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.Process
import android.provider.Settings
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.VigilApp
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.overlay.VigilAccessibilityService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.util.Calendar

private const val EXTENSION_MINUTES = 5
internal fun extensionExpiry(now: Long, current: Long?) = maxOf(now, current ?: 0L) + EXTENSION_MINUTES * 60_000L

/**
 * Full screen-time engine: tracks per-app usage via UsageStatsManager, enforces
 * daily per-app / per-category / total limits, bedtime & downtime schedules,
 * break reminders, and "5 more minutes" extensions.
 */
object ScreenTimeManager {

    /* ── Data classes ── */

    @Serializable
    data class AppLimit(
        val packageName: String,
        val dailyMinutes: Int = 0 // 0 = unlimited
    )

    @Serializable
    data class CategoryLimit(
        val category: String,
        val dailyMinutes: Int = 0
    )

    @Serializable
    data class Schedule(
        val enabled: Boolean = false,
        val startHour: Int = 21,
        val startMinute: Int = 0,
        val endHour: Int = 7,
        val endMinute: Int = 0,
        val daysOfWeek: Set<Int> = setOf(1, 2, 3, 4, 5, 6, 7) // Calendar.SUNDAY=1 .. SATURDAY=7
    )

    @Serializable
    data class ScreenTimeConfig(
        val enabled: Boolean = false,
        val totalDailyMinutes: Int = 0, // 0 = unlimited
        val appLimits: Map<String, Int> = emptyMap(), // pkg -> minutes
        val categoryLimits: Map<String, Int> = emptyMap(), // category name -> minutes
        val bedtime: Schedule = Schedule(),
        val downtime: Schedule = Schedule(startHour = 8, startMinute = 0, endHour = 15, endMinute = 0, daysOfWeek = setOf(2, 3, 4, 5, 6)),
        val breakIntervalMinutes: Int = 0, // 0 = disabled; 30, 45, or 60
        val maxExtensionsPerDay: Int = 2,
        val alwaysAllowed: Set<String> = DEFAULT_ALWAYS_ALLOWED,
        val pauseAllApps: Boolean = false
    )

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    private val DEFAULT_ALWAYS_ALLOWED = setOf(
        "com.android.phone", "com.android.dialer", "com.android.server.telecom",
        "com.android.emergency", "com.google.android.dialer", "com.samsung.android.dialer",
        "com.android.settings", "com.android.systemui",
        "app.vigil.security", "app.vigil.security.debug"
    )

    /** One consistent view of today's real usage, rebuilt from the system's UsageEvents. */
    data class UsageSnapshot(
        val byPackage: Map<String, Long> = emptyMap(),
        val byCategory: Map<String, Long> = emptyMap(),
        val totalMs: Long = 0L,
        val ongoingPackage: String? = null,
        val syncedAtMs: Long = 0L,
        val sessionCounts: Map<String, Int> = emptyMap()
    )

    /* ── State ── */

    private var appCtx: Context? = null
    private var usm: UsageStatsManager? = null
    private var db: UsageDatabase? = null
    private var initialized = false
    private val mainHandler = Handler(Looper.getMainLooper())
    private var worker: HandlerThread? = null
    private var workHandler: Handler? = null
    private var homePackages: Set<String> = emptySet()

    private val _configFlow = MutableStateFlow(ScreenTimeConfig())
    /** Live config; screens collect this instead of holding stale copies. */
    val configFlow: StateFlow<ScreenTimeConfig> get() = _configFlow
    private val config: ScreenTimeConfig get() = _configFlow.value

    @Volatile private var snapshot = UsageSnapshot()

    // Extension tracking: pkg -> count used today
    private val extensionsUsed = mutableMapOf<String, Int>()
    // Extension active: pkg -> expiry timestamp
    private val activeExtensions = mutableMapOf<String, Long>()
    private var bonusMinutesToday = 0
    // Break reminder tracking: continuous usage start time
    private var continuousUseStart = 0L
    private var lastBreakReminder = 0L
    // Warning tracking to avoid spam
    private val warnedToday = mutableSetOf<String>()
    private var lastDayKey = ""
    private var lastRecordedSessionEnd = 0L
    private val lastBlockNote = mutableMapOf<String, Long>()
    private var lastCleanup = 0L

    private val _screenTimeToday = MutableStateFlow(0L)
    val screenTimeToday: StateFlow<Long> get() = _screenTimeToday

    private val _isActive = MutableStateFlow(false)
    val isActive: StateFlow<Boolean> get() = _isActive

    private const val STORE = "screentime"
    private const val KEY_CONFIG = "config"
    private const val KEY_EXTENSIONS = "extensions_today"
    private const val KEY_EXTENSIONS_UNTIL = "extensions_until"
    private const val KEY_EXTENSIONS_DAY = "extensions_day"
    private const val KEY_BONUS = "bonus_minutes"
    private const val KEY_BONUS_DAY = "bonus_day"
    private const val POLL_INTERVAL = 10_000L // 10 seconds
    private const val BLOCK_NOTE_COOLDOWN = 30_000L

    /* ── Init ── */

    /** Idempotent. Safe to call from any screen / service; also self-initialises via VigilApp. */
    @Synchronized
    fun init(context: Context) {
        if (initialized) return
        val c = context.applicationContext
        appCtx = c
        usm = c.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager
        db = UsageDatabase.get(c)
        loadConfig()
        checkClock(c)
        ParentalClock.listen(c)
        loadExtensions()
        lastRecordedSessionEnd = runCatching { db?.lastSessionEnd() ?: 0L }.getOrDefault(0L)
        homePackages = runCatching {
            c.packageManager.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME), 0)
                .map { it.activityInfo.packageName }.toSet()
        }.getOrDefault(emptySet())
        initialized = true
        if (enforcing()) startPolling()
    }

    /** Something may have to be closed: limits are on, or a parent holds back or blocked an app, which works without Screen Time. */
    private fun enforcing(): Boolean = config.enabled || AppCategoryManager.holdsApps()

    /** The approval switch or a decision about an app changed. */
    fun approvalsChanged() { ensure(); if (enforcing()) startPolling() else stopPolling(); ParentalWatch.checkSoon() }

    @Volatile private var clockAt = 0L
    /** Keeps [ParentalClock] current; at most every two seconds, because every app switch asks. */
    private fun checkClock(c: Context) {
        val at = android.os.SystemClock.elapsedRealtime()
        if (clockAt != 0L && at - clockAt < 2_000L) return
        clockAt = at
        if (runCatching { ParentalClock.look(c, config.enabled) }.getOrDefault(false)) ParentalWatch.record(ParentEvent.CLOCK_CHANGED)
    }

    private fun ensure(): Context {
        if (!initialized) init(VigilApp.instance)
        return appCtx!!
    }

    fun hasPermission(): Boolean {
        val c = ensure()
        val appOps = c.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), c.packageName)
        return mode == AppOpsManager.MODE_ALLOWED
    }

    /** Opens the "Usage access" special-permission screen (deep-linked to Vigil where the OS supports it). */
    fun requestPermission(context: Context) {
        val base = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS).apply { flags = Intent.FLAG_ACTIVITY_NEW_TASK }
        try {
            context.startActivity(Intent(base).setData(Uri.parse("package:${context.packageName}")))
        } catch (_: Exception) {
            try { context.startActivity(base) } catch (_: Exception) {}
        }
    }

    /** True when something can actually bounce a blocked app to the home screen. */
    fun isEnforcementAvailable(): Boolean {
        val c = ensure()
        return VigilAccessibilityService.connected.value || runCatching { Settings.canDrawOverlays(c) }.getOrDefault(false)
    }

    /* ── Config ── */

    @JvmName("fetchConfig")
    fun getConfig(): ScreenTimeConfig { ensure(); return config }

    fun updateConfig(newConfig: ScreenTimeConfig) {
        ensure()
        _configFlow.value = newConfig
        saveConfig()
        _isActive.value = newConfig.enabled
        clockAt = 0L
        if (enforcing()) startPolling() else stopPolling()
        EventLog.add(EventKind.PARENTAL, Severity.INFO, "Screen time settings updated",
            "enabled=${newConfig.enabled}, total=${newConfig.totalDailyMinutes}min")
        ParentalWatch.checkSoon()
    }

    fun setAppLimit(pkg: String, minutes: Int) {
        val limits = getConfig().appLimits.toMutableMap()
        if (minutes > 0) limits[pkg] = minutes else limits.remove(pkg)
        updateConfig(config.copy(appLimits = limits))
    }

    fun setCategoryLimit(category: String, minutes: Int) {
        val limits = getConfig().categoryLimits.toMutableMap()
        if (minutes > 0) limits[category] = minutes else limits.remove(category)
        updateConfig(config.copy(categoryLimits = limits))
    }

    fun setTotalLimit(minutes: Int) { updateConfig(getConfig().copy(totalDailyMinutes = minutes)) }
    fun setBedtime(schedule: Schedule) { updateConfig(getConfig().copy(bedtime = schedule)) }
    fun setDowntime(schedule: Schedule) { updateConfig(getConfig().copy(downtime = schedule)) }
    fun setBreakInterval(minutes: Int) { updateConfig(getConfig().copy(breakIntervalMinutes = minutes)) }
    fun setPauseAll(paused: Boolean) { updateConfig(getConfig().copy(pauseAllApps = paused)) }
    fun setEnabled(enabled: Boolean) { updateConfig(getConfig().copy(enabled = enabled)) }
    fun setMaxExtensions(n: Int) { updateConfig(getConfig().copy(maxExtensionsPerDay = n.coerceIn(0, 10))) }
    fun addAlwaysAllowed(pkg: String) { updateConfig(getConfig().copy(alwaysAllowed = config.alwaysAllowed + pkg)) }

    fun removeAlwaysAllowed(pkg: String) {
        if (pkg in DEFAULT_ALWAYS_ALLOWED) return // can't remove defaults
        updateConfig(getConfig().copy(alwaysAllowed = config.alwaysAllowed - pkg))
    }

    fun isDefaultAlwaysAllowed(pkg: String) = pkg in DEFAULT_ALWAYS_ALLOWED

    /** Parent grants extra minutes for today only (does not change the saved daily limit). */
    fun addTodayBonus(minutes: Int) {
        val c = ensure()
        resetDayIfNeeded()
        bonusMinutesToday += minutes
        SecureKv.putString(c, STORE, KEY_BONUS_DAY, todayKey())
        SecureKv.putString(c, STORE, KEY_BONUS, bonusMinutesToday.toString())
        EventLog.add(EventKind.PARENTAL, Severity.INFO, "Extra screen time granted", "+$minutes min for today")
    }

    fun todayBonusMinutes(): Int = bonusMinutesToday

    private fun loadConfig() {
        val c = appCtx ?: return
        val raw = SecureKv.getString(c, STORE, KEY_CONFIG)
        if (raw != null) {
            _configFlow.value = runCatching { json.decodeFromString<ScreenTimeConfig>(raw) }.getOrDefault(ScreenTimeConfig())
        }
        _isActive.value = config.enabled
    }

    private fun saveConfig() {
        val c = appCtx ?: return
        SecureKv.putString(c, STORE, KEY_CONFIG, json.encodeToString(config))
    }

    /* ── Extensions ── */

    private fun loadExtensions() {
        val c = appCtx ?: return
        val today = todayKey()
        lastDayKey = today
        if (SecureKv.getString(c, STORE, KEY_EXTENSIONS_DAY) != today) {
            extensionsUsed.clear(); activeExtensions.clear(); bonusMinutesToday = 0
            SecureKv.putString(c, STORE, KEY_EXTENSIONS_DAY, today)
            SecureKv.putString(c, STORE, KEY_EXTENSIONS, "{}")
            SecureKv.putString(c, STORE, KEY_EXTENSIONS_UNTIL, "{}")
        } else {
            val raw = SecureKv.getString(c, STORE, KEY_EXTENSIONS) ?: "{}"
            runCatching { json.decodeFromString<Map<String, Int>>(raw) }.getOrDefault(emptyMap())
                .forEach { (k, v) -> extensionsUsed[k] = v }
            val until = SecureKv.getString(c, STORE, KEY_EXTENSIONS_UNTIL) ?: "{}"
            val now = ParentalClock.now()
            runCatching { json.decodeFromString<Map<String, Long>>(until) }.getOrDefault(emptyMap())
                .filterValues { it > now }.forEach { (k, v) -> activeExtensions[k] = v }
        }
        bonusMinutesToday = if (SecureKv.getString(c, STORE, KEY_BONUS_DAY) == today)
            SecureKv.getString(c, STORE, KEY_BONUS)?.toIntOrNull() ?: 0 else 0
    }

    @Synchronized
    fun requestExtension(pkg: String): Boolean {
        val c = ensure()
        resetDayIfNeeded()
        if (config.pauseAllApps) return false
        val used = extensionsUsed.getOrDefault(pkg, 0)
        if (used >= config.maxExtensionsPerDay) return false
        extensionsUsed[pkg] = used + 1
        activeExtensions[pkg] = extensionExpiry(ParentalClock.now(), activeExtensions[pkg])
        SecureKv.putString(c, STORE, KEY_EXTENSIONS_UNTIL, json.encodeToString(activeExtensions.toMap()))
        SecureKv.putString(c, STORE, KEY_EXTENSIONS_DAY, todayKey())
        SecureKv.putString(c, STORE, KEY_EXTENSIONS, json.encodeToString(extensionsUsed.toMap()))
        EventLog.add(EventKind.PARENTAL, Severity.INFO, "Extension granted",
            "$pkg: ${EXTENSION_MINUTES}min (${used + 1}/${config.maxExtensionsPerDay})")
        return true
    }

    fun extensionsRemaining(pkg: String): Int =
        config.maxExtensionsPerDay - extensionsUsed.getOrDefault(pkg, 0)

    /* ── Polling engine (background thread — never the UI thread) ── */

    private val pollRunnable = object : Runnable {
        override fun run() {
            val h = workHandler ?: return
            runCatching { poll() }
            if (enforcing()) h.postDelayed(this, POLL_INTERVAL)
        }
    }

    @Synchronized
    private fun startPolling() {
        if (worker == null) {
            worker = HandlerThread("VigilScreenTime").also { it.start() }
            workHandler = Handler(worker!!.looper)
        }
        workHandler?.removeCallbacks(pollRunnable)
        workHandler?.post(pollRunnable)
    }

    @Synchronized
    private fun stopPolling() {
        workHandler?.removeCallbacks(pollRunnable)
        worker?.quitSafely()
        worker = null
        workHandler = null
    }

    /** Re-reads usage from the OS right now. Call from a background dispatcher. Returns false without Usage Access. */
    fun refreshUsage(): Boolean = syncUsage() != null

    fun currentSnapshot(): UsageSnapshot = snapshot

    private fun poll() {
        appCtx?.let(::checkClock)
        resetDayIfNeeded()
        val snap = syncUsage() ?: return
        _screenTimeToday.value = snap.totalMs

        val fg = snap.ongoingPackage
        if (enforcing() && fg != null && fg !in config.alwaysAllowed && !isExempt(fg)) {
            val verdict = shouldBlock(fg)
            if (verdict != null) {
                noteBlocked(fg, verdict)
                bounceHome()
            } else if (config.enabled) {
                checkWarnings(fg)
            }
        }
        if (config.enabled) checkBreakReminder(fg)

        val now = System.currentTimeMillis()
        if (now - lastCleanup > 6 * 3600_000L) { lastCleanup = now; db?.cleanup() }
    }

    private fun isExempt(pkg: String) =
        pkg in homePackages || pkg == "com.android.systemui" || pkg == "android" || pkg == appCtx?.packageName

    /**
     * Calls and emergencies come before every limit: the phone's call screen and emergency apps are never closed, and
     * nothing is closed while a call is ringing or going on. Kept apart from the saved "always allowed" list, because
     * phones that saved that list with an older version would not get new entries.
     */
    private fun mustStayUsable(pkg: String): Boolean {
        if (pkg in CallApps.PACKAGES) return true
        val c = appCtx ?: return false
        val now = android.os.SystemClock.elapsedRealtime()
        if (now - callAppsAt > 10 * 60_000L || callAppsAt == 0L) { callAppsAt = now; callApps = CallApps.onThisPhone(c) }
        return pkg in callApps || CallApps.phoneCallActive(c)
    }
    @Volatile private var callApps: Set<String> = emptySet()
    @Volatile private var callAppsAt = 0L

    private fun startOfDay(ts: Long): Long = ParentalClock.calendar(ts).apply {
        set(Calendar.HOUR_OF_DAY, 0); set(Calendar.MINUTE, 0); set(Calendar.SECOND, 0); set(Calendar.MILLISECOND, 0)
    }.timeInMillis

    /**
     * Rebuilds today's per-app foreground time from the OS's own UsageEvents (the authoritative record),
     * including the session that is still running, then mirrors it into [UsageDatabase].
     */
    @Synchronized
    private fun syncUsage(): UsageSnapshot? {
        ensure()
        val manager = usm ?: return null
        val database = db ?: return null
        if (!hasPermission()) return null
        AppCategoryManager.warmUp() // callers are background threads; makes per-category limits accurate

        // Android's records follow the phone's clock, the day follows the time that counts.
        val now = System.currentTimeMillis()
        val off = ParentalClock.offMs()
        val dayStart = startOfDay(now + off) - off
        val events = try { manager.queryEvents(dayStart, now) } catch (_: Exception) { null }
        if (events == null) return null

        val per = HashMap<String, Long>()
        val counts = HashMap<String, Int>()
        val finished = ArrayList<Triple<String, Long, Long>>()
        var curPkg: String? = null
        var curStart = 0L
        var lastClosedPkg: String? = null
        var lastClosedStart = 0L
        var lastClosedAt = 0L

        fun close(at: Long) {
            val p = curPkg ?: return
            val d = at - curStart
            if (d > 0) {
                per[p] = (per[p] ?: 0L) + d
                counts[p] = (counts[p] ?: 0) + 1
                finished += Triple(p, curStart, at)
                lastClosedPkg = p; lastClosedStart = curStart; lastClosedAt = at
            }
            curPkg = null
        }

        val e = UsageEvents.Event()
        while (events.hasNextEvent()) {
            events.getNextEvent(e)
            when (e.eventType) {
                UsageEvents.Event.ACTIVITY_RESUMED -> {
                    if (curPkg != e.packageName) {
                        close(e.timeStamp)
                        if (lastClosedPkg == e.packageName && e.timeStamp - lastClosedAt < 2_000L && finished.isNotEmpty()) {
                            // Same app moving between its own activities: continue the previous session.
                            val last = finished.removeAt(finished.lastIndex)
                            per[last.first] = (per[last.first] ?: 0L) - (last.third - last.second)
                            counts[last.first] = ((counts[last.first] ?: 1) - 1).coerceAtLeast(0)
                            curStart = lastClosedStart
                        } else {
                            curStart = e.timeStamp
                        }
                        curPkg = e.packageName
                    }
                }
                UsageEvents.Event.ACTIVITY_PAUSED -> if (curPkg == e.packageName) close(e.timeStamp)
                UsageEvents.Event.SCREEN_NON_INTERACTIVE,
                UsageEvents.Event.KEYGUARD_SHOWN,
                UsageEvents.Event.DEVICE_SHUTDOWN -> close(e.timeStamp)
            }
        }
        val ongoing = curPkg
        if (ongoing != null && now - curStart > 0) {
            per[ongoing] = (per[ongoing] ?: 0L) + (now - curStart)
            counts[ongoing] = (counts[ongoing] ?: 0) + 1
        }

        val visible = per.filter { (pkg, ms) -> ms > 0 && !isExempt(pkg) }
        val byCategory = HashMap<String, Long>()
        val rows = visible.map { (pkg, ms) ->
            val cat = AppCategoryManager.getCategory(pkg).name
            byCategory[cat] = (byCategory[cat] ?: 0L) + ms
            UsageDatabase.DailyAppUsage(pkg, cat, ms, counts[pkg] ?: 1)
        }
        val snap = UsageSnapshot(
            byPackage = visible, byCategory = byCategory, totalMs = visible.values.sum(),
            ongoingPackage = ongoing?.takeIf { !isExempt(it) }, syncedAtMs = now + off,
            sessionCounts = counts
        )
        snapshot = snap
        _screenTimeToday.value = snap.totalMs

        runCatching {
            database.replaceDailyTotals(todayKey(), rows)
            for ((pkg, start, end) in finished.map { Triple(it.first, it.second + off, it.third + off) }) {
                if (end > lastRecordedSessionEnd && !isExempt(pkg)) {
                    database.recordSession(pkg, AppCategoryManager.getCategory(pkg).name, start, end, updateTotals = false)
                }
            }
            finished.maxOfOrNull { it.third + off }?.let { if (it > lastRecordedSessionEnd) lastRecordedSessionEnd = it }
        }
        return snap
    }

    private fun usageNow(pkg: String): Long {
        val s = snapshot
        val live = if (s.ongoingPackage == pkg) (ParentalClock.now() - s.syncedAtMs).coerceAtLeast(0L) else 0L
        return (s.byPackage[pkg] ?: 0L) + live
    }

    private fun categoryUsageNow(cat: String): Long {
        val s = snapshot
        val ongoingCat = s.ongoingPackage?.let { AppCategoryManager.getCategory(it).name }
        val live = if (ongoingCat == cat) (ParentalClock.now() - s.syncedAtMs).coerceAtLeast(0L) else 0L
        return (s.byCategory[cat] ?: 0L) + live
    }

    private fun totalUsageNow(): Long {
        val s = snapshot
        val live = if (s.ongoingPackage != null) (ParentalClock.now() - s.syncedAtMs).coerceAtLeast(0L) else 0L
        return s.totalMs + live
    }

    private fun effectiveTotalLimitMin(): Int =
        if (config.totalDailyMinutes > 0) config.totalDailyMinutes + bonusMinutesToday else 0

    /** Returns the block reason or null if the app is allowed right now. Changes nothing and tells nobody. */
    fun shouldBlock(pkg: String): String? = limitReason(pkg)?.takeUnless { mustStayUsable(pkg) }

    private fun limitReason(pkg: String): String? {
        checkClock(ensure())
        if (pkg in config.alwaysAllowed) return null
        if (pkg == "app.vigil.security" || pkg == "app.vigil.security.debug") return null
        if (isExempt(pkg)) return null

        // A parent's "no" about one app stands by itself: it does not need Screen Time, and "5 more minutes" does not lift it.
        if ((config.enabled || app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.PARENTAL)) && !AppCategoryManager.isAppApproved(pkg))
            return "This app needs parental approval"
        if (!config.enabled) return null

        resetDayIfNeeded()
        if (config.pauseAllApps) return "All apps are paused"
        // Check active extension
        val ext = activeExtensions[pkg]
        if (ext != null && ParentalClock.now() < ext) return null

        anyAppReason()?.let { return it }

        val appLimit = config.appLimits[pkg]
        if (appLimit != null && appLimit > 0 && usageNow(pkg) >= appLimit * 60_000L) {
            return "Time limit reached for this app ($appLimit min/day)"
        }
        return usedUpReason(AppCategoryManager.getCategory(pkg))
    }

    /** Vigil is never closed by its own limits, because calls for help live in it. Its browser is a browser like any other. */
    fun ownBrowserBlocked(): String? {
        checkClock(ensure())
        if (!config.enabled) return null
        return anyAppReason() ?: usedUpReason(AppCategoryManager.AppCategory.BROWSER)
    }

    private fun anyAppReason(): String? = when {
        config.pauseAllApps -> "All apps are paused"
        isInSchedule(config.bedtime) -> "It's bedtime — screens off until morning"
        isInSchedule(config.downtime) -> "Downtime active — take a break from screens"
        else -> null
    }

    private fun usedUpReason(cat: AppCategoryManager.AppCategory): String? {
        val catLimit = config.categoryLimits[cat.name]
        if (catLimit != null && catLimit > 0 && categoryUsageNow(cat.name) >= catLimit * 60_000L) {
            return "Time limit reached for ${cat.label} ($catLimit min/day)"
        }
        val totalLimit = effectiveTotalLimitMin()
        if (totalLimit > 0 && totalUsageNow() >= totalLimit * 60_000L) {
            return "Daily screen time limit reached ($totalLimit min)"
        }
        return null
    }

    /** 80% "almost out of time" warnings for the app currently in the foreground. */
    private fun checkWarnings(pkg: String) {
        val c = ensure()
        val label = AppCategoryManager.getAppInfo(pkg)?.label ?: pkg
        val appLimit = config.appLimits[pkg] ?: 0
        if (appLimit > 0) {
            val used = usageNow(pkg); val limitMs = appLimit * 60_000L
            if (used >= limitMs * 0.8 && "$pkg-app" !in warnedToday) {
                warnedToday += "$pkg-app"
                Notifier.alert(c, "Screen Time Warning", "$label: ${((limitMs - used) / 60_000L).toInt().coerceAtLeast(0)} minutes remaining", VigilApp.CH_PARENTAL)
            }
        }
        val cat = AppCategoryManager.getCategory(pkg)
        val catLimit = config.categoryLimits[cat.name] ?: 0
        if (catLimit > 0) {
            val used = categoryUsageNow(cat.name); val limitMs = catLimit * 60_000L
            if (used >= limitMs * 0.8 && "${cat.name}-cat" !in warnedToday) {
                warnedToday += "${cat.name}-cat"
                Notifier.alert(c, "Screen Time Warning", "${cat.label} category: ${((limitMs - used) / 60_000L).toInt().coerceAtLeast(0)} minutes remaining", VigilApp.CH_PARENTAL)
            }
        }
        val totalLimit = effectiveTotalLimitMin()
        if (totalLimit > 0) {
            val used = totalUsageNow(); val limitMs = totalLimit * 60_000L
            if (used >= limitMs * 0.8 && "total" !in warnedToday) {
                warnedToday += "total"
                Notifier.alert(c, "Screen Time Warning", "Total daily limit: ${((limitMs - used) / 60_000L).toInt().coerceAtLeast(0)} minutes remaining", VigilApp.CH_PARENTAL)
            }
        }
    }

    /**
     * Records (and announces) that [pkg] was blocked. De-bounced to once per 30 s per app so the 10 s poll
     * and the accessibility service never spam the log. Returns true when this was a fresh block.
     */
    @Synchronized
    fun noteBlocked(pkg: String, reason: String): Boolean {
        val c = ensure()
        val now = System.currentTimeMillis()
        val last = lastBlockNote[pkg] ?: 0L
        if (now - last < BLOCK_NOTE_COOLDOWN) return false
        lastBlockNote[pkg] = now
        val label = AppCategoryManager.getAppInfo(pkg)?.label ?: pkg
        runCatching { db?.recordBlocked(pkg, reason) }
        EventLog.add(EventKind.PARENTAL, Severity.LOW, "$label blocked", reason)
        Notifier.alert(c, "Time's up for $label", reason, VigilApp.CH_PARENTAL)
        return true
    }

    /** Sends the user to the home screen: accessibility global action if connected, else overlay-permission fallback. */
    private fun bounceHome() {
        val c = ensure()
        mainHandler.post {
            if (VigilAccessibilityService.bounceHome()) return@post
            if (runCatching { Settings.canDrawOverlays(c) }.getOrDefault(false)) {
                runCatching {
                    c.startActivity(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                }
            }
        }
    }

    private fun checkBreakReminder(fg: String?) {
        if (config.breakIntervalMinutes <= 0) return
        val c = ensure()
        val now = System.currentTimeMillis()
        if (fg == null || fg in config.alwaysAllowed) {
            continuousUseStart = 0L
            return
        }
        if (continuousUseStart == 0L) {
            continuousUseStart = now
            return
        }
        val elapsed = now - continuousUseStart
        val intervalMs = config.breakIntervalMinutes * 60_000L
        if (elapsed >= intervalMs && now - lastBreakReminder > intervalMs) {
            lastBreakReminder = now
            val minutes = (elapsed / 60_000L).toInt()
            Notifier.alert(c, "Take a Break", "You've been on your device for $minutes minutes. Time for a rest!", VigilApp.CH_PARENTAL)
        }
    }

    fun resetBreakTimer() {
        continuousUseStart = System.currentTimeMillis()
        lastBreakReminder = 0L
    }

    /* ── Schedule check ── */

    private fun isInSchedule(schedule: Schedule): Boolean = ClockRules.inSchedule(schedule, ParentalClock.calendar())

    /* ── Usage stats queries ── */

    /** Today's per-app foreground time straight from UsageStatsManager (no database involved). */
    fun getUsageStatsToday(): Map<String, Long> {
        val manager = usm ?: return emptyMap()
        if (!hasPermission()) return emptyMap()
        val stats = manager.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, startOfDay(ParentalClock.now()) - ParentalClock.offMs(), System.currentTimeMillis())
        return stats?.filter { it.totalTimeInForeground > 0 }
            ?.associate { it.packageName to it.totalTimeInForeground }
            ?: emptyMap()
    }

    /* ── Helpers ── */

    private fun todayKey(): String {
        val cal = ParentalClock.calendar()
        return "%04d-%02d-%02d".format(
            cal.get(Calendar.YEAR),
            cal.get(Calendar.MONTH) + 1,
            cal.get(Calendar.DAY_OF_MONTH)
        )
    }

    private fun resetDayIfNeeded() {
        val today = todayKey()
        if (lastDayKey.isNotEmpty() && lastDayKey != today) {
            warnedToday.clear()
            extensionsUsed.clear()
            activeExtensions.clear()
            bonusMinutesToday = 0
            continuousUseStart = 0L
            lastBreakReminder = 0L
            snapshot = UsageSnapshot()
        }
        lastDayKey = today
    }

    /* ── Reports (database-backed; call from a background dispatcher) ── */

    fun getDailyUsage(): List<UsageDatabase.DailyAppUsage> = (db ?: UsageDatabase.get(ensure())).getDailyUsage()

    fun getWeeklyTotals(): List<Pair<String, Long>> = (db ?: UsageDatabase.get(ensure())).getWeeklyTotals()

    fun getTopApps(days: Int = 7): List<UsageDatabase.DailyAppUsage> = (db ?: UsageDatabase.get(ensure())).getTopApps(days)

    fun getBlockedCount(): Int = (db ?: UsageDatabase.get(ensure())).getBlockedCount()

    fun getBlockedEvents(): List<UsageDatabase.BlockedEvent> = (db ?: UsageDatabase.get(ensure())).getBlockedEvents()

    /** Milliseconds of usage for a specific app today */
    fun getAppUsageToday(pkg: String): Long = usageNow(pkg).takeIf { it > 0 } ?: (db ?: UsageDatabase.get(ensure())).getAppUsage(pkg)

    /** Milliseconds of total usage today */
    fun getTotalUsageToday(): Long = totalUsageNow().takeIf { it > 0 } ?: (db ?: UsageDatabase.get(ensure())).getTotalScreenTime()
}
