package app.vigil.security.parental

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import androidx.core.content.ContextCompat
import java.util.concurrent.ConcurrentHashMap
import app.vigil.security.core.Notifier
import app.vigil.security.VigilApp

/**
 * Auto-categorizes installed apps and provides a parent-controlled approval system.
 * Categories drive the per-category time limits in ScreenTimeManager.
 */
object AppCategoryManager {

    enum class AppCategory(val label: String, val icon: String) {
        SOCIAL_MEDIA("Social Media", "💬"),
        GAMES("Games", "🎮"),
        ENTERTAINMENT("Entertainment", "🎬"),
        EDUCATION("Education", "📚"),
        PRODUCTIVITY("Productivity", "💼"),
        COMMUNICATION("Communication", "📞"),
        SHOPPING("Shopping", "🛒"),
        NEWS("News", "📰"),
        HEALTH("Health & Fitness", "❤️"),
        SYSTEM("System", "⚙️"),
        BROWSER("Browser", "🌐"),
        UNKNOWN("Other", "📱")
    }

    data class AppInfo(
        val packageName: String,
        val label: String,
        val category: AppCategory,
        val isSystem: Boolean,
        val isApproved: Boolean = true,
        val isPendingApproval: Boolean = false,
        val overriddenCategory: AppCategory? = null
    ) {
        val effectiveCategory: AppCategory get() = overriddenCategory ?: category
    }

    private var appCtx: Context? = null
    private val ctx: Context get() = appCtx ?: VigilApp.instance.applicationContext.also { appCtx = it }
    private val cache = ConcurrentHashMap<String, AppInfo>()
    private val overrides = ConcurrentHashMap<String, String>() // pkg -> category name
    private val pendingApproval: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val blockedApps: MutableSet<String> = ConcurrentHashMap.newKeySet()
    @Volatile private var cacheLoaded = false
    @Volatile private var settingsLoaded = false
    @Volatile private var receiverRegistered = false
    @Volatile private var approvalMode = false

    private val PREFS_NAME = "vigil_app_categories"
    private val KEY_OVERRIDES = "category_overrides"
    private val KEY_PENDING = "pending_approval"
    private val KEY_BLOCKED = "blocked_apps"
    private val KEY_APPROVAL_MODE = "approval_mode_enabled"
    private val KEY_KNOWN = "known_apps"

    // ── Package-name patterns for auto-categorization ──

    private val SOCIAL_PATTERNS = listOf(
        "com.facebook", "com.instagram", "com.twitter", "com.x.android",
        "com.snapchat", "com.zhiliaoapp.musically", "com.tiktok",
        "com.pinterest", "com.tumblr", "com.reddit", "com.linkedin",
        "com.bereal", "co.hinge", "com.bumble", "com.tinder",
        "com.discord", "org.telegram", "com.whatsapp", "com.viber",
        "com.imo", "com.line", "jp.naver.line", "com.kakao",
        "com.Slack", "com.wechat", "com.tencent.mm",
        "com.mastodon", "com.threads", "com.bluesky",
        "com.snapchat.android", "social", "dating"
    )

    private val GAME_PATTERNS = listOf(
        "com.supercell", "com.king", "com.rovio", "com.ea.game",
        "com.gameloft", "com.zynga", "com.igg", "com.miniclip",
        "com.mojang", "com.innersloth", "com.roblox", "com.epicgames",
        "com.activision", "com.kabam", "com.netmarble", "com.playrix",
        "com.nianticlabs", "com.scopely", "io.supercell",
        "game", "games", "puzzle", "arcade", "racing"
    )

    private val ENTERTAINMENT_PATTERNS = listOf(
        "com.netflix", "com.hulu", "com.disney", "com.amazon.avod",
        "com.hbo", "com.peacock", "com.paramount", "com.crunchyroll",
        "com.spotify", "com.apple.android.music", "com.pandora",
        "com.soundcloud", "com.deezer", "com.audible", "com.amazon.kindle",
        "com.twitch", "com.google.android.youtube",
        "com.google.android.apps.youtube", "com.vimeo",
        "tv.", "video", "stream", "music", "media", "player", "podcast"
    )

    private val EDUCATION_PATTERNS = listOf(
        "com.duolingo", "com.babbel", "com.quizlet", "com.photomath",
        "com.coursera", "com.udemy", "com.khanacademy", "com.brilliant",
        "com.chegg", "com.google.android.apps.classroom",
        "com.mathway", "com.wolframalpha", "com.wikipedia",
        "edu.", "learn", "study", "school", "tutor", "academy", "course"
    )

    private val PRODUCTIVITY_PATTERNS = listOf(
        "com.microsoft.office", "com.google.android.apps.docs",
        "com.google.android.apps.sheets", "com.google.android.apps.slides",
        "com.notion", "com.todoist", "com.ticktick", "com.evernote",
        "com.google.android.calendar", "com.google.android.apps.tasks",
        "com.google.android.keep", "com.adobe", "com.canva",
        "com.dropbox", "com.box", "office", "docs", "note", "calendar",
        "task", "project", "planner"
    )

    private val COMMUNICATION_PATTERNS = listOf(
        "com.google.android.apps.messaging", "com.samsung.android.messaging",
        "com.google.android.dialer", "com.samsung.android.dialer",
        "com.google.android.gm", "com.microsoft.office.outlook",
        "com.yahoo.mobile", "com.mail", "email", "mail", "phone",
        "dialer", "contacts", "messaging", "sms", "mms"
    )

    private val SHOPPING_PATTERNS = listOf(
        "com.amazon.mShop", "com.ebay", "com.walmart", "com.target",
        "com.shopify", "com.alibaba", "com.wish", "com.etsy",
        "com.mercadolibre", "com.shein", "com.temu",
        "shop", "store", "market", "buy", "deal", "coupon"
    )

    private val NEWS_PATTERNS = listOf(
        "com.cnn", "com.foxnews", "com.nytimes", "com.washingtonpost",
        "com.bbc", "com.google.android.apps.magazines",
        "com.flipboard", "com.smartnews", "com.newsbreak",
        "news", "gazette", "herald", "tribune", "journal", "times"
    )

    private val HEALTH_PATTERNS = listOf(
        "com.strava", "com.myfitnesspal", "com.fitbit", "com.nike",
        "com.underarmour", "com.peloton", "com.calm", "com.headspace",
        "com.flo", "com.google.android.apps.fitness",
        "fitness", "health", "workout", "exercise", "meditation", "yoga"
    )

    private val BROWSER_PATTERNS = listOf(
        "com.android.chrome", "org.mozilla.firefox", "com.brave.browser",
        "com.opera", "com.microsoft.emmx", "com.duckduckgo",
        "com.UCMobile", "com.vivaldi", "browser", "webview"
    )

    private val ALWAYS_SYSTEM = setOf(
        "com.android.systemui", "com.android.settings", "com.android.launcher",
        "com.android.providers", "com.android.vending", "com.google.android.gms",
        "com.google.android.gsf", "com.android.phone", "com.android.server.telecom",
        "com.android.emergency", "app.vigil.security"
    )

    /** Idempotent. The installed-app scan runs lazily (first query) so app start-up never blocks on it. */
    @Synchronized
    fun init(context: Context) {
        appCtx = context.applicationContext
        loadSettings()
        registerInstallReceiver()
        Thread { runCatching { ensureCache() } }.start()
    }

    /** Blocking first-time scan of the installed apps; call from a background thread. */
    fun warmUp() = ensureCache()

    @Synchronized
    private fun loadSettings() {
        if (settingsLoaded) return
        val c = ctx
        SecureKv.getStringSet(c, PREFS_NAME, KEY_OVERRIDES).forEach { entry ->
            val parts = entry.split("=", limit = 2)
            if (parts.size == 2) overrides[parts[0]] = parts[1]
        }
        pendingApproval.addAll(SecureKv.getStringSet(c, PREFS_NAME, KEY_PENDING))
        blockedApps.addAll(SecureKv.getStringSet(c, PREFS_NAME, KEY_BLOCKED))
        approvalMode = SecureKv.getBoolean(c, PREFS_NAME, KEY_APPROVAL_MODE, false)
        settingsLoaded = true
    }

    private fun saveOverrides() {
        val c = ctx
        SecureKv.putStringSet(c, PREFS_NAME, KEY_OVERRIDES, overrides.entries.map { "${it.key}=${it.value}" }.toSet())
        SecureKv.putStringSet(c, PREFS_NAME, KEY_PENDING, pendingApproval.toSet())
        SecureKv.putStringSet(c, PREFS_NAME, KEY_BLOCKED, blockedApps.toSet())
    }

    var approvalModeEnabled: Boolean
        get() { loadSettings(); return approvalMode }
        set(value) { loadSettings(); 
            approvalMode = value; SecureKv.putBoolean(ctx, PREFS_NAME, KEY_APPROVAL_MODE, value)
            // The apps that are here now are the ones the parent accepts by switching this on.
            saveKnown(null)
            if (value) Thread { runCatching { checkInstalled() } }.start()
            ScreenTimeManager.approvalsChanged()
        }

    /** An app waits for the parent or was refused, or new ones will be: true also while Screen Time is off. */
    fun holdsApps(): Boolean { loadSettings(); return (approvalMode || blockedApps.isNotEmpty()) && app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.PARENTAL) }

    private fun known(): Set<String>? = SecureKv.getString(ctx, PREFS_NAME, KEY_KNOWN)?.let { it.split(',').filter(String::isNotEmpty).toSet() }
    private fun saveKnown(apps: Set<String>?) = SecureKv.putString(ctx, PREFS_NAME, KEY_KNOWN, apps?.joinToString(","))

    /**
     * Compares the installed apps with the last look, because Android does not tell a closed app what was installed meanwhile. Called
     * when Vigil starts and every 15 minutes while controls are on. Blocking.
     */
    @Synchronized
    fun checkInstalled() {
        loadSettings()
        if (!approvalMode) return
        refreshCache()
        val here = cache.values.filter { !it.isSystem && it.packageName != ctx.packageName }.map { it.packageName }.toSet()
        val fresh = InstallRules.unseen(known(), here, pendingApproval + blockedApps)
        saveKnown(here)
        fresh.forEach { hold(it) }
    }

    /** A new app waits for the parent. One the parent already refused stays refused. */
    private fun hold(pkg: String) {
        val label = cache[pkg]?.label ?: pkg
        if (pkg in blockedApps) return
        pendingApproval.add(pkg)
        cache[pkg]?.let { cache[pkg] = it.copy(isApproved = false, isPendingApproval = true) }
        saveOverrides()
        Notifier.alert(ctx, "New App Installed", "$label was installed and needs approval", VigilApp.CH_PARENTAL, route = "parental")
    }


    /** Rescans the installed apps (real PackageManager data). Call from a background thread. */
    @Synchronized
    fun refreshCache() {
        loadSettings()
        val pm = ctx.packageManager
        val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
        val launchers = runCatching {
            pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
                .map { it.activityInfo.packageName }.toSet()
        }.getOrDefault(emptySet())
        val fresh = HashMap<String, AppInfo>()
        for (app in apps) {
            val pkg = app.packageName
            val label = runCatching { pm.getApplicationLabel(app).toString() }.getOrDefault(pkg)
            val isSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val autoCategory = categorize(pkg, app, pkg in launchers)
            val override = overrides[pkg]?.let { name ->
                runCatching { AppCategory.valueOf(name) }.getOrNull()
            }
            fresh[pkg] = AppInfo(
                packageName = pkg,
                label = label,
                category = autoCategory,
                isSystem = isSystem,
                isApproved = pkg !in blockedApps && pkg !in pendingApproval,
                isPendingApproval = pkg in pendingApproval,
                overriddenCategory = override
            )
        }
        cache.clear()
        cache.putAll(fresh)
        cacheLoaded = true
    }

    private fun ensureCache() { if (!cacheLoaded) refreshCache() }

    /**
     * A publisher prefix ("com.king") owns com.king.candycrush but not com.kingsoft.office (WPS Office is not a game).
     * A plain keyword ("music", "news") still matches anywhere in the package name.
     */
    private fun owns(pattern: String, pkgLower: String): Boolean {
        val p = pattern.lowercase().trimEnd('.')
        if ('.' !in p) return pkgLower.contains(p)
        return pkgLower == p || pkgLower.startsWith("$p.")
    }

    private fun categorize(pkg: String, info: ApplicationInfo, launchable: Boolean): AppCategory {
        // System plumbing first; user-facing preinstalled apps (Chrome, YouTube...) are still categorised below.
        if (ALWAYS_SYSTEM.any { pkg.startsWith(it) }) return AppCategory.SYSTEM
        val systemFlag = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        if (systemFlag && !launchable) return AppCategory.SYSTEM

        // Use Android's category if available (API 26+)
        when (info.category) {
            ApplicationInfo.CATEGORY_GAME -> return AppCategory.GAMES
            ApplicationInfo.CATEGORY_AUDIO, ApplicationInfo.CATEGORY_VIDEO,
            ApplicationInfo.CATEGORY_IMAGE -> return AppCategory.ENTERTAINMENT
            ApplicationInfo.CATEGORY_SOCIAL -> return AppCategory.SOCIAL_MEDIA
            ApplicationInfo.CATEGORY_NEWS -> return AppCategory.NEWS
            ApplicationInfo.CATEGORY_PRODUCTIVITY -> return AppCategory.PRODUCTIVITY
        }

        val pkgLower = pkg.lowercase()
        return when {
            SOCIAL_PATTERNS.any { owns(it, pkgLower) } -> AppCategory.SOCIAL_MEDIA
            GAME_PATTERNS.any { owns(it, pkgLower) } -> AppCategory.GAMES
            ENTERTAINMENT_PATTERNS.any { owns(it, pkgLower) } -> AppCategory.ENTERTAINMENT
            EDUCATION_PATTERNS.any { owns(it, pkgLower) } -> AppCategory.EDUCATION
            BROWSER_PATTERNS.any { owns(it, pkgLower) } -> AppCategory.BROWSER
            COMMUNICATION_PATTERNS.any { owns(it, pkgLower) } -> AppCategory.COMMUNICATION
            SHOPPING_PATTERNS.any { owns(it, pkgLower) } -> AppCategory.SHOPPING
            NEWS_PATTERNS.any { owns(it, pkgLower) } -> AppCategory.NEWS
            HEALTH_PATTERNS.any { owns(it, pkgLower) } -> AppCategory.HEALTH
            PRODUCTIVITY_PATTERNS.any { owns(it, pkgLower) } -> AppCategory.PRODUCTIVITY
            systemFlag -> AppCategory.SYSTEM
            else -> AppCategory.UNKNOWN
        }
    }

    fun getCategory(pkg: String): AppCategory {
        if (!cacheLoaded) return AppCategory.UNKNOWN // never trigger a full scan from a hot path
        return cache[pkg]?.effectiveCategory ?: AppCategory.UNKNOWN
    }

    fun getAppInfo(pkg: String): AppInfo? = cache[pkg]

    fun getAllApps(): List<AppInfo> { ensureCache(); return cache.values.toList() }

    /** Apps a parent would want to manage: everything user-facing (incl. preinstalled Chrome/YouTube), never Vigil itself. */
    fun getUserApps(): List<AppInfo> { ensureCache(); return cache.values
        .filter { it.effectiveCategory != AppCategory.SYSTEM && it.packageName != ctx.packageName }
        .sortedBy { it.label.lowercase() } }

    fun getAppsByCategory(category: AppCategory): List<AppInfo> {
        ensureCache()
        return cache.values.filter { it.effectiveCategory == category }.sortedBy { it.label.lowercase() }
    }

    fun setOverride(pkg: String, category: AppCategory) {
        overrides[pkg] = category.name
        cache[pkg]?.let { cache[pkg] = it.copy(overriddenCategory = category) }
        saveOverrides()
    }

    fun clearOverride(pkg: String) {
        overrides.remove(pkg)
        cache[pkg]?.let { cache[pkg] = it.copy(overriddenCategory = null) }
        saveOverrides()
    }

    fun isAppApproved(pkg: String): Boolean {
        loadSettings()
        // An app the parent explicitly blocked stays blocked even when approval mode is off.
        if (pkg in blockedApps) return false
        if (!approvalMode) return true
        return pkg !in pendingApproval
    }

    fun approveApp(pkg: String) {
        pendingApproval.remove(pkg)
        blockedApps.remove(pkg)
        cache[pkg]?.let { cache[pkg] = it.copy(isApproved = true, isPendingApproval = false) }
        saveOverrides()
        ScreenTimeManager.approvalsChanged()
    }

    fun denyApp(pkg: String) {
        pendingApproval.remove(pkg)
        blockedApps.add(pkg)
        cache[pkg]?.let { cache[pkg] = it.copy(isApproved = false, isPendingApproval = false) }
        saveOverrides()
        ScreenTimeManager.approvalsChanged()
    }

    fun requestApproval(pkg: String) {
        pendingApproval.add(pkg)
        cache[pkg]?.let { cache[pkg] = it.copy(isPendingApproval = true) }
        saveOverrides()
        Notifier.alert(
            ctx, "App Approval Request",
            "${cache[pkg]?.label ?: pkg} is requesting approval",
            VigilApp.CH_PARENTAL, route = "parental"
        )
    }

    fun getPendingApprovals(): List<AppInfo> {
        ensureCache()
        return cache.values.filter { it.isPendingApproval }.sortedBy { it.label.lowercase() }
    }

    fun getBlockedApps(): List<String> = blockedApps.toList()

    /** Also declared in the manifest as `AppCategoryManager$AppInstallReceiver`; delegates to the same handler. */
    class AppInstallReceiver : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            AppCategoryManager.init(context)
            AppCategoryManager.handlePackageChange(intent)
        }
    }

    internal fun handlePackageChange(intent: Intent) {
        val pkg = intent.data?.schemeSpecificPart ?: return
        when (intent.action) {
            Intent.ACTION_PACKAGE_ADDED -> {
                if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return // an update, not a new install
                Thread {
                    runCatching { refreshCache() }
                    synchronized(this) {
                        if (approvalMode) { hold(pkg); known()?.let { saveKnown(it + pkg) } }
                        if (pkg in blockedApps) Notifier.alert(ctx, "Blocked app installed again", "${cache[pkg]?.label ?: pkg} is still blocked by a parent.", VigilApp.CH_PARENTAL, route = "parental")
                    }
                }.start()
            }
            Intent.ACTION_PACKAGE_REMOVED -> {
                if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
                cache.remove(pkg)
                synchronized(this) {
                    // Only the parent's own screen lifts a block or a category: taking the app off and putting it back must not.
                    pendingApproval.remove(pkg)
                    known()?.let { saveKnown(it - pkg) }
                    saveOverrides()
                }
            }
        }
    }

    private fun registerInstallReceiver() {
        if (receiverRegistered) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) = handlePackageChange(intent)
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addDataScheme("package")
        }
        runCatching {
            ContextCompat.registerReceiver(ctx, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
            receiverRegistered = true
        }
    }
}

/** Which installed apps the parent has not seen yet. Nothing from Android. */
internal object InstallRules {
    /** [known]: the apps at the last look, or null when there was none: then what is here is the start, not news. */
    fun unseen(known: Set<String>?, here: Set<String>, decided: Set<String>): Set<String> = if (known == null) emptySet() else here - known - decided
}
