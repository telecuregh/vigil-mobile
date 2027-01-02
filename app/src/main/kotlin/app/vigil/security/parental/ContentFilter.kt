package app.vigil.security.parental

import android.content.Context
import app.vigil.security.VigilApp
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * URL-based web content filtering using published, licensed website lists (see assets/parental/CREDITS.txt).
 * Integrates with VPN service for network-level blocking and with VigilAccessibilityService
 * for detecting URLs in browser apps.
 */
object ContentFilter {

    enum class FilterCategory(val label: String, val description: String) {
        ADULT("Adult Content", "Pornography and other adult sites, and some sites showing graphic violence"),
        GAMBLING("Gambling", "Online casinos, betting and lottery sites"),
        VIOLENCE("Violence & Weapons", "Graphic violence, weapon sales, extremist content"),
        DRUGS("Drugs & Alcohol", "Drug use, sales, alcohol, tobacco, vaping"),
        HATE("Hate & Extremism", "Hate speech, extremist organizations, discrimination"),
        SOCIAL_MEDIA("Social Media", "Facebook, Instagram, TikTok, Snapchat, Reddit and others. Also WhatsApp, Messenger, LinkedIn and dating sites"),
        GAMING("Online Gaming", "Browser games, game downloads, gaming communities"),
        SHOPPING("Shopping", "E-commerce, online marketplaces, auction sites"),
        MALWARE("Malware & Phishing", "Dangerous and scam sites, judged by ShieldLark's link checker"),
        STREAMING("Streaming", "Video & music streaming, live streams"),
        PROXY("Proxy & VPN", "Web proxies, VPN services, anonymizers")
    }

    @Serializable
    data class FilterConfig(
        val enabled: Boolean = false,
        val blockedCategories: Set<String> = setOf(
            FilterCategory.ADULT.name,
            FilterCategory.GAMBLING.name,
            FilterCategory.MALWARE.name
        ),
        val safeSearchEnabled: Boolean = true,
        val youtubeRestricted: Boolean = true,
        val customBlocklist: Set<String> = emptySet(),
        val customAllowlist: Set<String> = emptySet()
    )

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    private var appCtx: Context? = null
    private val ctx: Context get() = appCtx ?: VigilApp.instance.applicationContext.also { appCtx = it }
    private val db: UsageDatabase get() = UsageDatabase.get(ctx)
    @Volatile private var config = FilterConfig()

    @Volatile private var initialized = false

    private const val PREFS_NAME = "vigil_content_filter"
    private const val KEY_CONFIG = "config"

    /** Idempotent; every public entry point self-initialises, so call order no longer matters. */
    @Synchronized
    fun init(context: Context) {
        if (initialized) return
        appCtx = context.applicationContext
        loadConfig()
        initialized = true
    }

    private fun ensure() { if (!initialized) init(VigilApp.instance) }

    fun getConfig(): FilterConfig { ensure(); return config }

    fun updateConfig(newConfig: FilterConfig) {
        ensure()
        config = newConfig
        saveConfig()
        EventLog.add(EventKind.PARENTAL, Severity.INFO, "Content filter updated",
            "categories=${newConfig.blockedCategories.size}, safeSearch=${newConfig.safeSearchEnabled}")
        ParentalWatch.checkSoon()
    }

    fun setCategoryEnabled(category: FilterCategory, enabled: Boolean) {
        val cats = config.blockedCategories.toMutableSet()
        if (enabled) cats += category.name else cats -= category.name
        updateConfig(config.copy(blockedCategories = cats))
    }

    fun addToBlocklist(domain: String) {
        val d = normalizeDomain(domain)
        updateConfig(config.copy(customBlocklist = config.customBlocklist + d))
    }

    fun removeFromBlocklist(domain: String) {
        val d = normalizeDomain(domain)
        updateConfig(config.copy(customBlocklist = config.customBlocklist - d))
    }

    fun addToAllowlist(domain: String) {
        val d = normalizeDomain(domain)
        updateConfig(config.copy(customAllowlist = config.customAllowlist + d))
    }

    fun removeFromAllowlist(domain: String) {
        val d = normalizeDomain(domain)
        updateConfig(config.copy(customAllowlist = config.customAllowlist - d))
    }

    /**
     * Check if a URL should be blocked.
     * Returns the category name if blocked, null if allowed.
     */
    fun checkUrl(url: String): String? {
        ensure()
        if (!isActive()) return null

        val domain = extractDomain(url) ?: return null
        val normalized = normalizeDomain(domain)

        // Allowlist takes priority
        if (normalized in config.customAllowlist || config.customAllowlist.any { normalized.endsWith(".$it") }) {
            return null
        }

        // Custom blocklist
        if (normalized in config.customBlocklist || config.customBlocklist.any { normalized.endsWith(".$it") }) {
            recordHit(normalized, "CUSTOM_BLOCKED")
            return "Blocked by custom blocklist"
        }

        // SafeSearch and YouTube Restricted Mode are enforced at the DNS level (see vpnguard/SafeSearchDns).

        val category = config.blockedCategories.firstOrNull { sites[it]?.contains(normalized) == true }
        if (category != null) {
            recordHit(normalized, category)
            return FilterCategory.valueOf(category).label
        }

        // Malware & phishing: use Vigil's real on-device URL classifier instead of a (previously fake) static list.
        if (FilterCategory.MALWARE.name in config.blockedCategories) {
            val verdict = runCatching { UrlAnalyzer.analyze(ctx, if (url.contains("://")) url else "https://$url") }.getOrNull()
            if (verdict != null && verdict.severity >= Severity.HIGH) {
                recordHit(normalized, FilterCategory.MALWARE.name)
                return FilterCategory.MALWARE.label
            }
        }

        return null
    }

    /** Set while a trusted person whose profile has "Content filter on" is using the phone (see TrustManager). */
    @Volatile var profileOverride: Boolean = false

    /** True when websites are being filtered right now: parental controls turned it on, or a trusted user's profile did. */
    fun isActive(): Boolean { ensure(); return (config.enabled || profileOverride) && app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.PARENTAL) }

    /** Check a domain (not full URL) */
    fun checkDomain(domain: String): String? {
        if (WebFilterCheck.sawLookup(domain)) return "ShieldLark's own check"
        return checkUrl("https://$domain/")
    }

    private fun recordHit(domain: String, category: String) {
        runCatching { db.recordFilterHit(domain, category) }
        EventLog.add(EventKind.PARENTAL, Severity.LOW, "Content blocked", "$domain ($category)")
    }

    /* ── Domain extraction ── */

    internal fun extractDomain(url: String): String? {
        val clean = url.trim().lowercase()
        val withoutProto = when {
            clean.startsWith("https://") -> clean.removePrefix("https://")
            clean.startsWith("http://") -> clean.removePrefix("http://")
            clean.startsWith("//") -> clean.removePrefix("//")
            else -> clean
        }
        val domain = withoutProto.substringBefore("/").substringBefore("?").substringBefore("#")
            .substringAfterLast("@").substringBefore(":").trimEnd('.')
        return if (domain.contains(".") && domain.length > 3) domain else null
    }

    private fun normalizeDomain(domain: String): String =
        domain.trim().lowercase().removePrefix("www.").removeSuffix(".")

    /* ── Website lists ── */

    @Serializable
    data class ListInfo(val count: Int, val source: String, val date: String, val sha256: String)

    /** The published lists shipped with the app: category name to size, source and date (assets/parental/index.json). */
    val lists: Map<String, ListInfo> by lazy {
        runCatching { json.decodeFromString<Map<String, ListInfo>>(ctx.assets.open("parental/index.json").bufferedReader().use { it.readText() }) }.getOrDefault(emptyMap())
    }

    // Loaded on the first lookup, which happens on a background thread, not while the app starts.
    private val sites: Map<String, SiteList> by lazy {
        lists.keys.mapNotNull { name ->
            runCatching { SiteList.parse(ctx.assets.open("parental/${name.lowercase()}.bin").use { it.readBytes() }) }.getOrNull()?.let { name to it }
        }.toMap()
    }

    fun credits(): String = runCatching { ctx.assets.open("parental/CREDITS.txt").bufferedReader().use { it.readText() } }.getOrDefault("")

    /** Only categories with something real behind them: a published list, or Vigil's own link checker. */
    val availableCategories: List<FilterCategory> get() = FilterCategory.entries.filter { it == FilterCategory.MALWARE || it.name in lists }

    /** Categories this phone had switched on in an older version that Vigil no longer offers, because it has no real list for them. */
    @Volatile var retiredCategories: List<FilterCategory> = emptyList()
        private set

    private fun loadConfig() {
        val raw = SecureKv.getString(ctx, PREFS_NAME, KEY_CONFIG)
        if (raw != null) {
            config = runCatching { json.decodeFromString<FilterConfig>(raw) }.getOrDefault(FilterConfig())
        }
        // Never report or count a category that filters nothing.
        val real = availableCategories.map { it.name }.toSet()
        if (raw != null) retiredCategories = config.blockedCategories.filter { it !in real }.mapNotNull { n -> FilterCategory.entries.firstOrNull { it.name == n } }
        config = config.copy(blockedCategories = config.blockedCategories intersect real)
    }

    private fun saveConfig() {
        SecureKv.putString(ctx, PREFS_NAME, KEY_CONFIG, json.encodeToString(config))
    }

    fun getFilterHitsToday(): List<UsageDatabase.FilterHit> { ensure(); return db.getFilterHits() }

    /** Stats for the dashboard */
    data class FilterStats(val totalBlocked: Int, val byCategoryToday: Map<String, Int>)

    fun getStats(): FilterStats {
        ensure()
        val hits = db.getFilterHits()
        val byCategory = hits.groupBy { it.category }.mapValues { it.value.size }
        return FilterStats(hits.size, byCategory)
    }
}
