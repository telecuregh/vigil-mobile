package app.vigil.security.vpnguard

import android.content.Context
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Decides which DNS lookups are refused. Vigil ships no list of malicious sites of its own: those come from the signed
 * threat list (ThreatIntelEngine.blocksDomain) and the live phishing list (PhishList). Ads and trackers come from a dated
 * public list ([AdHosts]) with its own switch. The person's allow and block rules come before all of them.
 */
object DnsBlocker {
    private lateinit var appContext: Context
    /** The ad and tracker list. Null until it has been read, which happens in the background after start. */
    @Volatile private var ads: AdHosts? = null
    private val whitelist = ConcurrentHashMap.newKeySet<String>()
    private val customBlocklist = ConcurrentHashMap.newKeySet<String>()

    // Stats
    val totalQueries = AtomicLong(0)
    val blockedQueries = AtomicLong(0)
    val blockedToday = AtomicInteger(0)
    private var todayDate = ""
    val topBlocked = ConcurrentHashMap<String, AtomicInteger>()
    private val queryLog = java.util.concurrent.ConcurrentLinkedDeque<DnsLogEntry>()
    private const val MAX_LOG_ENTRIES = 500

    // Logging toggle
    var loggingEnabled: Boolean = false

    data class DnsLogEntry(
        val domain: String,
        val blocked: Boolean,
        val source: String, // a BlockReason name in lower case, or "allowed"
        val timestamp: Long = System.currentTimeMillis()
    )

    @Volatile private var initialized = false

    @Synchronized
    fun init(ctx: Context) {
        appContext = ctx.applicationContext
        if (initialized) return
        initialized = true
        loadCustomBlocklist()
        loadWhitelist()
        kotlin.concurrent.thread(name = "vigil-ad-hosts", isDaemon = true) { loadAdHosts() }
    }

    private fun loadAdHosts() {
        try {
            ads = appContext.assets.open(AdHosts.ASSET).bufferedReader().useLines { AdHosts.parse(it) }
            adListDate = appContext.assets.open(AdHosts.CREDIT_ASSET).bufferedReader().use { AdHosts.credit(it.readText(), "List date") }.orEmpty()
        } catch (t: Throwable) {
            app.vigil.security.core.CrashReporter.recordCaught("DnsBlocker.adHosts", t)
        }
    }

    /** Date of the ad and tracker list ("2026-12-15"), or "" while it isn't loaded. */
    @Volatile var adListDate: String = ""
        private set
    val adListSize: Int get() = ads?.size ?: 0

    private val sp get() = appContext.getSharedPreferences("vigil_dns", Context.MODE_PRIVATE)

    /** Block ads and trackers. Separate from malicious sites (VpnConfigStore.dnsBlockingEnabled). */
    var adBlockingEnabled: Boolean
        get() = initialized && sp.getBoolean("block_ads", true)
        set(v) { sp.edit().putBoolean("block_ads", v).apply() }

    /**
     * Why a lookup for [domain] must be refused, or null if it may go through. See [DnsRules.decide] for the order.
     * [malicious] and [adsAndTrackers] are the person's two switches; their own allow and block rules always apply.
     */
    fun check(domain: String, malicious: Boolean = VpnConfigStore.dnsBlockingEnabled, adsAndTrackers: Boolean = adBlockingEnabled): BlockReason? {
        val name = domain.trim().lowercase().trimEnd('.')
        totalQueries.incrementAndGet()
        checkResetDaily()
        val reason = DnsRules.decide(
            parental = { parentalReason(name) != null },
            allowed = { DnsRules.covered(whitelist, name) },
            blocked = { DnsRules.covered(customBlocklist, name) },
            // Only names the signed list proves malicious (high confidence); a weaker listing never blocks.
            threat = { runCatching { app.vigil.security.threatintel.ThreatIntelEngine.blocksDomain(name) }.getOrNull() != null },
            phishing = { runCatching { app.vigil.security.ml.PhishList.blocksSite(name) }.getOrDefault(false) },
            ad = { ads?.contains(name) == true },
            malicious = malicious, ads = adsAndTrackers,
        )
        // Parental blocks have their own history in Parental Controls.
        if (reason != null && reason != BlockReason.PARENTAL) recordBlock(name, reason)
        logQuery(name, reason != null, reason?.name?.lowercase() ?: "allowed")
        return reason
    }

    /** True if a lookup for [domain] must be refused. With [lists] off, only parental website filtering applies. */
    fun shouldBlock(domain: String, lists: Boolean = true): Boolean {
        if (lists) return check(domain, malicious = true) != null
        return parentalReason(domain.trim().lowercase().trimEnd('.')) != null
    }

    private fun parentalReason(name: String): String? =
        runCatching { app.vigil.security.parental.ContentFilter.checkDomain(name) }.getOrNull()

    // Blocked names from Vigil's lists, newest first, kept in memory only, so the person can allow one that shouldn't be blocked.
    private val recent = java.util.concurrent.ConcurrentLinkedDeque<Blocked>()

    data class Blocked(val domain: String, val at: Long, val reason: BlockReason)

    /** Recently blocked names (newest first, one entry per name). */
    fun recentlyBlocked(max: Int = 30): List<Pair<String, Long>> = recentBlocks(max).map { it.domain to it.at }

    /** The same, with the reason for each. */
    fun recentBlocks(max: Int = 30): List<Blocked> = recent.distinctBy { it.domain }.take(max)

    private fun recordBlock(domain: String, reason: BlockReason) {
        recent.addFirst(Blocked(domain, System.currentTimeMillis(), reason))
        while (recent.size > 200) recent.pollLast()
        blockedQueries.incrementAndGet()
        blockedToday.incrementAndGet()

        // Track top blocked - keep top 100
        val baseDomain = extractBaseDomain(domain)
        topBlocked.computeIfAbsent(baseDomain) { AtomicInteger(0) }.incrementAndGet()
        if (topBlocked.size > 100) {
            val min = topBlocked.entries.minByOrNull { it.value.get() }
            if (min != null) topBlocked.remove(min.key)
        }
    }

    private fun logQuery(domain: String, blocked: Boolean, source: String) {
        if (!loggingEnabled) return
        queryLog.addFirst(DnsLogEntry(domain, blocked, source))
        while (queryLog.size > MAX_LOG_ENTRIES) queryLog.removeLast()
    }

    private fun checkResetDaily() {
        val today = java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US)
            .format(java.util.Date())
        if (today != todayDate) {
            todayDate = today
            blockedToday.set(0)
        }
    }

    fun getRecentLogs(count: Int = 50): List<DnsLogEntry> = queryLog.take(count)

    fun getTopBlockedDomains(count: Int = 20): List<Pair<String, Int>> =
        topBlocked.entries
            .sortedByDescending { it.value.get() }
            .take(count)
            .map { it.key to it.value.get() }

    // --- Whitelist management ---

    @Synchronized fun addToWhitelist(domain: String) {
        whitelist.add(domain.trim().lowercase().trimEnd('.'))
        persistWhitelist()
    }

    @Synchronized fun removeFromWhitelist(domain: String) {
        whitelist.remove(domain.trim().lowercase().trimEnd('.'))
        persistWhitelist()
    }

    fun getWhitelist(): Set<String> = whitelist.toSet()

    /** Exact host identification without counting another DNS query or changing the filtering decision. */
    internal fun adMatch(name: String) = ads?.contains(name) == true
    internal fun userBlocks(name: String) =
        !DnsRules.covered(whitelist, name) && DnsRules.covered(customBlocklist, name)

    /** Only a previously identified ad host may be saved here. Never remove a broader allow rule. */
    @Synchronized internal fun blockObserved(name: String): Boolean {
        if (!initialized || !adMatch(name) || DnsRules.covered(whitelist - name, name)) return false
        updateConfirmed(name, true)
        if (name in whitelist) {
            val target = File(appContext.filesDir, "dns_whitelist.txt")
            val tmp = File.createTempFile("dns-", ".tmp", target.parentFile)
            try {
                tmp.writeText((whitelist - name).joinToString("\n"))
                java.nio.file.Files.move(tmp.toPath(), target.toPath(), java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING)
                whitelist.remove(name)
            } finally { tmp.delete() }
        }
        return userBlocks(name)
    }

    // --- Custom blocklist management ---

    @Synchronized
    fun addToCustomBlocklist(domain: String) {
        customBlocklist.add(domain.trim().lowercase().trimEnd('.'))
        persistCustomBlocklist()
    }

    @Synchronized
    fun removeFromCustomBlocklist(domain: String) {
        customBlocklist.remove(domain.trim().lowercase().trimEnd('.'))
        persistCustomBlocklist()
    }

    /** Write the requested list first, so the assistant can acknowledge a durable change. */
    @Synchronized
    internal fun updateConfirmed(domain: String, block: Boolean): Boolean {
        check(initialized)
        if (customBlocklist.contains(domain) == block) return false
        val updated = if (block) customBlocklist + domain else customBlocklist - domain
        val target = File(appContext.filesDir, "dns_custom_blocklist.txt")
        val tmp = File.createTempFile("dns-", ".tmp", target.parentFile)
        try {
            tmp.writeText(updated.joinToString("\n"))
            java.nio.file.Files.move(tmp.toPath(), target.toPath(), java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                java.nio.file.StandardCopyOption.REPLACE_EXISTING)
            if (block) customBlocklist.add(domain) else customBlocklist.remove(domain)
            return true
        } finally { tmp.delete() }
    }

    fun getCustomBlocklist(): Set<String> = customBlocklist.toSet()

    /** Import a blocklist from a hosts-file-format string (one domain per line, # comments). */
    suspend fun importBlocklist(content: String): Int = synchronized(this) {
        var count = 0
        val spaces = Regex("\\s+")
        val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
        content.lineSequence().forEach { line ->
            val parts = line.substringBefore('#').trim().split(spaces)
            val names = when (parts.first()) {
                "0.0.0.0", "127.0.0.1", "::1", "::" -> parts.drop(1)
                else -> if (parts.size == 1) parts else emptyList()
            }
            for (name in names) {
                val domain = name.lowercase().removeSuffix(".")
                if (domain.length <= 253 && '.' in domain && domain.any { it in 'a'..'z' } &&
                    domain.split('.').all(label::matches) && customBlocklist.add(domain)) count++
            }
        }
        persistCustomBlocklist()
        return count
    }

    // --- Persistence ---

    private fun persistWhitelist() {
        try {
            File(appContext.filesDir, "dns_whitelist.txt").writeText(whitelist.joinToString("\n"))
        } catch (_: Exception) { }
    }

    private fun persistCustomBlocklist() {
        try {
            File(appContext.filesDir, "dns_custom_blocklist.txt").writeText(customBlocklist.joinToString("\n"))
        } catch (_: Exception) { }
    }

    private fun loadWhitelist() {
        try {
            val f = File(appContext.filesDir, "dns_whitelist.txt")
            if (f.exists()) f.readLines().filter { it.isNotBlank() }.forEach { whitelist.add(it) }
        } catch (_: Exception) { }
    }

    private fun loadCustomBlocklist() {
        try {
            val f = File(appContext.filesDir, "dns_custom_blocklist.txt")
            if (f.exists()) f.readLines().filter { it.isNotBlank() }.forEach { customBlocklist.add(it) }
        } catch (_: Exception) { }
    }

    private fun extractBaseDomain(domain: String): String {
        val parts = domain.split('.')
        return if (parts.size > 2) parts.takeLast(2).joinToString(".") else domain
    }
}

/**
 * Compressed trie (radix tree) optimized for domain lookups.
 * Domains are stored reversed (e.g., "com.google.ads") for efficient suffix matching.
 */
class DomainTrie {
    private class Node {
        val children = HashMap<String, Node>(4)
        var isEnd = false
    }

    private val root = Node()
    private var count = 0

    /**
     * Insert a domain into the trie.
     * "ads.google.com" is stored as labels ["com", "google", "ads"]
     */
    fun insert(domain: String) {
        val labels = domain.trim().lowercase().trimEnd('.').split('.').reversed()
        var node = root
        for (label in labels) {
            node = node.children.getOrPut(label) { Node() }
        }
        if (!node.isEnd) {
            node.isEnd = true
            count++
        }
    }

    /**
     * Check if a domain or any of its parent domains is in the trie.
     * E.g., if "google.com" is blocked, "ads.google.com" is also blocked.
     */
    fun contains(domain: String): Boolean {
        val labels = domain.trim().lowercase().trimEnd('.').split('.').reversed()
        var node = root
        for (label in labels) {
            // If a parent domain is an endpoint, all subdomains are blocked
            if (node.isEnd) return true
            node = node.children[label] ?: return false
        }
        return node.isEnd
    }

    fun size(): Int = count

    fun clear() {
        root.children.clear()
        count = 0
    }
}
