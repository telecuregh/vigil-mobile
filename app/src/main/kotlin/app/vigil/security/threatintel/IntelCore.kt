package app.vigil.security.threatintel

import app.vigil.security.knowledge.PackIndicator
import app.vigil.security.knowledge.PackLimits

/** The few things the engine needs from the phone at start, small enough to stand in for in a test. */
interface IntelHost {
    /** How many starts in a row the saved store could not be read. */
    fun strikes(): Int
    fun setStrikes(n: Int)
    /** The old plaintext store's text, or null when there is no such file. */
    fun readLegacy(): String?
    fun deleteLegacy()
}

/**
 * The whole threat-intelligence engine without Android: the signed pack's index, the indicators recorded on this
 * phone, the fusion of the two, the lookups each checker makes, and the match history.
 *
 * Lookups take no lock. The pack is one immutable object behind a volatile reference and the local records live in
 * concurrent maps, so the link checker, DNS Guard and call screening can all ask at once while a new pack is applied.
 */
class IntelCore(
    private val blobs: IntelBlobs? = null,
    private val clock: () -> Long = System::currentTimeMillis,
    /** Domains that must never be acted on as a whole: well-known sites and shared hosting platforms. */
    private val protectedDomain: (String) -> Boolean = { false },
    private val packLimit: Int = PackLimits.MAX_INDICATORS,
    localLimit: Int = 20_000,
) {
    @Volatile var pack: PackIndex = PackIndex.EMPTY
        private set
    val local = LocalIntelStore(blobs, clock, localLimit)
    val matches = IntelMatchLog()

    /**
     * Replaces every pack-sourced indicator with the ones in this pack, in one step. Indicators recorded on the phone
     * are separate and untouched. The new index is built completely before it is published, so a lookup running at
     * the same moment sees the old pack or the new one, never half of each.
     */
    @Synchronized fun applyPack(indicators: List<PackIndicator>, version: Int, issuedAt: Long = 0L): PackIndex {
        val next = PackIndex.build(indicators, version, issuedAt, clock(), packLimit, protectedDomain)
        pack = next
        return next
    }

    /** True once [start] has read the saved match history, which is what makes it safe to write it. */
    @Volatile private var historyReady = false

    /**
     * Opens everything saved on the phone, once, on the storage thread:
     *  1. the encrypted store. One failed read may be a passing fault, so nothing is thrown away for it; a store that
     *     cannot be read on two starts in a row will never open, and is replaced so saving works again.
     *  2. the plaintext file of versions up to 2.1.84: real records move into the encrypted store, the made-up sample
     *     entries do not, then the file is deleted. If the store cannot save right now, the file waits for the next start.
     *  3. the match history.
     */
    fun start(host: IntelHost, keepLegacySource: (String) -> Boolean = { true }) {
        if (local.open()) {
            if (host.strikes() != 0) host.setStrikes(0)
        } else {
            val strikes = host.strikes() + 1
            if (strikes >= 2) { local.reset(); host.setStrikes(0) } else host.setStrikes(strikes)
        }
        if (local.healthy) {
            val legacy = try { host.readLegacy() } catch (t: Throwable) { "" }
            if (legacy != null) {
                // Text that is not the old format (damaged, empty) has nothing to take over, and must not stay in plaintext.
                try { local.importLegacy(legacy, keepLegacySource) } catch (t: Throwable) { }
                if (local.healthy) host.deleteLegacy()
            }
        }
        val b = blobs ?: return
        try { b.read(IntelMatchLog.BLOB)?.let { matches.load(it) } } catch (t: Throwable) { runCatching { b.delete(IntelMatchLog.BLOB) } }
        historyReady = true
    }

    /** Saves the match history. Does nothing until [start] has run, so a saved history is never overwritten unread. */
    fun saveMatches() {
        val b = blobs ?: return
        if (historyReady) b.write(IntelMatchLog.BLOB, matches.encode())
    }

    /** The fused answer for one exact indicator, or null when no live evidence exists. */
    fun find(kind: IntelKind, key: String): IntelFinding? {
        val now = clock()
        val p = pack
        val i = p.find(kind, key)
        val packLive = i >= 0 && p.live(kind, i, now)
        val rec = local.get(kind, key)
        if (!packLive && rec == null) return null

        val evidence = ArrayList<IntelEvidence>(4)
        val weights = ArrayList<Int>(4)
        val names = ArrayList<String>(4)
        var signedConfidence = 0
        var why = ""
        var packNames: List<String> = emptyList()
        if (packLive) {
            signedConfidence = p.confidence(kind, i)
            why = p.why(kind, i)
            packNames = p.sources(kind, i)
            weights += signedConfidence
            // The server fused its own sources into one confidence for the entry, so each named source carries it.
            for (n in packNames) evidence += IntelEvidence(n, signedConfidence, SourceClass.SIGNED, p.builtAt, p.expires(kind, i), "ShieldLark threat list version ${p.version}")
            names += packNames
        }
        if (rec != null) {
            val live = rec.live(now).sortedByDescending { IntelFusion.weight(it.conf, IntelFusion.classOfLocal(it.name)) }
            for (s in live) {
                // A source the signed list already counted is the same witness, not a second one.
                if (packNames.any { it.equals(s.name, ignoreCase = true) }) continue
                val cls = IntelFusion.classOfLocal(s.name)
                val shown = IntelFusion.displayName(s.name)
                weights += IntelFusion.weight(s.conf, cls)
                evidence += IntelEvidence(shown, s.conf, cls, s.at, s.exp, s.ref)
                if (names.none { it.equals(shown, ignoreCase = true) }) names += shown
            }
        }
        val score = IntelFusion.score(weights)
        val band = IntelFusion.band(score, signedConfidence)
        if (band == IntelBand.NONE) return null
        return IntelFinding(kind, key, score, band, names, packLive, why.ifBlank { rec?.note.orEmpty() }, evidence,
            if (packLive) p.version else -1, rec?.first ?: p.builtAt, rec?.last ?: p.builtAt)
    }

    private fun stronger(a: IntelFinding?, b: IntelFinding?): IntelFinding? = when {
        a == null -> b
        b == null -> a
        b.band > a.band || (b.band == a.band && b.score > a.score) -> b
        else -> a
    }

    /**
     * The strongest listing for a host: the host itself or any parent domain with at least two labels, because a page
     * on login.bad.example belongs to bad.example. A raw address is looked up as an address.
     */
    fun findHost(host: String): IntelFinding? {
        val domains = pack.size(IntelKind.DOMAIN) + local.size(IntelKind.DOMAIN)
        val ips = local.size(IntelKind.IP)
        val categories = listOf(IntelKind.C2,IntelKind.MALWARE,IntelKind.PHISHING).filter { local.size(it)>0 }
        if (domains == 0 && ips == 0 && categories.isEmpty()) return null
        val h = IntelNorm.hostFast(host) ?: return null
        // Category records can also be campaign labels. Match the exact normalized host only.
        var best: IntelFinding? = null
        for (kind in categories) best = stronger(best,find(kind,h))
        if (IntelNorm.isIpv4(h)) return if (ips > 0) stronger(best,find(IntelKind.IP,h)) else best
        if (domains == 0) return best
        var start = 0
        while (true) {
            val candidate = if (start == 0) h else h.substring(start)
            if (candidate.indexOf('.') < 0) break
            best = stronger(best, find(IntelKind.DOMAIN, candidate))
            val dot = h.indexOf('.', start)
            if (dot < 0) break
            start = dot + 1
        }
        return best
    }

    data class LinkHit(val finding: IntelFinding, val exactLink: Boolean)

    /** Link checker: is this site, or this exact page, listed? */
    fun checkLink(host: String, url: String, record: Boolean = true): LinkHit? {
        if (pack.isEmpty && local.size == 0) return null
        val site = findHost(host)
        val page = if (pack.size(IntelKind.URL) + local.size(IntelKind.URL) == 0) null else IntelNorm.url(url)?.let { find(IntelKind.URL, it) }
        val best = stronger(site, page) ?: return null
        // Equal strength: the exact page is the more precise statement.
        val exact = page != null && (best === page || (site != null && page.band == site.band && page.score == site.score))
        val chosen = if (exact) page!! else best
        if (record) matches.record(chosen, IntelMatchLog.WHERE_LINK, clock())
        return LinkHit(chosen, exact)
    }

    /** File scanner: is this exact file (by SHA-256) listed? */
    fun checkFile(sha256: String, record: Boolean = true): IntelFinding? {
        if (pack.size(IntelKind.FILE_HASH) + local.size(IntelKind.FILE_HASH) + local.size(IntelKind.APK_HASH) == 0) return null
        val key = IntelNorm.hash(sha256) ?: return null
        val f = stronger(find(IntelKind.FILE_HASH, key), if (local.size(IntelKind.APK_HASH) > 0) find(IntelKind.APK_HASH, key) else null) ?: return null
        if (record) matches.record(f, IntelMatchLog.WHERE_FILE, clock())
        return f
    }

    /** Call and text screening: is this exact number listed? Only full international numbers can be. */
    fun checkPhone(number: String, record: Boolean = true): IntelFinding? {
        if (pack.size(IntelKind.PHONE) + local.size(IntelKind.PHONE) == 0) return null
        val key = IntelNorm.phone(number) ?: return null
        val f = find(IntelKind.PHONE, key) ?: return null
        if (record) matches.record(f, IntelMatchLog.WHERE_PHONE, clock())
        return f
    }

    /**
     * DNS Guard: the listing that justifies refusing this name, or null. Only PROOF counts, and PROOF needs the signed
     * list, so with no signed domains there is nothing to do and the answer is immediate.
     */
    fun dnsBlock(domain: String, record: Boolean = true): IntelFinding? {
        if (pack.size(IntelKind.DOMAIN) == 0) return null
        val f = findHost(domain) ?: return null
        if (!IntelConsult.blocksDns(f)) return null
        if (record) matches.record(f, IntelMatchLog.WHERE_DNS, clock())
        return f
    }

    /** What a lookup found. [finding] is null when nothing lists it. */
    data class Answer(val kind: IntelKind, val query: String, val finding: IntelFinding?, val exactLink: Boolean = false)

    /** A lookup by type, as the assistant and other code ask it. Never counts as a match on this phone. */
    fun lookup(kind: IntelKind, raw: String): Answer {
        val text = raw.trim()
        return when (kind) {
            IntelKind.URL -> {
                val key = IntelNorm.url(text)
                val host = key?.substringBefore('/')?.let { if (it.startsWith("[")) it else it.substringBefore(':') }
                val hit = if (key == null || host == null) null else checkLink(host, text, record = false)
                Answer(kind, key ?: text, hit?.finding, hit?.exactLink == true)
            }
            IntelKind.DOMAIN -> {
                // Someone may hand over a full link where a site name was expected; the site is what gets checked.
                val host = IntelNorm.host(text) ?: IntelNorm.url(text)?.substringBefore('/')?.substringBefore(':')
                Answer(kind, host ?: text, host?.let(::findHost))
            }
            IntelKind.PHONE -> {
                val key = IntelQuery.phone(text) ?: IntelNorm.phone(text)
                Answer(kind, key ?: text, key?.let { find(IntelKind.PHONE, it) })
            }
            IntelKind.FILE_HASH, IntelKind.APK_HASH -> {
                val key = IntelNorm.hash(text)
                Answer(kind, key ?: text, key?.let { checkFile(it, record = false) })
            }
            else -> {
                val key = IntelNorm.key(kind, text)
                Answer(kind, key ?: text, key?.let { find(kind, it) })
            }
        }
    }

    /** The lookup box: works out what was typed, then looks it up. Null when it is not something Vigil can look up. */
    fun lookupAny(input: String): Answer? = IntelQuery.classify(input)?.let { lookup(it.kind, it.text) }

    /** Everything the Threat intelligence screen shows about the list itself. Every number is counted here, live. */
    data class Status(
        /** -1 until a signed pack has been applied in this run of the app. */
        val packVersion: Int,
        val packIssuedAt: Long,
        val packAppliedAt: Long,
        val total: Int,
        /** Entries the signed list alone rates as proof. */
        val strong: Int,
        val byKind: List<Pair<IntelKind, Int>>,
        val bySource: List<Pair<String, Int>>,
        val onThisPhone: Int,
        val skipped: PackSkipped,
        val storeProblem: String?,
    )

    fun status(): Status {
        val now = clock()
        val p = pack
        val perKind = LinkedHashMap<IntelKind, Int>()
        val perSource = LinkedHashMap<String, Int>()
        for ((name, n) in p.sourceCounts(now)) perSource[name] = n
        for (k in IntelKind.entries) { val n = p.liveCount(k, now); if (n > 0) perKind[k] = n }
        var localLive = 0
        for (rec in local.all()) {
            val live = rec.live(now)
            if (live.isEmpty()) continue
            localLive++
            // An indicator that is also on the signed list is one indicator, not two.
            val i = p.find(rec.kind, rec.key)
            if (i < 0 || !p.live(rec.kind, i, now)) perKind[rec.kind] = (perKind[rec.kind] ?: 0) + 1
            for (s in live) { val shown = IntelFusion.displayName(s.name); perSource[shown] = (perSource[shown] ?: 0) + 1 }
        }
        return Status(
            packVersion = p.version, packIssuedAt = p.issuedAt, packAppliedAt = p.builtAt,
            total = perKind.values.sum(), strong = p.strongCount(now),
            byKind = perKind.entries.sortedByDescending { it.value }.map { it.key to it.value },
            bySource = perSource.entries.sortedByDescending { it.value }.map { it.key to it.value },
            onThisPhone = localLive, skipped = p.skipped, storeProblem = local.problem,
        )
    }

    /** The fused view of every indicator recorded on this phone (the signed list is not expanded into objects). */
    fun localFindings(): List<IntelFinding> = local.all().mapNotNull { find(it.kind, it.key) }
}
