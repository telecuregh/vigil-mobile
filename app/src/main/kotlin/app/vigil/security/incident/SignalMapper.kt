package app.vigil.security.incident

/**
 * Turns one event-log record into the attack-story signals it stands for.
 *
 * The mapping follows what the detectors really write (their kinds, titles and tags) and the tags the newer engines
 * agreed on (`drift:*`, `payee:*`, `ai-injection`, `ai-held`, `pack:*`, `command:*`). It reads tags and kinds first
 * and titles only where a detector gives nothing else, so a reworded title does not silently break a chain.
 *
 * It returns nothing for: events the story engine wrote itself (tag `story`), kinds that are not threats (updates,
 * the vault, SOS, family, Vigil's own system notes), "screened: looks normal" records, results a person or a later
 * check cleared, and working notes such as "could not be screened".
 *
 * An event gives at most one main signal, plus marker signals (AI instruction found, knowledge-pack pattern).
 */
object SignalMapper {

    private const val INFO = 0
    private const val LOW = 1
    private const val MEDIUM = 2
    private const val HIGH = 3

    private val NON_THREAT_KINDS = setOf("UPDATE", "SYSTEM", "VAULT", "SOS", "FAMILY")
    private val OWN_PACKAGES = setOf("app.vigil.security", "app.vigil.security.debug")

    /** Baseline facets, as fixed in the builders' contract. */
    private val DRIFT_FACETS = setOf("apps", "accessibility", "device_admin", "notification_listener", "default_sms", "default_dialer",
        "vpn", "private_dns", "ca_certs", "install_sources", "overlay", "usb_debug")

    /**
     * Remote-control tools that phone scammers talk people into installing. Matched by the vendor's package prefix so
     * a vendor's host, support and plugin apps are all covered. These are legitimate apps; installing one right after
     * a flagged call is the warning sign, not the app itself.
     */
    private val REMOTE_TOOLS = listOf(
        "com.anydesk." to "AnyDesk",
        "com.teamviewer." to "TeamViewer",
        "com.carriez.flutter_hbb" to "RustDesk",
        "com.sand.air" to "AirDroid",
        "com.splashtop." to "Splashtop",
        "com.logmein." to "LogMeIn Rescue",
        "com.zoho.assist" to "Zoho Assist",
        "net.christianbeier.droidvnc_ng" to "droidVNC",
    )

    private val CODE_WORDS = Regex("\\b(otp|one[- ]time (?:pass)?(?:word|code)|verification code|security code|passcode|password|pin|cvv|login details|seed phrase|recovery phrase|" +
        "(?:read|send|share|give|tell|text|forward)(?: me| us)? (?:the|your|that) code|the code (?:we|i) sent)\\b")
    private val PAY_WORDS = Regex("\\b(gift ?cards?|wire transfer|bank transfer|send (?:me |us )?(?:the )?money|bitcoin|crypto|usdt|western union|moneygram|processing fee|release fee|pay (?:now|immediately|today))\\b")
    private val REMOTE_WORDS = Regex("\\b(anydesk|teamviewer|quick ?support|rustdesk|airdroid|remote access|screen shar(?:e|ing)|share your screen)\\b")
    private val INSTALLER = Regex("\\.(apk|xapk|apks|apkm)$")

    /** Name of a known remote-control tool, or null. */
    fun remoteTool(pkg: String): String? = REMOTE_TOOLS.firstOrNull { pkg.lowercase().startsWith(it.first) }?.second

    /**
     * @param kind the event kind's name (for example "SMS"); @param severity its ordinal, 0 INFO to 4 CRITICAL.
     * @param watch company names from breach alerts the engine is still watching; a message that names one gets that
     *   name as a link key. Only the matched name is kept, never the message's other words.
     */
    fun fromEvent(
        id: Long, ts: Long, kind: String, severity: Int, title: String, detail: String, source: String,
        tags: List<String>, watch: Collection<String> = emptyList(),
    ): List<Signal> {
        val k = kind.trim().uppercase()
        val tagList = tags.map { it.trim() }.filter { it.isNotEmpty() }
        val lower = tagList.map { it.lowercase() }
        if ("story" in lower || lower.any { it.startsWith("story:") }) return emptyList()
        if (k in NON_THREAT_KINDS || severity <= INFO) return emptyList()
        // Cleared by the person's AI check on an old version, a clean receipt, or a payee the person verified: not a threat.
        if ("ai-cleared" in lower || "clean" in lower || "payee:verified" in lower) return emptyList()

        val main = mainSignal(id, ts, k, severity, title.trim(), detail, source.trim(), tagList, lower, watch)
        val shared = main?.entities ?: (tagEntities(tagList) + Entities.contact(source)).distinct()
        val out = ArrayList<Signal>(3)
        if (main != null) out += main
        fun marker(type: SignalType, strength: Strength, line: String) =
            out.add(Signal(id, ts, type, strength, shared, line, main?.subject.orEmpty(), emptyList(), k, severity))
        if ("ai-injection" in lower) marker(SignalType.AI_INJECTION, Strength.PROOF, "The message tried to give instructions to an AI checker")
        if ("pack" in lower || lower.any { it.startsWith("pack:") })
            marker(SignalType.PACK_PATTERN, if (severity >= HIGH) Strength.PROOF else Strength.HINT, "Matches a scam pattern from ShieldLark's latest knowledge update")
        return out
    }

    /** The event being mapped, so the helpers below can build signals without eight parameters each. */
    private class Ev(val id: Long, val ts: Long, val kind: String, val severity: Int, val title: String, val tagKeys: List<String>) {
        val bySeverity: Strength get() = if (severity >= HIGH) Strength.PROOF else Strength.HINT
        fun make(type: SignalType, strength: Strength = bySeverity, entities: List<String> = tagKeys, subject: String = "",
                 facets: List<String> = emptyList(), line: String = title) =
            Signal(id, ts, type, strength, entities.distinct().take(12), line.take(140), subject.take(80), facets, kind, severity)
    }

    private fun mainSignal(
        id: Long, ts: Long, k: String, severity: Int, title: String, detail: String, source: String,
        tags: List<String>, lower: List<String>, watch: Collection<String>,
    ): Signal? {
        val tagKeys = tagEntities(tags)
        val ev = Ev(id, ts, k, severity, title, tagKeys)
        fun make(type: SignalType, strength: Strength = ev.bySeverity, entities: List<String> = tagKeys, subject: String = "",
                 facets: List<String> = emptyList(), line: String = title) = ev.make(type, strength, entities, subject, facets, line)

        // --- Engines that describe themselves with agreed tags ---
        if ("drift" in lower) return drift(ev, source, tags, lower)
        if ("payee" in lower) {
            val who = (tagKeys + Entities.contact(source)).distinct()
            val name = display(source)
            return when {
                "payee:impersonation" in lower -> make(SignalType.PAYEE_IMPERSONATION, entities = who, subject = name)
                "payee:number_change" in lower -> make(SignalType.PAYEE_NUMBER_CHANGE, entities = who, subject = name)
                "payee:new_destination" in lower -> make(SignalType.PAYEE_NEW_DESTINATION, entities = who, subject = name)
                "payee:cooling_off" in lower -> make(SignalType.PAYMENT_ASK, Strength.HINT, who, name, listOf(Facet.PAYMENT_ASK))
                else -> null
            }
        }
        if ("command" in lower || lower.any { it.startsWith("command:") }) {
            val type = tags.firstOrNull { it.startsWith("command:", ignoreCase = true) }?.substringAfter(':')?.trim()?.uppercase().orEmpty()
            val destructive = listOf("WIPE", "LOCK", "UNENROLL", "RESET", "ERASE").any { it in type }
            return make(SignalType.REMOTE_COMMAND, subject = type.lowercase().replace('_', ' '),
                facets = if (destructive) listOf(Facet.DESTRUCTIVE) else emptyList())
        }
        if ("fleet" in lower && "circuit-breaker" in lower)
            // The breaker opening means too many risky remote commands arrived; closing it is an admin tidying up.
            return if (title.contains("OPEN")) make(SignalType.REMOTE_COMMAND, Strength.PROOF, facets = listOf(Facet.DESTRUCTIVE)) else null

        return when (k) {
            "SMS", "MESSAGE" -> {
                val who = (tagKeys + Entities.contact(source) + brandsNamed(title, detail, watch)).distinct()
                when {
                    "receipt" in lower -> make(SignalType.FAKE_RECEIPT, entities = who, subject = display(source), facets = listOf(Facet.PAYMENT_ASK))
                    severity >= HIGH -> make(SignalType.SCAM_MESSAGE, Strength.PROOF, who, display(source), textFacets(title, detail, tags, lower), withSender(title, source))
                    severity >= MEDIUM || "ai-held" in lower ->
                        make(SignalType.SUSPICIOUS_MESSAGE, Strength.HINT, who, display(source), textFacets(title, detail, tags, lower), withSender(title, source))
                    else -> null   // "SMS could not be screened" and similar working notes
                }
            }
            "EMAIL" -> {
                val who = (tagKeys + Entities.contact(source) + Entities.hostsIn(detail) + brandsNamed(title, detail, watch)).distinct()
                when {
                    severity >= HIGH -> make(SignalType.SCAM_EMAIL, Strength.PROOF, who, display(source), textFacets(title, detail, tags, lower))
                    severity >= MEDIUM || "ai-held" in lower -> make(SignalType.SUSPICIOUS_EMAIL, Strength.HINT, who, display(source), textFacets(title, detail, tags, lower))
                    else -> null
                }
            }
            "CALL" -> if (severity >= MEDIUM) make(SignalType.FLAGGED_CALL, entities = (tagKeys + Entities.contact(source)).distinct(),
                subject = display(source), line = withSender(title, source)) else null
            "LINK" -> if (severity >= MEDIUM) {
                val host = Entities.hostOf(source)
                val opened = "browser-page-visible" in lower
                make(SignalType.RISKY_LINK, entities = (tagKeys + listOfNotNull(Entities.host(source)) + brandsNamed(title, source, watch)).distinct(),
                    subject = host.orEmpty(), facets = if (opened) listOf(Facet.OPENED) else emptyList())
            } else null
            "DEEPFAKE" -> {
                val t = title.lowercase()
                val voice = "voice" in lower || "synthetic speech" in t || "voice clip" in t || "ai voice" in t
                when {
                    // A clip or video the person chose to test is a hint; a live call that sounds synthetic is proof.
                    voice && severity >= MEDIUM -> make(SignalType.DEEPFAKE_VOICE,
                        if (severity >= HIGH && "in video" !in t && "clip" !in t) Strength.PROOF else Strength.HINT)
                    severity >= HIGH -> make(SignalType.OTHER_ALERT, Strength.HINT)
                    else -> null
                }
            }
            "OVERLAY" -> make(SignalType.OVERLAY, entities = (tagKeys + appKeys(source, tags)).distinct(), subject = appToken(source, tags))
            "HONEYPOT" -> make(SignalType.HONEYPOT_TOUCHED, entities = (tagKeys + appKeys(source, tags)).distinct(), subject = appToken(source, tags))
            "RANSOMWARE" -> make(SignalType.RANSOMWARE_ACTIVITY)
            "RADAR" -> {
                val t = title.lowercase()
                val net = lower.firstOrNull { it.startsWith("net:") }?.substringAfter(':')
                when {
                    t.startsWith("stalkerware detected") -> (tagKeys + appKeys(source, tags)).distinct().let { make(SignalType.STALKERWARE, Strength.PROOF, it, firstApp(it)) }
                    t.startsWith("suspicious apps detected") -> (tagKeys + appKeys(source, tags)).distinct().let { make(SignalType.SUSPICIOUS_APP, Strength.HINT, it, firstApp(it)) }
                    "tracker" in lower -> make(SignalType.TRACKER_FOLLOWING, entities = (tagKeys + listOfNotNull(Entities.mac(source))).distinct())
                    // The network scan writes no tags today, so its titles are read; `net:<type>` is used when it adds them.
                    net == "evil_twin" || net == "rogue_ap" || t.startsWith("evil twin") -> make(SignalType.EVIL_TWIN_WIFI)
                    net == "imsi_catcher" || net == "encryption_downgrade" || t.startsWith("phone pushed down to 2g") || t.startsWith("unfamiliar tower") -> make(SignalType.FAKE_CELL_TOWER)
                    net == "ssl_strip" || (t.startsWith("secure connection to") && t.endsWith("failed")) -> make(SignalType.TRAFFIC_TAMPERING)
                    severity >= HIGH -> make(SignalType.OTHER_ALERT, Strength.HINT)   // drones, skimmers: real alerts with no chain
                    else -> null
                }
            }
            "NETWORK" -> when {
                "cell" in lower && severity >= MEDIUM ->
                    make(SignalType.FAKE_CELL_TOWER, entities = (tagKeys + listOfNotNull(source.takeIf { it.isNotBlank() }?.let { Entities.CELL + it.lowercase().take(60) })).distinct())
                severity >= HIGH -> make(SignalType.OTHER_ALERT, Strength.HINT)
                else -> null
            }
            "IDENTITY" -> if (severity >= HIGH && title.contains("breach", ignoreCase = true)) {
                // BreachMonitor names the breached services in `breach:<name>` tags (see the builder's report).
                val names = tags.filter { it.startsWith("breach:", ignoreCase = true) }.map { it.substringAfter(':').trim() }.filter { it.isNotEmpty() }
                make(SignalType.BREACH_HIT, Strength.PROOF, (tagKeys + names.mapNotNull { Entities.brand(it) }).distinct(), names.take(3).joinToString(", "))
            } else null
            "BEHAVIORAL" -> when {
                title.contains("Lockdown activated") -> make(SignalType.UNKNOWN_USER, Strength.PROOF)
                title.contains("Challenge failed") -> make(SignalType.UNKNOWN_USER, Strength.HINT)
                else -> null
            }
            "SECURITY" -> when {
                // The older payment checks read one message at a time and fire on ordinary bank and billing texts too
                // ("call us at ..." with a number that is not saved yet), so they are hints that money was asked for.
                // Only a destination that contradicts a saved payee is stronger. Account numbers are never link keys.
                "payment" in lower -> when {
                    "destination_change" in lower -> make(SignalType.PAYEE_NEW_DESTINATION, entities = tagKeys)
                    "new_account_number" in lower -> make(SignalType.PAYMENT_ASK, Strength.HINT, tagKeys, facets = listOf(Facet.PAYMENT_ASK))
                    else -> make(SignalType.PAYMENT_ASK, Strength.HINT, tagKeys + Entities.contact(source), display(source), listOf(Facet.PAYMENT_ASK))
                }
                "file" in lower -> if (severity >= MEDIUM) {
                    val name = title.substringAfter(": ", "").trim()
                    make(SignalType.RISKY_FILE, entities = (tagKeys + listOfNotNull(Entities.hash(source))).distinct(), subject = name,
                        facets = if (INSTALLER.containsMatchIn(name.lowercase())) listOf(Facet.APK) else emptyList())
                } else null
                severity >= HIGH -> make(SignalType.OTHER_ALERT, Strength.HINT, (tagKeys + generic(source)).distinct())
                else -> null
            }
            // Parental controls, app lock and anything added later: serious alerts are recorded, the rest is not a signal.
            else -> if (severity >= HIGH) make(SignalType.OTHER_ALERT, Strength.HINT, (tagKeys + generic(source)).distinct()) else null
        }
    }

    private fun drift(ev: Ev, source: String, tags: List<String>, lower: List<String>): Signal? {
        val facet = lower.firstOrNull { it.startsWith("drift:") && it.substringAfter(':') in DRIFT_FACETS }?.substringAfter(':') ?: return null
        // Something taken away is not a step in an attack. Neither is a setting the person put back to what it was
        // before a flagged change: that is the repair Vigil's own advice asks for, not a new sign.
        if ("drift:removed" in lower || "drift:reverted" in lower) return null
        val src = source.trim().lowercase()
        val tagged = tags.firstOrNull { it.startsWith("package:", ignoreCase = true) }?.substringAfter(':')?.trim()?.lowercase()
        val pkg = tagged?.takeIf { Entities.pkg(it) != null } ?: src.takeIf { Entities.looksLikePackage(it) }
        // Vigil's own VPN, accessibility service or device admin being switched on is the person following Vigil's advice.
        if (pkg in OWN_PACKAGES || src in OWN_PACKAGES) return null
        // A VPN change that names no app (its source is the plain facet key) is the "Block connections without VPN"
        // switch. Android does not say whose VPN it belongs to, and Vigil's own VPN screen tells people to turn it on,
        // so below HIGH it is never a step: a fake-tower alert followed by the person switching on the kill switch
        // must not read as an attack. HIGH means a locked list or the person's own "Not me", and still counts.
        if (facet == "vpn" && pkg == null && src == "vpn" && ev.severity < HIGH) return null
        val keys = (ev.tagKeys + listOfNotNull(pkg?.let { Entities.PKG + it })).distinct()
        val subject = pkg?.let { "{app:$it}" }.orEmpty()
        fun sig(type: SignalType, strength: Strength = ev.bySeverity) = ev.make(type, strength, keys, subject)
        return when (facet) {
            "apps" -> when {
                pkg != null && remoteTool(pkg) != null -> sig(SignalType.REMOTE_ACCESS_APP, Strength.PROOF)
                // Every install is a change; only one the baseline engine rated worth a look counts as a step.
                ev.severity >= MEDIUM -> sig(SignalType.RISKY_APP_INSTALLED, if ("drift:added" in lower) ev.bySeverity else Strength.HINT)
                else -> null
            }
            "accessibility" -> sig(SignalType.NEW_ACCESSIBILITY_SERVICE)
            "device_admin" -> sig(SignalType.NEW_DEVICE_ADMIN)
            "notification_listener" -> sig(SignalType.NEW_NOTIFICATION_LISTENER)
            "default_sms" -> sig(SignalType.DEFAULT_SMS_CHANGED)
            "default_dialer" -> sig(SignalType.DEFAULT_DIALER_CHANGED)
            "vpn", "private_dns" -> sig(SignalType.VPN_OR_DNS_CHANGED)
            "ca_certs" -> sig(SignalType.CA_CERT_ADDED)
            "install_sources" -> sig(SignalType.UNKNOWN_SOURCE_ALLOWED)
            // Being allowed to draw over other apps is a permission, not an overlay caught in the act.
            "overlay" -> sig(SignalType.OVERLAY, Strength.HINT)
            "usb_debug" -> sig(SignalType.USB_DEBUGGING_ON)
            else -> null
        }
    }

    /** Link keys the detectors put in tags: `phone:`, `domain:`, `url:`, `package:`, `hash:`, `campaign:`, `actor:`. */
    fun tagEntities(tags: List<String>): List<String> = tags.mapNotNull { tag ->
        val key = tag.substringBefore(':').trim().lowercase()
        val value = tag.substringAfter(':', "").trim()
        if (value.isEmpty()) null else when (key) {
            "phone" -> Entities.phone(value)
            "domain", "url" -> Entities.host(value)
            "package" -> Entities.pkg(value)
            "hash" -> Entities.hash(value)
            "campaign" -> Entities.CAMPAIGN + value.lowercase().take(60)
            "actor" -> Entities.ACTOR + value.lowercase().take(60)
            else -> null
        }
    }.distinct()

    /** The overlay and honeypot detectors list app packages as bare tags and put the first one in `source`. */
    private fun appKeys(source: String, tags: List<String>): List<String> =
        (listOf(source) + tags).filter { Entities.looksLikePackage(it) && it.trim().lowercase() !in OWN_PACKAGES }.mapNotNull { Entities.pkg(it) }.distinct()

    private fun appToken(source: String, tags: List<String>): String = firstApp(appKeys(source, tags))

    /** The first app among the link keys, as a name token for sentences. */
    private fun firstApp(keys: List<String>): String =
        keys.firstOrNull { it.startsWith(Entities.PKG) }?.let { "{app:${it.removePrefix(Entities.PKG)}}" }.orEmpty()

    /** A `source` of unknown shape on a general alert: a file hash, an app, a website, a number or a name. */
    private fun generic(source: String): List<String> {
        val s = source.trim()
        return when {
            s.isEmpty() -> emptyList()
            Entities.hash(s) != null -> listOfNotNull(Entities.hash(s))
            Entities.mac(s) != null -> listOfNotNull(Entities.mac(s))
            Entities.looksLikePackage(s) -> listOfNotNull(Entities.pkg(s))
            Entities.hostOf(s) != null && "://" !in s -> listOfNotNull(Entities.host(s))
            else -> Entities.contact(s)
        }
    }

    private fun textFacets(title: String, detail: String, tags: List<String>, lower: List<String>): List<String> {
        val text = "$title\n$detail\n${tags.joinToString("\n")}".lowercase()
        val out = ArrayList<String>(4)
        lower.singleOrNull { it.startsWith("channel:") }?.let { out += it }
        out += NextRisk.tags(lower.filter { it.startsWith("reason:") }.map { it.removePrefix("reason:") })
        lower.filter { it.startsWith("url:") }.mapNotNull { RiskLinks.key(it.drop(4)) }.distinct().take(8).forEach { out += it }
        if (lower.any { it.startsWith("url:") || it.startsWith("domain:") } || "http://" in text || "https://" in text) out += Facet.LINK
        if ("credential" in lower || "mobilemoney" in lower || CODE_WORDS.containsMatchIn(text)) out += Facet.CODE_ASK
        if ("payment" in lower || "bec" in lower || "mobilemoney" in lower || PAY_WORDS.containsMatchIn(text)) out += Facet.PAYMENT_ASK
        if ("remote" in lower || REMOTE_WORDS.containsMatchIn(text)) out += Facet.REMOTE_ASK
        return out
    }

    /** Company names from watched breach alerts that this text mentions as whole words. */
    private fun brandsNamed(title: String, detail: String, watch: Collection<String>): List<String> {
        if (watch.isEmpty()) return emptyList()
        val words = "$title $detail".lowercase().split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }
        val joined = HashSet<String>(words)
        for (i in 0 until words.size - 1) joined += words[i] + words[i + 1]                       // "cash app"
        for (i in 0 until words.size - 2) joined += words[i] + words[i + 1] + words[i + 2]        // "bank of america"
        return watch.mapNotNull { name -> Entities.brand(name)?.takeIf { it.removePrefix(Entities.BRAND) in joined } }.distinct()
    }

    private fun display(source: String): String = source.trim().takeIf { it.isNotEmpty() && !it.equals("unknown", ignoreCase = true) }.orEmpty()

    private fun withSender(title: String, source: String): String {
        val who = display(source)
        return if (who.isEmpty() || title.contains(who)) title else "$title (from ${who.take(40)})"
    }
}
