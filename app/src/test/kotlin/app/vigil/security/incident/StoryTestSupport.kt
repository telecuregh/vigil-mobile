package app.vigil.security.incident

/**
 * A stand-in for the phone's event log in the story tests: events are written the way the real detectors write them
 * (same kinds, severities, titles, sources and tags), mapped by [SignalMapper] and fed to a [StoryEngine].
 */
internal class Phone(var engine: StoryEngine = StoryEngine(), private val start: Long = 1_800_000_000_000L) {
    class Logged(val id: Long, val ts: Long, val kind: String, val severity: Int, val title: String, val detail: String, val source: String, val tags: List<String>)

    val log = ArrayList<Logged>()
    val alerts = ArrayList<StoryEngine.Alert>()
    /** True while the plan does not include attack stories (the engine's `allowed` gate is closed). */
    var quiet = false
    private var nextId = 1L

    fun at(minute: Double): Long = start + (minute * 60_000).toLong()

    /** Logs one event at [minute] and passes it to the engine, as EventLog.add does for threat events at LOW or above. */
    fun add(minute: Double, kind: String, severity: Int, title: String, detail: String = "", source: String = "",
            tags: List<String> = emptyList(), quiet: Boolean = this.quiet): StoryEngine.Result {
        val e = Logged(nextId++, at(minute), kind, severity, title, detail, source, tags)
        log += e
        return feed(e, quiet)
    }

    fun feed(e: Logged, quiet: Boolean = this.quiet): StoryEngine.Result {
        val r = engine.ingest(signals(e), quiet)
        r.alert?.let { alerts += it }
        return r
    }

    fun signals(e: Logged): List<Signal> =
        SignalMapper.fromEvent(e.id, e.ts, e.kind, e.severity, e.title, e.detail, e.source, e.tags, engine.watchWords())

    val stories: List<Story> get() = engine.all()
    val active: List<Story> get() = engine.all().filter { it.state == StoryState.ACTIVE }

    // ── Events exactly as the detectors write them ─────────────────────────────────────────────────────────────

    /** screening/SmsReceiver.kt, alert branch: "<channel> flagged: <summary>", tags = pattern ids + url:<host>. */
    fun scamSms(minute: Double, sender: String, body: String, vararg tags: String, severity: Int = HIGH) =
        add(minute, "SMS", severity, "SMS flagged: Likely scam", body, sender, tags.toList())

    /** screening/SmsReceiver.kt, quiet branch with something concrete: MEDIUM "Check this SMS from <who>: <evidence>". */
    fun checkSms(minute: Double, sender: String, body: String, vararg tags: String) =
        add(minute, "SMS", MEDIUM, "Check this SMS from $sender: asks for a code", body, sender, tags.toList())

    /** screening/SmsReceiver.kt, ordinary message: INFO. EventLog never forwards these, and the mapper ignores them too. */
    fun normalSms(minute: Double, sender: String, contact: Boolean = false) =
        add(minute, "SMS", INFO, if (contact) "SMS from saved contact: looks normal" else "SMS screened: looks normal", "No scam signs", sender)

    /** screening/VigilCallScreeningService.kt: "Suspicious incoming call" or "Blocked scam-pattern call", tags = the reasons. */
    fun flaggedCall(minute: Double, number: String, severity: Int = HIGH, reason: String = "Your carrier says this caller ID is fake (the number shown was spoofed)") =
        add(minute, "CALL", severity, if (severity >= CRITICAL) "Blocked scam-pattern call" else "Suspicious incoming call", reason, number, listOf(reason))

    /** overlay/VigilAccessibilityService.kt scanLinks: HIGH "Dangerous link visible in <app>", source = host, tags = reasons. */
    fun dangerousLink(minute: Double, host: String, app: String = "Messages") =
        add(minute, "LINK", HIGH, "Dangerous link visible in $app", "https://$host/login\nLooks like a copy of a bank site", host, listOf("Looks like a copy of a bank site"))

    /** browser/SecureBrowserScreen.kt: "Secure browser: <host>". */
    fun openedInBrowser(minute: Double, host: String) =
        add(minute, "LINK", HIGH, "Secure browser: $host", "On a phishing list", host, listOf("On a phishing list"))

    /** The baseline engine's agreed tags: "drift", "drift:<facet>", "drift:<change>", "package:<pkg>"; source = package or setting key. */
    fun drift(minute: Double, facet: String, change: String = "added", pkg: String? = null, severity: Int = HIGH, title: String = "Change on this phone: $facet") =
        add(minute, "SECURITY", severity, title, "", pkg ?: facet, listOfNotNull("drift", "drift:$facet", "drift:$change", pkg?.let { "package:$it" }))

    /** The trusted-payee engine's agreed tags: "payee", "payee:<what>", "phone:<sender digits>"; source = the sender. */
    fun payee(minute: Double, what: String, sender: String, severity: Int = HIGH) =
        add(minute, "SECURITY", severity, "Payment check: $what", "", sender,
            listOf("payee", "payee:$what") + if (sender.any { it.isDigit() }) listOf("phone:" + sender.filter { it.isDigit() }) else emptyList())

    /** deepfake/CallAudioService.kt: HIGH "Possible synthetic speech", no source, tags ai + voice. */
    fun syntheticVoice(minute: Double) =
        add(minute, "DEEPFAKE", HIGH, "Possible synthetic speech", "Possible synthetic speech. Hang up and call back using a saved number.", "", listOf("ai", "voice"))

    /** radar/CellGuard.kt: CRITICAL finding, source = the cell's key, tag "cell". */
    fun fakeTower(minute: Double, title: String = "Phone forced down to 2G", severity: Int = CRITICAL) =
        add(minute, "NETWORK", severity, title, "Your phone dropped from LTE to GSM while LTE towers were in range.", "GSM:310-260:4021:18233", listOf("cell"))

    /** radar/StalkerwareScanner.kt after this change: source = the app, tags = package:<pkg>. */
    fun stalkerware(minute: Double, pkg: String) =
        add(minute, "RADAR", CRITICAL, "Stalkerware detected", "1 stalkerware app(s) found on device", pkg, listOf("package:$pkg"))

    /** ransomware/RansomwareGuard.kt: CRITICAL, no source, tags = decoy file names. */
    fun ransomware(minute: Double) =
        add(minute, "RANSOMWARE", CRITICAL, "Possible ransomware activity detected", "3 decoy files were overwritten within seconds", "", listOf("passwords.txt", "wallet.dat", "tax-2025.pdf"))

    /** honeypot/HoneypotManager.kt tripped: CRITICAL, source = package, tags = [channel] + packages. */
    fun honeypot(minute: Double, pkg: String) =
        add(minute, "HONEYPOT", CRITICAL, "Honeypot tripped by Flashlight Pro ($pkg)", "Channel: provider\nTarget: content://decoy\nAccessed by: Flashlight Pro ($pkg)", pkg, listOf("provider", pkg))

    /** identity/BreachMonitor.kt with the `breach:<name>` tags this builder asks the lead to add. */
    fun breach(minute: Double, vararg services: String) =
        add(minute, "IDENTITY", HIGH, "Breach scan complete", "1 email(s) checked, ${services.size} new breaches, 0 password(s) checked, 0 compromised", "", services.map { "breach:$it" })

    companion object {
        const val INFO = 0
        const val LOW = 1
        const val MEDIUM = 2
        const val HIGH = 3
        const val CRITICAL = 4
        const val ANYDESK = "com.anydesk.anydeskandroid"
    }
}
