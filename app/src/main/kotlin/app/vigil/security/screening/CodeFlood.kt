package app.vigil.security.screening

/**
 * Sign-in codes or approval requests nobody asked for, one after another. Whoever sends them has the password already and hopes
 * that one gets approved or read out ("push bombing"). One code is normal, and so are two when the first came late.
 */
internal object CodeFlood {
    const val TITLE = "Several sign-in codes or requests in a row"
    const val ADVICE = "If you are not signing in right now, someone may have your password. Approve nothing and give no code to anyone. Change the password in the app itself, not through a link."
    private const val WINDOW = 10 * 60_000L
    private const val MANY = 4
    private const val QUIET = 60 * 60_000L
    private val CODE = Regex("(?i)\\b(?:code|otp|passcode|c[oó]digo|pin)\\b")
    private val DIGITS = Regex("(?<![\\d$])(?:\\d{4,8}|\\d{3}[- ]\\d{3}|[A-Z]-\\d{5,6})(?!\\d)")
    private val SIGN_IN = Regex("""(?i)\b(?:otp|one[- ]time|login|log[- ]?in|sign[- ]?in|account|verification|authentication|2fa|two[- ]factor|password reset|do not share|don['’]t share|never share|verificación|iniciar sesión|no compartas)\b""")
    private val ORDINARY = Regex("""(?i)\b(?:gate|garage|postal|zip|alarm|pickup|pick up|coupon|discount|promo|package|parcel|delivery|door|locker|entry|building)\b""")
    private val REQUEST = Regex("""(?i)\b(?:(?:approve|allow|confirm) (?:this |the |your |a )?(?:log[- ]?in|sign[- ]?in|access|authentication)|(?:sign[- ]?in|log[- ]?in|authentication|access) (?:attempt|request|approval)|verify your identity|are you trying to (?:sign|log) in|did you (?:sign|log) in)\b""")
    private val RESOLVED = Regex("""(?i)\b(?:successful|approved|denied|expired|completed|canceled|cancelled)\b""")
    /** Apps that ask to approve a sign-in. */
    val APPROVERS = setOf("com.azure.authenticator", "com.duosecurity.duomobile", "com.okta.android.auth", "com.google.android.gms", "com.authy.authy")

    private data class Bucket(val times: MutableMap<Int, Long> = linkedMapOf(), var toldAt: Long = -QUIET)
    private val sources = object : LinkedHashMap<Int, Bucket>(32, .75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Int, Bucket>?) = size > 128
    }

    fun isCode(text: String) = text.length < 400 && CODE.containsMatchIn(text) && DIGITS.containsMatchIn(text) &&
        SIGN_IN.containsMatchIn(text) && !ORDINARY.containsMatchIn(text)
    fun isRequest(pkg: String, text: String) = pkg in APPROVERS && REQUEST.containsMatchIn(text) && !RESOLVED.containsMatchIn(text)
    fun eligible(pkg: String, text: String, enabled: Boolean, licensed: Boolean, summary: Boolean, age: Long) =
        enabled && licensed && !summary && age in 0L..120_000L && isRequest(pkg, text)

    /** Keep separate sources and count one stable notification key only once per window. */
    @Synchronized fun add(now: Long, key: Int, source: Int = 0): Boolean {
        val bucket = sources.getOrPut(source) { Bucket() }
        val times = bucket.times
        times.entries.removeAll { now - it.value !in 0L..WINDOW }
        if (key in times) return false
        if (times.size >= 64) times.remove(times.keys.first())
        times[key] = now
        if (times.size < MANY || now - bucket.toldAt in 0L until QUIET) return false
        bucket.toldAt = now
        return true
    }
    @Synchronized internal fun reset() { sources.clear() }

    fun seen(ctx: android.content.Context, text: String, who: String, source: String = who) {
        if (source.isBlank() || !add(android.os.SystemClock.elapsedRealtime(), text.hashCode(), source.hashCode())) return
        val e = app.vigil.security.core.EventLog.add(app.vigil.security.core.EventKind.SMS, app.vigil.security.core.Severity.HIGH, TITLE, ADVICE, who, 0.75f, listOf("code-flood"))
        app.vigil.security.proof.ProofStore.save(ctx, e, app.vigil.security.proof.Proofs.plain(app.vigil.security.proof.Place.OTHER, listOf("$MANY codes or requests came within ten minutes"), app.vigil.security.proof.Sure.STRONG,
            note = "The codes themselves are not kept."))
        app.vigil.security.core.Notifier.alert(ctx, TITLE, ADVICE, app.vigil.security.core.Severity.HIGH, route = app.vigil.security.proof.ProofStore.route(e))
    }
}
