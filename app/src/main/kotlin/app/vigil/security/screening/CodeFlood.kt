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
    private val REQUEST = Regex("(?i)\\b(?:approve|approval|authenticat\\w+|sign[- ]?in request|verify your identity|are you trying to (?:sign|log) in|login request)\\b")
    /** Apps that ask to approve a sign-in. */
    val APPROVERS = setOf("com.azure.authenticator", "com.duosecurity.duomobile", "com.okta.android.auth", "com.google.android.gms", "com.authy.authy")

    private val times = ArrayDeque<Long>()
    private var last = 0L; private var toldAt = -QUIET

    fun isCode(text: String) = text.length < 400 && CODE.containsMatchIn(text) && DIGITS.containsMatchIn(text)
    fun isRequest(pkg: String, text: String) = pkg in APPROVERS && REQUEST.containsMatchIn(text)

    /** True when this is the one to warn about. [key]: the same message seen by two checks counts once. */
    @Synchronized fun add(now: Long, key: Int): Boolean {
        while (times.isNotEmpty() && now - times.first() > WINDOW) times.removeFirst()
        if (key == lastKey && now - last < 15_000) return false
        lastKey = key; last = now; times.addLast(now)
        if (times.size < MANY || now - toldAt < QUIET) return false
        toldAt = now; return true
    }
    private var lastKey = 0
    @Synchronized internal fun reset() { times.clear(); last = 0; toldAt = -QUIET; lastKey = 0 }

    fun seen(ctx: android.content.Context, text: String, who: String) {
        if (!add(System.currentTimeMillis(), text.hashCode())) return
        val e = app.vigil.security.core.EventLog.add(app.vigil.security.core.EventKind.SMS, app.vigil.security.core.Severity.HIGH, TITLE, ADVICE, who, 0.75f, listOf("code-flood"))
        app.vigil.security.proof.ProofStore.save(ctx, e, app.vigil.security.proof.Proofs.plain(app.vigil.security.proof.Place.OTHER, listOf("$MANY codes or requests came within ten minutes"), app.vigil.security.proof.Sure.STRONG,
            note = "The codes themselves are not kept."))
        app.vigil.security.core.Notifier.alert(ctx, TITLE, ADVICE, app.vigil.security.core.Severity.HIGH, route = app.vigil.security.proof.ProofStore.route(e))
    }
}
