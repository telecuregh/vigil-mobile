package app.vigil.security.guardian

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.content.Context
import android.location.Location
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.notification.StatusBarNotification
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Severity
import app.vigil.security.screening.NumberIntel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.util.concurrent.Executors

/**
 * Collects the signs for [CallStory] on the phone and warns, once for each pattern in a call. Everything stays on this
 * phone and is forgotten after a day. The place itself is never stored, only "moved away during the call".
 */
object CallStoryWatch {
    @Serializable private data class Kept(val calls: List<StrangerCall> = emptyList(), val facts: List<Fact> = emptyList(), val said: Map<String, Int> = emptyMap(), val known: Set<String> = emptySet())

    private const val TICK = 60_000L
    private const val AWAY_METERS = 400f
    private const val APP_CALL = "app:"
    private val main = Handler(Looper.getMainLooper())
    private val io = Executors.newSingleThreadExecutor { r -> Thread(r, "vigil-callstory").apply { isDaemon = true } }
    private val json = Json { ignoreUnknownKeys = true; coerceInputValues = true }
    private var kept: Kept? = null
    private var from: Location? = null
    private var wifi = false
    private var ticking = false
    private val _now = MutableStateFlow<List<Chain>>(emptyList())
    /** What fits right now, for the screen. */
    val now: StateFlow<List<Chain>> get() = _now

    var on: Boolean get() = prefs()?.getBoolean("on", true) ?: false; set(v) { prefs()?.edit()?.putBoolean("on", v)?.apply() }
    private fun prefs() = runCatching { app.vigil.security.VigilApp.instance.getSharedPreferences("vigil_call_story", Context.MODE_PRIVATE) }.getOrNull()
    private fun state(): Kept = kept ?: (prefs()?.getString("kept", null)?.let { runCatching { json.decodeFromString(Kept.serializer(), it) }.getOrNull() } ?: Kept()).also { kept = it }
    private fun save(k: Kept) {
        val old = System.currentTimeMillis() - CallStory.DAY
        val fresh = k.copy(calls = k.calls.filter { it.end == 0L || it.end > old }.takeLast(60), facts = k.facts.filter { it.at > old }.takeLast(200))
        kept = if (fresh.calls.isEmpty()) fresh.copy(said = emptyMap()) else fresh
        prefs()?.edit()?.putString("kept", json.encodeToString(Kept.serializer(), kept!!))?.apply()
    }
    private inline fun work(crossinline block: () -> Unit) { if (on) io.execute { Guardian.guard("CallStoryWatch") { block() } } }

    /** From [CallWatch], whenever it learns more about the call that is going on. */
    internal fun onCall(ctx: Context, c: CallNow) = work {
        if (!c.answered || c.parties.isEmpty() || c.parties.any { it.who != Who.UNSAVED && it.who != Who.HIDDEN }) {
            // It turned out to be somebody known.
            if (c.live && c.parties.any { it.who == Who.SAVED || it.who == Who.EMERGENCY }) save(state().let { k -> k.copy(calls = k.calls.filter { it.start != c.id }) })
            return@work
        }
        val p = c.parties.last()
        begin(ctx, StrangerCall(c.id, 0, c.incoming, p.number, false, p.proof != null))
    }

    internal fun onIdle(ctx: Context) = work { finish(ctx) { !it.app } }

    private fun begin(ctx: Context, c: StrangerCall) {
        val k = state()
        if (c.number.isNotBlank() && c.number in k.known) return
        val same = k.calls.firstOrNull { it.start == c.start }
        if (same != null) { if (same.number != c.number || same.flagged != c.flagged) save(k.copy(calls = k.calls.map { if (it.start == c.start) c else it })) }
        else {
            // A call that was never seen to end (the phone restarted) ends where the next one starts.
            save(k.copy(calls = k.calls.map { if (it.end == 0L && it.app == c.app) it.copy(end = minOf(it.start + 60_000L, c.start)) else it } + c, said = k.said.filterKeys { it == "relay" || it == "repeat" }))
            from = place(ctx); wifi = onWifi(ctx)
        }
        judge(ctx)
        if (!ticking) { ticking = true; main.postDelayed(tick(ctx.applicationContext ?: ctx), TICK) }
    }

    private fun tick(app: Context): Runnable = object : Runnable {
        override fun run() {
            io.execute {
                Guardian.guard("CallStoryWatch.tick") {
                    val live = state().calls.filter { it.end == 0L }
                    // The phone's own word: a missed "call ended" must not leave a call running for hours.
                    if (live.isEmpty() || !PhoneReader.inCall(app)) { ticking = false; finish(app) { true }; return@guard }
                    moved(app)
                    judge(app)
                    main.postDelayed(this, TICK)
                }
            }
        }
    }

    private fun finish(ctx: Context, which: (StrangerCall) -> Boolean) {
        val k = state(); val at = System.currentTimeMillis()
        if (k.calls.none { it.end == 0L && which(it) }) return
        save(k.copy(calls = k.calls.map { if (it.end == 0L && which(it)) it.copy(end = at) else it }))
        if (state().calls.none { it.end == 0L }) from = null
        judge(ctx)
    }

    /** Something happened that can be a step. Kept even without a call: the money message often comes before it. */
    fun note(ctx: Context, s: Sign, at: Long = System.currentTimeMillis()) = work {
        val k = state()
        if (k.facts.any { it.sign == s && at - it.at in 0..20_000L }) return@work
        save(k.copy(facts = k.facts + Fact(s, at)))
        judge(ctx)
    }

    /** A text, or a notification from an app that is not a chat: does it report money, a card or a code? */
    fun onWords(ctx: Context, text: String) { if (on) MoneyWords.sign(text)?.let { note(ctx, it) } }

    /** Calls inside chat apps: Android shows them as a call notification with the name or, for a stranger, the number. */
    fun onAppCall(ctx: Context, sbn: StatusBarNotification, ended: Boolean) {
        val n = sbn.notification ?: return
        if (n.category != Notification.CATEGORY_CALL) return
        if (ended) { work { finish(ctx) { it.app } }; return }
        val title = n.extras?.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        if (!NUMBER.matches(title.trim())) return
        val number = NumberIntel.normalize(title)
        work {
            // Ringing is not talking yet: the phone's sound mode changes when the call is answered.
            if (number.isBlank() || NumberIntel.inContacts(ctx, number) || state().calls.any { it.end == 0L && it.app }) return@work
            main.postDelayed({ work { if (PhoneReader.inCall(ctx) && state().calls.none { it.end == 0L }) begin(ctx, StrangerCall(System.currentTimeMillis(), 0, true, number, true)) } }, 15_000L)
        }
    }
    private val NUMBER = Regex("""\+?[\d\s().\-]{7,20}""")

    /** "I know this person": the number is never part of a pattern again. */
    fun know(ctx: Context, number: String) = work { val k = state(); save(k.copy(known = k.known + number, calls = k.calls.filter { it.number != number })); judge(ctx) }

    fun strangers(): List<String> = state().calls.map { it.number }.filter { it.isNotBlank() }.distinct()
    fun forget() = io.execute { Guardian.guard("CallStoryWatch.forget") { save(Kept(known = state().known)); _now.value = emptyList() } }

    private fun judge(ctx: Context) {
        val k = state(); val at = System.currentTimeMillis()
        val chains = CallStory.read(k.calls, k.facts, at)
        _now.value = chains
        // The most serious news only: three warnings at once would help nobody.
        val c = chains.firstOrNull { (k.said[it.id] ?: 0) < it.risk.ordinal } ?: return
        save(k.copy(said = k.said + chains.filter { it.risk <= c.risk }.associate { it.id to it.risk.ordinal }))
        val sev = when (c.risk) { Risk.STOP -> Severity.CRITICAL; Risk.WARN -> Severity.HIGH; else -> Severity.MEDIUM }
        val number = k.calls.lastOrNull()?.number.orEmpty()
        EventLog.add(EventKind.CALL, if (c.risk == Risk.LOOK) Severity.LOW else sev, c.title, (c.steps + c.advice).joinToString("\n"), number, if (c.risk == Risk.STOP) 0.95f else 0.75f,
            listOf("call-story", "pattern:${c.id}") + if (number.isBlank()) emptyList() else listOf("phone:" + number.filter { it.isDigit() }))
        Notifier.alert(ctx, c.title, c.steps.joinToString(" ") + " " + c.advice, sev, route = Guardian.ROUTE)
        if (c.risk == Risk.STOP) VigilBuzz.strong(ctx)
    }

    private fun moved(app: Context) {
        val k = state(); val call = k.calls.lastOrNull { it.end == 0L } ?: return
        fun has(s: Sign) = k.facts.any { it.sign == s && it.at >= call.start }
        if (wifi && !onWifi(app) && !has(Sign.LEFT_WIFI)) save(state().let { it.copy(facts = it.facts + Fact(Sign.LEFT_WIFI, System.currentTimeMillis())) })
        if (has(Sign.MOVED)) return
        val here = place(app) ?: return
        val start = from ?: run { from = here; return }
        if (here.distanceTo(start) > AWAY_METERS + here.accuracy.coerceAtMost(300f) + start.accuracy.coerceAtMost(300f))
            save(state().let { it.copy(facts = it.facts + Fact(Sign.MOVED, System.currentTimeMillis())) })
    }

    private fun onWifi(ctx: Context) = runCatching {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        cm.getNetworkCapabilities(cm.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
    }.getOrDefault(false)

    /** The newest place Android already knows, and a request for a fresh one that the next look will find. */
    @SuppressLint("MissingPermission")
    private fun place(ctx: Context): Location? {
        if (!PhoneReader.has(ctx, Manifest.permission.ACCESS_FINE_LOCATION) && !PhoneReader.has(ctx, Manifest.permission.ACCESS_COARSE_LOCATION)) return null
        val lm = ctx.getSystemService(LocationManager::class.java) ?: return null
        val all = runCatching { lm.getProviders(true) }.getOrDefault(emptyList())
        if (Build.VERSION.SDK_INT >= 30) all.firstOrNull { it == "fused" || it == LocationManager.NETWORK_PROVIDER }?.let { p -> runCatching { lm.getCurrentLocation(p, null, io) { } } }
        return all.mapNotNull { runCatching { lm.getLastKnownLocation(it) }.getOrNull() }
            .filter { System.currentTimeMillis() - it.time < 10 * 60_000L }.maxByOrNull { it.time }
    }

    enum class Missing { NONE, OFF, PHONE, LOCATION }
    fun missing(ctx: Context): Missing = when {
        !on -> Missing.OFF
        listOf(Manifest.permission.READ_PHONE_STATE, Manifest.permission.READ_CALL_LOG, Manifest.permission.READ_CONTACTS).any { !PhoneReader.has(ctx, it) } -> Missing.PHONE
        !PhoneReader.locationAllTheTime(ctx) -> Missing.LOCATION
        else -> Missing.NONE
    }
}

/** A buzz that is felt while the phone is at the ear, where a notification sound is easily missed. */
internal object VigilBuzz {
    fun strong(ctx: Context) {
        runCatching {
            @Suppress("DEPRECATION")
            val v = ctx.getSystemService(Context.VIBRATOR_SERVICE) as android.os.Vibrator
            v.vibrate(android.os.VibrationEffect.createWaveform(longArrayOf(0, 600, 200, 600, 200, 900), -1))
        }
    }
}
