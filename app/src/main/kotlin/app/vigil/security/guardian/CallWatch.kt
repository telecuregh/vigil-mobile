package app.vigil.security.guardian

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.telephony.TelephonyManager
import androidx.core.content.ContextCompat
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.incident.SignalMapper
import app.vigil.security.screening.NumberIntel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.util.concurrent.Executors

/**
 * Knows who the person is on the phone with, for as long as the call lasts. Kept in memory only.
 *
 * It listens by itself while Vigil's accessibility service is connected (Bank pause cannot work without that service),
 * so nothing else has to pass call states on.
 */
object CallWatch {
    private val tracker = CallTracker()
    private val io = Executors.newSingleThreadExecutor { r -> Thread(r, "vigil-callwatch").apply { isDaemon = true } }
    private var receiver: BroadcastReceiver? = null
    @Volatile private var tools: List<RemoteTool> = emptyList()
    private var front: (() -> String?)? = null
    private val _live = MutableStateFlow(false)
    /** True while an answered or dialed call is going on. */
    val live: StateFlow<Boolean> get() = _live

    /** @param front reads the package of the app on screen. */
    @Synchronized
    fun start(ctx: Context, front: (() -> String?)? = null) {
        if (front != null) this.front = front
        if (receiver != null) return
        val app = ctx.applicationContext ?: ctx
        val r = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) { Guardian.guard("CallWatch") { onPhoneState(app, i) { this@CallWatch.front?.invoke() } } }
        }
        // Only the phone system may send this broadcast, and it may do so from a process other than the system's own.
        ContextCompat.registerReceiver(app, r, IntentFilter(TelephonyManager.ACTION_PHONE_STATE_CHANGED), ContextCompat.RECEIVER_EXPORTED)
        receiver = r
    }

    @Synchronized
    fun stop(ctx: Context) {
        front = null
        receiver?.let { runCatching { (ctx.applicationContext ?: ctx).unregisterReceiver(it) } }
        receiver = null
        synchronized(tracker) { tracker.idle() }
        _live.value = false
    }

    private fun onPhoneState(app: Context, i: Intent, front: () -> String?) {
        val now = System.currentTimeMillis()
        // Present only when Vigil may read the call log. Android sends the same state twice, first without the number.
        @Suppress("DEPRECATION")
        val number = NumberIntel.normalize(i.getStringExtra(TelephonyManager.EXTRA_INCOMING_NUMBER))
        when (i.getStringExtra(TelephonyManager.EXTRA_STATE)) {
            TelephonyManager.EXTRA_STATE_RINGING -> { synchronized(tracker) { tracker.ringing(number, now) }; identify(app, number) }
            TelephonyManager.EXTRA_STATE_OFFHOOK -> {
                val seen = if (synchronized(tracker) { tracker.now.answered }) null else runCatching(front).getOrNull()
                synchronized(tracker) {
                    tracker.offHook(now, seen)
                    // Only a call the person placed carries its number here; for an answered one it was given while ringing.
                    if (number.isNotBlank() && tracker.now.parties.none { it.number == number }) tracker.screened(Party(number, Who.UNKNOWN), now)
                }
                _live.value = true
                identify(app, number)
                CallStoryWatch.onCall(app, synchronized(tracker) { tracker.now })
                io.execute { tools = runCatching { installedTools(app) }.getOrDefault(emptyList()) }
            }
            TelephonyManager.EXTRA_STATE_IDLE -> { synchronized(tracker) { tracker.idle() }; _live.value = false; CallStoryWatch.onIdle(app) }
        }
    }

    private fun identify(app: Context, number: String) {
        if (number.isBlank()) return
        io.execute { Guardian.guard("CallWatch.identify") { val p = party(app, number); val c = synchronized(tracker) { tracker.identified(p); tracker.now }; CallStoryWatch.onCall(app, c) } }
    }

    private fun party(app: Context, number: String): Party {
        val emergency = runCatching { app.getSystemService(TelephonyManager::class.java).isEmergencyNumber(number) }.getOrDefault(false)
        if (emergency) return Party(number, Who.EMERGENCY)
        if (!PhoneReader.has(app, Manifest.permission.READ_CONTACTS)) return Party(number, Who.UNKNOWN)
        // The people in the person's own SOS list are known, whether or not they are in the phone's contacts.
        if (NumberIntel.inContacts(app, number) || Prefs.sosContacts.any { NumberIntel.normalize(it) == number }) return Party(number, Who.SAVED)
        val v = NumberIntel.assessCall(app, number)
        return Party(number, Who.UNSAVED, proof = if (v.severity >= Severity.HIGH) v.reasons.firstOrNull() else null)
    }

    /**
     * Optional, from VigilCallScreeningService just before it lets a call ring. Adds what only screening knows: that the
     * caller hid their number, and proof from the caller directory or the carrier's check.
     */
    fun onScreened(number: String?, hidden: Boolean, inContacts: Boolean, severity: Severity, reason: String?) {
        val n = if (hidden) "" else NumberIntel.normalize(number)
        if (!hidden && n.isBlank()) return
        val who = when { hidden -> Who.HIDDEN; inContacts -> Who.SAVED; else -> Who.UNKNOWN }   // UNKNOWN is settled by the contacts lookup
        synchronized(tracker) { tracker.screened(Party(n, who, if (!inContacts && severity >= Severity.HIGH) reason else null), System.currentTimeMillis()) }
    }

    /** Called for each app that comes on screen. Returns what to show, at most once per call. */
    internal fun onFront(app: Context, pkg: String, isMoneyApp: Boolean): PauseDecision {
        if (!_live.value) return PauseDecision.None
        when {
            MoneyWords.cryptoApp(pkg) -> CallStoryWatch.note(app, Sign.CRYPTO)
            isMoneyApp -> CallStoryWatch.note(app, Sign.MONEY_APP)
            SignalMapper.remoteTool(pkg) != null || EXTRA_TOOLS.any { pkg.startsWith(it.first) } -> CallStoryWatch.note(app, Sign.REMOTE_TOOL)
        }
        synchronized(tracker) {
            if (!tracker.cameToFront(pkg) || !isMoneyApp) return PauseDecision.None
            val d = PauseRules.decide(tracker.now, PhoneReader.offHook(app), tools, System.currentTimeMillis())
            return if (d is PauseDecision.Show && tracker.takePause()) d else PauseDecision.None
        }
    }

    private val EXTRA_TOOLS = listOf("com.islonline." to "ISL Light")

    /** Remote-control apps on this phone, by the vendor list Vigil already uses for attack stories. */
    private fun installedTools(app: Context): List<RemoteTool> = app.packageManager.getInstalledPackages(0).mapNotNull { p ->
        val name = SignalMapper.remoteTool(p.packageName) ?: EXTRA_TOOLS.firstOrNull { p.packageName.startsWith(it.first) }?.second
        name?.let { RemoteTool(p.packageName, it, p.firstInstallTime) }
    }
}
