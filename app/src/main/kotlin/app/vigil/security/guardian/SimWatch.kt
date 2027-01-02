package app.vigil.security.guardian

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.provider.Settings
import android.telephony.CarrierConfigManager
import android.telephony.SubscriptionManager
import androidx.core.content.ContextCompat
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import app.vigil.security.agent.Outbox
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.PrivateRecords
import app.vigil.security.core.Severity
import app.vigil.security.proof.Place
import app.vigil.security.proof.ProofStore
import app.vigil.security.proof.Proofs
import app.vigil.security.proof.Sure
import kotlinx.serialization.json.Json
import java.io.File
import java.util.concurrent.TimeUnit

/** Watches for a changed SIM. It keeps Android's own number for each SIM and the carrier's name, sealed, and nothing else. */
object SimWatch {
    private const val CODES_WITHIN = 2 * 60 * 60_000L
    private val json = Json { ignoreUnknownKeys = true; allowStructuredMapKeys = true }
    private var store: PrivateRecords? = null

    fun allowed(ctx: Context) = ContextCompat.checkSelfPermission(ctx, Manifest.permission.READ_PHONE_STATE) == PackageManager.PERMISSION_GRANTED

    fun schedule(ctx: Context) {
        val request = PeriodicWorkRequestBuilder<SimWorker>(15, TimeUnit.MINUTES).build()
        WorkManager.getInstance(ctx).enqueueUniquePeriodicWork("vigil.sim", ExistingPeriodicWorkPolicy.KEEP, request)
    }

    /** One look. Off the main thread. Without the phone permission it knows nothing and says nothing. */
    @Synchronized fun look(ctx: Context) {
        if (!allowed(ctx)) return
        // Android answers null when it cannot tell, which is not the same as no SIM.
        val subscriptions = ctx.getSystemService(SubscriptionManager::class.java) ?: return
        val lines = try { subscriptions.activeSubscriptionInfoList ?: if (subscriptions.activeSubscriptionInfoCount == 0) emptyList() else return } catch (_: SecurityException) { return }
        val now = System.currentTimeMillis()
        val net = ctx.getSystemService(ConnectivityManager::class.java)
        val seen = SimLook(lines.map { SimLine(it.subscriptionId, it.carrierName?.toString().orEmpty().take(40)) },
            airplane = Settings.Global.getInt(ctx.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 0) != 0,
            service = Outbox.service(ctx),
            wifi = net?.getNetworkCapabilities(net.activeNetwork)?.let { it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && it.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) } == true,
            codes = EventLog.events.value.any { "code-flood" in it.tags && now - it.ts in 0..CODES_WITHIN }, at = now)
        val s = store ?: PrivateRecords(File(ctx.filesDir, "sim_watch.sealed")).also { store = it }
        val before = s.read { json.decodeFromString(SimMemory.serializer(), it) } ?: SimMemory()
        val (news, after) = SimRules.look(before, seen)
        // Kept first: a notice that repeats every quarter of an hour would be worse than one that is lost.
        if (after != before) s.write(json.encodeToString(SimMemory.serializer(), after))
        news.forEach { tell(ctx, it) }
    }

    internal data class Notice(val title: String, val text: String, val severity: Severity, val why: List<String>, val sure: Sure)

    internal fun notice(n: SimNews): Notice = when (n) {
        is SimNews.Added -> Notice("A new SIM is active on this phone", "If you or your carrier just set it up, nothing is wrong. If not, call your carrier from another phone and ask what changed.",
            Severity.MEDIUM, listOf("A SIM or eSIM ShieldLark had not seen before is active" + if (n.line.carrier.isBlank()) "" else ": ${n.line.carrier}"), Sure.POSSIBLE)
        is SimNews.Removed -> Notice("A SIM is gone from this phone", "If you took it out or changed carriers, nothing is wrong. If not, someone may have moved your number. Call your carrier from another phone.",
            Severity.MEDIUM, listOf("A SIM that was active is not there any more" + if (n.line.carrier.isBlank()) "" else ": ${n.line.carrier}"), Sure.POSSIBLE)
        SimNews.Silent -> Notice("Your phone line may have been taken over", "Your line has had no signal while sign-in codes you did not ask for came in. Call your carrier from another phone now and ask if your number was moved. Then secure your email and your bank.",
            Severity.HIGH, listOf("The line has had no signal for 20 minutes or more, with Wi-Fi working", "Several sign-in codes came in a short time before"), Sure.STRONG)
    }

    private fun tell(ctx: Context, n: SimNews) {
        val x = notice(n)
        val e = EventLog.add(EventKind.SECURITY, x.severity, x.title, x.text, "", if (x.severity >= Severity.HIGH) 0.8f else 0.4f, listOf("sim-change"))
        ProofStore.save(ctx, e, Proofs.plain(Place.OTHER, x.why, x.sure, note = x.text))
        Notifier.alert(ctx, x.title, x.text, x.severity, route = ProofStore.route(e))
    }
}

class SimWorker(ctx: Context, params: WorkerParameters) : Worker(ctx, params) {
    override fun doWork(): Result { CrashReporter.guard("SimWatch") { SimWatch.look(applicationContext) }; return Result.success() }
}

/** Android sends this when a SIM is ready or gone. It only makes Vigil look; nothing in it is believed. */
class SimReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, i: Intent) {
        if (i.action != CarrierConfigManager.ACTION_CARRIER_CONFIG_CHANGED) return
        val done = goAsync()
        Thread { try { SimWatch.look(ctx.applicationContext) } catch (e: Exception) { CrashReporter.recordCaught("SimReceiver", e) } finally { done.finish() } }.start()
    }
}
