package app.vigil.security.ai.features

import android.content.Context
import android.content.pm.PackageManager
import android.os.Looper
import android.os.SystemClock
import androidx.core.content.ContextCompat
import app.vigil.security.behavioral.TrustManager
import app.vigil.security.license.Licensing
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import java.util.concurrent.ConcurrentHashMap

/** What the feature links in Life*.kt share. */
internal object Life {
    fun granted(ctx: Context, vararg permissions: String) = permissions.all { ContextCompat.checkSelfPermission(ctx, it) == PackageManager.PERMISSION_GRANTED }

    fun planLine(f: Licensing.Feature) = "This is part of the ShieldLark ${f.plan.label} plan. This phone's plan does not include it."
    fun noPlan(f: Licensing.Feature) = Outcome.Cannot(planLine(f), "license")

    /** Facts behind a plan: without it, only that is said. */
    fun facts(feature: Licensing.Feature? = null, fill: MutableList<Fact>.(Context) -> Unit): (Context) -> List<Fact> = { ctx ->
        if (feature != null && !Licensing.has(feature)) listOf(Fact(planLine(feature))) else buildList { fill(ctx) }
    }
    fun MutableList<Fact>.say(text: String) { add(Fact(text)) }
    /** For text with a name from outside Vigil: the person sees it, no model does. */
    fun MutableList<Fact>.outside(text: String) { add(Fact(text, outside = true)) }

    /** A switch the assistant only shows: the person turns it on, or off, on its own screen. */
    fun yours(key: String, label: String, names: List<String>, route: String, why: String, feature: Licensing.Feature? = null, off: ((Context) -> Outcome)? = null, on: (Context) -> Boolean) =
        FeatureSwitch(key, label, names, on, { if (feature != null && !Licensing.has(feature)) noPlan(feature) else Outcome.NeedsYou(why, route) }, off)

    /** A harmless preference of Vigil's own settings, closed like those settings while a trusted person uses the phone. */
    fun preference(key: String, label: String, names: List<String>, on: (Context) -> Boolean, route: String = "settings", off: Boolean = true, set: (Context, Boolean) -> Unit) = FeatureSwitch(key, label, names, on,
        { ctx -> closed(route) ?: run { set(ctx, true); Outcome.Done("It is on now.") } },
        if (off) { ctx -> closed(route) ?: run { set(ctx, false); Outcome.Done("It is off now.") } } else null)

    fun closed(route: String): Outcome? = if (TrustManager.restrictions.value?.canAccessSettings == false)
        Outcome.NeedsYou("ShieldLark's settings are closed while someone other than the owner uses the phone. The owner can open them here.", route) else null

    /** Services, sensors and radios start on the main thread, as they do from their screens. */
    fun <T> onMain(block: () -> T): T = if (Looper.myLooper() == Looper.getMainLooper()) block() else runBlocking(Dispatchers.Main) { block() }

    private val started = ConcurrentHashMap<String, Long>()
    /** A service was asked to start a moment ago and reports itself a little later. */
    fun starting(key: String) = started[key]?.let { SystemClock.elapsedRealtime() - it < 4_000 } == true

    /** Starts a service and waits for it to say that it runs. On the main thread, where nobody may wait, a start that Android accepted counts. */
    fun service(key: String, running: () -> Boolean, start: () -> Boolean, done: String, failed: () -> Outcome): Outcome {
        if (!onMain(start)) return failed()
        if (Looper.myLooper() == Looper.getMainLooper()) { started[key] = SystemClock.elapsedRealtime(); return Outcome.Done(done) }
        repeat(30) { if (running()) return Outcome.Done(done); Thread.sleep(100) }
        return if (running()) Outcome.Done(done) else failed()
    }

    fun lines(vararg l: String?) = l.filterNotNull().filter { it.isNotBlank() }.joinToString("\n")

    /** What [app.vigil.security.core.CrashReporter.report] holds, counted. */
    data class Crashes(val crashes: Int, val exits: Int, val caught: Int, val latest: String)
    private val STAMP = Regex("^\\[(\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}):\\d{2}] ")
    fun crashes(report: String): Crashes {
        val n = IntArray(3); var part = -1; var latest = ""
        report.lineSequence().forEach { line ->
            when (line) { "== Crashes ==" -> part = 0; "== Why Android says ShieldLark stopped ==" -> part = 1; "== Errors ShieldLark recovered from ==" -> part = 2 }
            STAMP.find(line)?.let { if (part >= 0) { n[part]++; if (it.groupValues[1] > latest) latest = it.groupValues[1] } }
        }
        return Crashes(n[0], n[1], n[2], latest)
    }
}
