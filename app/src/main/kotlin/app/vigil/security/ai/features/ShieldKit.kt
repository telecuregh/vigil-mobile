package app.vigil.security.ai.features

import android.Manifest
import android.app.role.RoleManager
import android.content.Context
import android.os.Build
import android.os.Looper
import android.os.SystemClock
import androidx.core.content.ContextCompat
import app.vigil.security.ai.PersonalAi
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.guardian.AdvancedProtection
import app.vigil.security.license.Licensing
import app.vigil.security.license.Tier
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.radar.StalkerwareScanner

/**
 * What the shield links share. Two rules hold for all of them: a switch reads as on only when the thing really works, so
 * "already on" is never said about one that lacks a permission; and an [Outcome] never holds an app's name, a sender or a
 * file name, because its text is not marked as coming from outside.
 */
internal object ShieldKit {
    const val DAY = 86_400_000L

    fun has(f: Licensing.Feature) = Licensing.has(f)
    /** The old Privacy plan is no longer sold, so the cheapest plan to point at for its features is Premium. */
    fun planName(f: Licensing.Feature) = (if (f.plan == Tier.PRIVACY) Tier.PREMIUM else f.plan).label
    fun noPlan(f: Licensing.Feature) = Outcome.Cannot("This needs the ${planName(f)} plan or higher.", "license")
    fun you(text: String, route: String) = Outcome.NeedsYou(text, route)
    fun allowed(ctx: Context, permission: String) = ContextCompat.checkSelfPermission(ctx, permission) == android.content.pm.PackageManager.PERMISSION_GRANTED
    fun canPost(ctx: Context) = Build.VERSION.SDK_INT < 33 || allowed(ctx, Manifest.permission.POST_NOTIFICATIONS)
    fun screens(ctx: Context) = runCatching { OverlayGuard.isAccessibilityEnabled(ctx) }.getOrDefault(false)
    fun notices(ctx: Context) = runCatching { OverlayGuard.isNotificationListenerEnabled(ctx) }.getOrDefault(false)
    fun role(ctx: Context, name: String) = runCatching { ctx.getSystemService(RoleManager::class.java).isRoleHeld(name) }.getOrDefault(false)

    fun count(text: String, n: Number) = Fact("$text: $n")
    /** "Last check: Dec 23, 2026, 3:05 PM", or [never] when it has not happened. */
    fun last(text: String, at: Long, never: String) = Fact(if (at > 0) "$text: ${PersonalAi.time(at)}" else never)

    fun week(ts: Long, now: Long) = ts in (now - 7 * DAY)..now
    fun seen(vararg kinds: EventKind, from: Severity = Severity.INFO): Int {
        val now = System.currentTimeMillis()
        return EventLog.current().count { it.kind in kinds && it.severity >= from && week(it.ts, now) }
    }

    /** A job that needs the person's own file, photo, link or tap: it says how and opens the right screen. */
    fun hand(key: String, label: String, names: List<String>, text: String, route: String, needs: Licensing.Feature? = null) =
        FeatureAction(key, label, names) { if (needs != null && !has(needs)) noPlan(needs) else you(text, route) }

    private const val ADVANCED = "Android's Advanced Protection does not let ShieldLark read the screen, so this can't work on this phone right now."

    /** Null when Vigil may read the screen, otherwise what stands in the way. Turning that access on is always the person's own step. */
    fun screenGate(ctx: Context, route: String): Outcome? = when {
        screens(ctx) -> null
        runCatching { AdvancedProtection.blocksAccessibility(ctx) }.getOrDefault(false) -> Outcome.Cannot(ADVANCED)
        else -> you("ShieldLark needs Android's Accessibility access for this. Open the screen and allow it there.", route)
    }

    fun setByOrg(key: String) = EnterpriseClient.locked(key)
    val byOrg = Outcome.Cannot("Your organization sets this. It can't be changed here.")

    /** A switch for something that reads the screen: plan first, then Android's access, then the setting itself. */
    fun screenSwitch(key: String, label: String, names: List<String>, needs: Licensing.Feature, route: String, get: () -> Boolean, set: (Boolean) -> Unit, orgKey: String? = null) =
        FeatureSwitch(key, label, names, on = { ctx -> get() && has(needs) && screens(ctx) }, turnOn = { ctx ->
            when {
                !has(needs) -> noPlan(needs)
                orgKey != null && setByOrg(orgKey) && !get() -> byOrg
                else -> screenGate(ctx, route) ?: run { set(true); Outcome.Done("It is on. ShieldLark now watches for this on your screen.") }
            }
        })

    /** Waits a moment for a service that was just started. Never on the main thread, where the service itself has to start. */
    fun settle(ms: Long = 4_000, ready: () -> Boolean): Boolean {
        if (Looper.myLooper() == Looper.getMainLooper()) return ready()
        val until = SystemClock.elapsedRealtime() + ms
        while (!ready()) { if (SystemClock.elapsedRealtime() >= until) return false; Thread.sleep(100) }
        return true
    }

    const val PRIVATE = "The check is done, and there is something for you to read. Open it when you have a private moment."
    /** Where the result of a spy app scan can be read in full on this plan. */
    fun spyRoute() = if (has(Licensing.Feature.THREAT_RADAR)) "threat_radar" else "log"

    /**
     * What may be said about a spy app scan. An answer can be read out loud, and whoever put a spy app there may be in the room,
     * so a listed one is never mentioned here, only that there is something to read.
     */
    fun spyScan(r: StalkerwareScanner.ScanResult, trusted: Set<String>): Outcome {
        if (r.threats.any { it.category == "known_stalkerware" }) return you(PRIVATE, spyRoute())
        val look = r.threats.count { it.category == "known_malware" || it.packageName !in trusted }
        val parts = ArrayList<String>()
        parts += "Apps checked: ${r.totalAppsScanned}."
        parts += if (look > 0) "Apps to look at: $look." else "Nothing suspicious was found. That is not proof that the phone is clean."
        if (r.listDate.isEmpty()) parts += "ShieldLark could not read its list of known spy apps, so names were not compared."
        if (r.rootDetected) parts += "This phone looks rooted, which weakens Android's own protection."
        val text = parts.joinToString(" ")
        return if (look > 0) you(text, spyRoute()) else Outcome.Done(text)
    }
}
