package app.vigil.security.remote

import app.vigil.security.i18n.tr
import android.accessibilityservice.AccessibilityService
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.os.Build
import android.os.PowerManager
import android.view.Display
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import app.vigil.security.R
import app.vigil.security.VigilApp
import app.vigil.security.ui.MainActivity
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.NoticeIds
import app.vigil.security.core.Notifier
import app.vigil.security.core.Severity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.floatOrNull
import kotlinx.serialization.json.jsonPrimitive
import java.io.ByteArrayOutputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Unattended access to YOUR OWN phone (for example the phone at home, from the phone at work), with no other app:
 * the screen is captured by Vigil's own Remote Help Accessibility service (Android 11+, no screen-share prompt needed)
 * and, when control was approved, taps and typing go through the same service.
 *
 * What this phone insists on, whatever the server says:
 *  - the connecting phone must be on THIS phone's own list of approved helpers ([approvals]), approved here in the last
 *    30 days. The server's list is not enough: a connection the owner never approved on this phone is refused and reported;
 *  - the helper gets control only if the owner approved control here. Otherwise the session is view only;
 *  - a notice with a Stop button is up for the whole session. Android 14 and later let a person (or a helper with
 *    control) swipe even an "ongoing" notice away, so Vigil does not rely on that flag: on every pass of the session it
 *    checks that notifications and the "Security alerts" kind are still on and that Android still lists the notice. A
 *    missing notice is put back once; the second time, the session ends and the activity log says why. If the notice
 *    cannot be shown at all, the session does not start;
 *  - it ends after 15 minutes at the latest.
 */
object UnattendedStream {
    val active = MutableStateFlow(false)
    @Volatile private var sessionId = 0L
    private val stopFlag = AtomicBoolean(false)
    private val exec = Executors.newSingleThreadExecutor()
    private const val NOTICE_ID = app.vigil.security.core.NoticeIds.REMOTE_UNATTENDED
    fun supported() = Build.VERSION.SDK_INT >= 30 && RemoteControlService.isOn()

    // ---- the helpers the owner approved on THIS phone ------------------------------------------------------------------
    fun approvals(ctx: Context): List<RemoteHelpRules.Approval> = RemoteHelpRules.decodeApprovals(HelperApprovals.store(ctx).getString("list", null))
    /** Called when the owner switches a helper on (or confirms it again) on this phone's Remote help screen. */
    fun approveLocally(ctx: Context, helperId: Long, name: String, control: Boolean) {
        HelperApprovals.store(ctx).edit().putString("list", RemoteHelpRules.encodeApprovals(RemoteHelpRules.approve(approvals(ctx), helperId, name, control, System.currentTimeMillis()))).apply()
    }
    fun revokeLocally(ctx: Context, helperId: Long) {
        HelperApprovals.store(ctx).edit().putString("list", RemoteHelpRules.encodeApprovals(RemoteHelpRules.revoke(approvals(ctx), helperId))).apply()
    }

    fun stop(ctx: Context) {
        stopFlag.set(true)
        val id = sessionId
        if (id != 0L) Thread { runCatching { kotlinx.coroutines.runBlocking { RemoteHelp.stop(id) } } }.start()
    }

    private fun refuse(app: Context, id: Long, helper: String, why: String) {
        // End the session so the other phone isn't left waiting, and leave a record the owner will see.
        Thread { runCatching { kotlinx.coroutines.runBlocking { RemoteHelp.stop(id) } } }.start()
        EventLog.add(EventKind.SECURITY, Severity.HIGH, "Blocked a remote connection to this phone", "$helper tried to connect without anyone here. $why", source = helper, tags = listOf("remote", "remote:blocked"))
        Notifier.alert(app, "ShieldLark blocked a connection from $helper", why, Severity.HIGH, route = "remotehelp")
    }

    /**
     * Starts streaming for an unattended session the server announced. [helperDeviceId] is the connecting phone as the
     * server names it (null from an older server) and [serverControl] what the server would allow.
     */
    fun start(ctx: Context, id: Long, helper: String, helperDeviceId: Long?, serverControl: Boolean) {
        val app = ctx.applicationContext
        if (active.value) return
        val decision = RemoteHelpRules.decideUnattended(approvals(app), helperDeviceId, serverControl, Notifier.canNotify(app), System.currentTimeMillis(), alertsChannelOn(app))
        if (!decision.start) { refuse(app, id, helper, decision.why ?: "It was not approved on this phone."); return }
        if (!supported()) {
            // Can't stream: end the session so the other phone isn't left waiting.
            Thread { runCatching { kotlinx.coroutines.runBlocking { RemoteHelp.stop(id) } } }.start()
            Notifier.alert(app, "$helper tried to connect", "Unattended access needs Android 11+ and \"ShieldLark Remote Help\" switched on in Accessibility.", Severity.MEDIUM, route = "remotehelp")
            return
        }
        sessionId = id; stopFlag.set(false); active.value = true
        val control = decision.control
        EventLog.add(EventKind.SECURITY, Severity.MEDIUM, "Unattended remote access started", if (control) "$helper is connected and can control this phone." else "$helper is connected and can see this screen (view only).", source = helper, tags = listOf("remote", if (control) "remote:control" else "remote:view"))
        showNotice(app, helper, control)
        exec.execute { loop(app, id, helper, control) }
    }

    /**
     * Whether the notification kind the notice uses ("Security alerts") can show anything. A person can switch one kind
     * off in Settings while notifications for Vigil as a whole stay on; the notice would then never appear.
     */
    private fun alertsChannelOn(app: Context): Boolean = runCatching {
        val channel = app.getSystemService(NotificationManager::class.java)?.getNotificationChannel(VigilApp.CH_ALERTS)
        channel != null && channel.importance != NotificationManager.IMPORTANCE_NONE
    }.getOrDefault(false)

    /** Whether Android lists the session's notice among Vigil's notifications right now. Cannot tell = not showing. */
    private fun noticeShowing(app: Context): Boolean = runCatching {
        app.getSystemService(NotificationManager::class.java)?.activeNotifications?.any { it.id == NOTICE_ID && it.tag == null } == true
    }.getOrDefault(false)

    /** Android lists a notice a moment after it is asked for. Waits up to two seconds for ours to be listed. */
    private fun awaitNotice(app: Context): Boolean {
        repeat(20) {
            if (noticeShowing(app)) return true
            if (stopFlag.get()) return false
            Thread.sleep(100)
        }
        return noticeShowing(app)
    }

    /** The "someone is connected" notice: asked to stay until the session ends, with a Stop button. [loop] checks it is still there. */
    private fun showNotice(app: Context, helper: String, control: Boolean) {
        val stop = PendingIntent.getService(app, 3, Intent(app, RemoteCaptureService::class.java).setAction(RemoteCaptureService.ACTION_STOP_UNATTENDED), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val open = PendingIntent.getActivity(app, 4, Intent(app, MainActivity::class.java).putExtra("route", "remotehelp").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val text = if (control) "They can see this screen and tap and type on it. Tap Stop to disconnect." else "They can see this screen (view only). Tap Stop to disconnect."
        val n = NotificationCompat.Builder(app, VigilApp.CH_ALERTS)
            .setSmallIcon(R.drawable.ic_notif).setContentTitle(tr("$helper is connected to this phone")).setContentText(tr(text))
            .setStyle(NotificationCompat.BigTextStyle().bigText(tr(text)))
            .setOngoing(true).setAutoCancel(false).setOnlyAlertOnce(true).setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_STATUS).setVisibility(NotificationCompat.VISIBILITY_PUBLIC).setContentIntent(open)
            .addAction(0, tr("Stop"), stop).build()
        try { NotificationManagerCompat.from(app).notify(NOTICE_ID, n) } catch (_: SecurityException) { }
    }

    @Suppress("DEPRECATION")
    private fun loop(app: Context, id: Long, helper: String, control: Boolean) {
        val pm = app.getSystemService(Context.POWER_SERVICE) as PowerManager
        // Turn the screen on so there is something to see (a secure lock screen still needs its PIN, which you can tap remotely).
        val wake = pm.newWakeLock(PowerManager.SCREEN_BRIGHT_WAKE_LOCK or PowerManager.ACQUIRE_CAUSES_WAKEUP, "vigil:unattended")
        runCatching { wake.acquire(15 * 60_000L) }
        val started = System.currentTimeMillis()
        // The notice is the owner's only sign that someone is connected. [postedAgain]: it went missing once in this
        // session and was put back. [endedWhy]: set when Vigil itself ends the session because the notice cannot stay up.
        var postedAgain = false
        var endedWhy: String? = null
        fun noticeProblem(): String? {
            val check = RemoteHelpRules.checkNotice(Notifier.canNotify(app), alertsChannelOn(app), noticeShowing(app), postedAgain)
            return when (check.step) {
                RemoteHelpRules.NoticeStep.CONTINUE -> null
                RemoteHelpRules.NoticeStep.END -> check.why
                RemoteHelpRules.NoticeStep.POST_AGAIN -> {
                    postedAgain = true
                    showNotice(app, helper, control)
                    if (awaitNotice(app)) null else RemoteHelpRules.NOTICE_NEVER_SHOWN
                }
            }
        }
        try {
            // Nothing is captured or sent before Android lists the notice. If the first one never shows, the first pass
            // below counts that as "missing once" and posts it again.
            awaitNotice(app)
            while (!stopFlag.get() && System.currentTimeMillis() - started < 15 * 60_000L) {
                endedWhy = noticeProblem()
                if (endedWhy != null) break
                val svc = RemoteControlService.instance ?: break
                val shot = capture(svc) ?: run { Thread.sleep(400); null }
                val bmp = shot ?: continue
                val w = bmp.width; val h = bmp.height
                val scale = (720f / w).coerceAtMost(1f)
                val small = if (scale < 1f) Bitmap.createScaledBitmap(bmp, (w * scale).toInt(), (h * scale).toInt(), true) else bmp
                val jpeg = ByteArrayOutputStream().also { small.compress(Bitmap.CompressFormat.JPEG, 55, it) }.toByteArray()
                if (small !== bmp) small.recycle(); bmp.recycle()
                val events = runCatching { RemoteHelp.uploadFrame(id, jpeg, w, h) }.getOrNull() ?: break
                for (e in events) {
                    fun f(k: String) = e[k]?.jsonPrimitive?.floatOrNull ?: 0f
                    val t = e["t"]?.jsonPrimitive?.contentOrNull ?: continue
                    // [control] is what was approved on this phone: in a view-only session nothing is acted on.
                    RemoteInput.handle(app, t, f("x") * w, f("y") * h, f("x2") * w, f("y2") * h,
                        (e["ms"]?.jsonPrimitive?.floatOrNull ?: 300f).toLong(), e["s"]?.jsonPrimitive?.contentOrNull ?: "", control)
                }
                Thread.sleep(if (events.isEmpty()) 350 else 120)
            }
        } catch (t: Throwable) {
            CrashReporter.recordCaught("UnattendedStream", t)
        } finally {
            runCatching { if (wake.isHeld) wake.release() }
            active.value = false; sessionId = 0L
            runCatching { kotlinx.coroutines.runBlocking { RemoteHelp.stop(id) } }
            RemoteInput.endSession(app)
            runCatching { NotificationManagerCompat.from(app).cancel(NOTICE_ID) }
            val why = endedWhy
            if (why == null) {
                EventLog.add(EventKind.SECURITY, Severity.INFO, "Unattended remote access ended", "", source = helper, tags = listOf("remote"))
                Notifier.alert(app, "Remote access ended", "No one is connected to this phone now.", Severity.LOW, route = "remotehelp", id = NoticeIds.REMOTE_ENDED)
            } else {
                // Vigil cut the connection itself. Say so, and why, where the owner will read it.
                EventLog.add(EventKind.SECURITY, Severity.MEDIUM, "ShieldLark ended the connection from $helper",
                    "$why No one is connected to this phone now. If you did not remove the notice or change the notification settings yourself, open Remote help and switch unattended access off for $helper.",
                    source = helper, tags = listOf("remote", "remote:ended", "remote:notice"))
                Notifier.alert(app, "ShieldLark ended the connection from $helper", why, Severity.MEDIUM, route = "remotehelp", id = NoticeIds.REMOTE_ENDED)
            }
        }
    }

    /** One screenshot through the Accessibility service (Android limits this to about 3 per second). */
    private fun capture(svc: AccessibilityService): Bitmap? {
        if (Build.VERSION.SDK_INT < 30) return null
        var out: Bitmap? = null
        val latch = CountDownLatch(1)
        svc.takeScreenshot(Display.DEFAULT_DISPLAY, svc.mainExecutor, object : AccessibilityService.TakeScreenshotCallback {
            override fun onSuccess(r: AccessibilityService.ScreenshotResult) {
                runCatching {
                    val hb = r.hardwareBuffer
                    out = Bitmap.wrapHardwareBuffer(hb, r.colorSpace)?.copy(Bitmap.Config.ARGB_8888, false)
                    hb.close()
                }
                latch.countDown()
            }
            override fun onFailure(errorCode: Int) { latch.countDown() }
        })
        latch.await(3, TimeUnit.SECONDS)
        return out
    }
}

// Clear stale approvals on a server change even after moving to the Play edition.
object HelperApprovals {
    /** Vigil's own preferences file for the helpers approved on this phone (never the shared Prefs). */
    private const val FILE = "remote_unattended_local"

    internal fun store(ctx: Context) = ctx.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE)
    fun revokeAll(ctx: Context) { HelperApprovals.store(ctx).edit().remove("list").commit() }
}
