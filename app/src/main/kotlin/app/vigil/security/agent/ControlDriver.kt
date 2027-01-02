package app.vigil.security.agent

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.AccessibilityServiceInfo
import android.accessibilityservice.GestureDescription
import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Path
import android.graphics.Rect
import android.net.Uri
import android.os.Bundle
import android.os.PowerManager
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import app.vigil.security.core.CrashReporter
import app.vigil.security.identity.PrivacySwitches
import app.vigil.security.core.Prefs
import app.vigil.security.edition.Edition
import app.vigil.security.overlay.VigilAccessibilityService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlin.coroutines.resume

/**
 * [ScreenDriver] on Vigil's accessibility service. Does nothing in the Google Play edition ([Edition.FULL] is a
 * compile-time constant), and nothing anywhere without the owner's switch and a task they started with [startTask].
 */
class ControlDriver(context: Context) : ScreenDriver {
    private val app = context.applicationContext

    override fun ready(): Boolean = Edition.FULL && ControlStore.enabled(app) && VigilAccessibilityService.current() != null

    /** Additional guards for a single owner-confirmed privacy switch. No gesture fallback. */
    internal fun allowPrivacyTap(service: AccessibilityService, pkg: String, node: AccessibilityNodeInfo): Boolean {
        if (!ready() || running.value || locked() || pkg == app.packageName ||
            VigilAccessibilityService.current() !== service) return false
        val now = DriverScreen.read(service) ?: return false
        if (now.screen.pkg != pkg || now.screen.otherPackages.isNotEmpty() || sensitive(now.screen)) return false
        val id = now.live.indexOf(node)
        if (id < 0 || ControlRules.refusal(AgentStep.Tap(id), now.screen, app.packageName) != null) return false
        return ready() && !running.value && !locked() && service.rootInActiveWindow?.windowId == node.windowId
    }

    /** The owner asked for something. Call once, from their typed or spoken words only, before [read] or [perform]. */
    fun startTask(words: String): Boolean {
        if (!Edition.FULL) return false
        val service = VigilAccessibilityService.current() ?: return false
        if (!ready() || locked()) return false
        PrivacySwitches.cancelTap()
        session.start()
        last = null
        running.value = true
        watchScreenOff(service)
        ControlStore.log(app, "Task started: ${SensitiveRules.redact(words).take(120)}")
        ControlOverlay.show(service) { stop(app) }
        return true
    }

    /** The planner is done, gave up, or is asking the owner something it cannot continue without. */
    fun endTask(summary: String) {
        if (!session.running) return
        finish(app, ControlSession.FINISHED, "Task ended: ${summary.take(160)}")
    }

    /** Why the last task ended, for the chat. */
    val endedBecause: String get() = session.endedBecause

    override suspend fun read(): ScreenState? = withContext(Dispatchers.Default) {
        if (!Edition.FULL || !ready()) return@withContext null
        val service = VigilAccessibilityService.current() ?: return@withContext null
        session.blocked(locked())?.let { why -> finish(app, why, why); return@withContext null }
        val snap = DriverScreen.read(service) ?: return@withContext null
        val screen = snap.screen.copy(nodes = DriverScreen.named(snap.screen.nodes))
        last = Snapshot(screen, snap.live)
        val why = sensitive(screen)
        when {
            why -> ScreenState(screen.pkg, screen.app, emptyList(), true)
            // Vigil's own screen is not sensitive, but there is nothing on it for the assistant to press.
            screen.pkg == app.packageName -> ScreenState(screen.pkg, screen.app, emptyList(), false)
            else -> ScreenState(screen.pkg, screen.app, screen.nodes
                .filter { it.label.isNotBlank() || it.hint.isNotBlank() || it.clickable || it.editable || it.scrollable || it.checked != null }
                .take(150)
                .map { ScreenNode(it.id, it.role, SensitiveRules.redact(it.label.ifBlank { it.hint }), it.clickable, it.editable, it.scrollable, it.checked) }, false)
        }
    }

    override fun needsConfirm(step: AgentStep, state: ScreenState?): String? =
        ControlRules.confirmPress(step, state, last?.screen?.nodes.orEmpty())

    override fun pressed(step: AgentStep, state: ScreenState?): List<String> =
        super.pressed(step, state) + if (step is AgentStep.Tap) ControlRules.alsoPressed(last?.screen?.nodes.orEmpty(), step.id) else emptyList()

    /** True when only a tap on Vigil's button may approve [step] (payments, purchases, deletes). */
    fun tapOnly(step: AgentStep, state: ScreenState?): Boolean = ControlRules.tapOnly(step, state)

    override suspend fun perform(step: AgentStep, state: ScreenState?): StepResult = withContext(Dispatchers.Default) {
        if (!Edition.FULL) return@withContext StepResult(false, "This edition of ShieldLark cannot control the phone.")
        if (!ready()) return@withContext StepResult(false, "Phone control is off. Turn it on in ShieldLark first.")
        one.withLock {
            val service = VigilAccessibilityService.current() ?: return@withLock StepResult(false, "Phone control is off. Turn it on in ShieldLark first.")
            session.step(locked())?.let { why -> finish(app, why, why); return@withLock StepResult(false, why) }
            val task = session.number
            val result = runCatching { run(service, step, state, task) }.getOrElse {
                if (it is kotlinx.coroutines.CancellationException) throw it
                CrashReporter.recordCaught("ControlDriver", it)
                StepResult(false, "That step failed on this phone.")
            }
            ControlStore.log(app, "${describe(step)}: ${if (result.ok) "done" else "not done"}. ${result.message}")
            result
        }
    }

    /** What a step was, for the log. Typed words are never written down. */
    private fun describe(step: AgentStep) = when (step) {
        is AgentStep.OpenApp -> "Open app ${step.name.take(40)}"
        is AgentStep.OpenUrl -> "Open address ${SensitiveRules.host(step.url)}"
        is AgentStep.Tap -> "Tap"
        is AgentStep.Type -> "Type ${step.text.length} characters"
        is AgentStep.Scroll -> if (step.down) "Scroll down" else "Scroll up"
        is AgentStep.Back -> "Back"
        is AgentStep.Home -> "Home"
        is AgentStep.Toggle -> "Switch ${step.setting} ${if (step.on) "on" else "off"}"
        is AgentStep.Level -> "Set ${step.kind} to ${step.percent}%"
        is AgentStep.Wait -> "Wait"
        is AgentStep.Ask, is AgentStep.Done -> "Note"
    }

    private suspend fun run(service: AccessibilityService, step: AgentStep, state: ScreenState?, task: Int): StepResult {
        fun going() = session.running && session.number == task && !locked()
        val now = DriverScreen.read(service)?.let { Snapshot(it.screen.copy(nodes = DriverScreen.named(it.screen.nodes)), it.live) }
        val why = now?.let { SensitiveRules.why(it.screen, app.packageName, userSensitive()) }
        val closed = now != null && sensitive(now.screen)
        // On a sensitive screen nothing touches it. Leaving it, and the phone's own switches, do not act on it.
        val inPlace = step is AgentStep.Tap || step is AgentStep.Type || step is AgentStep.Scroll || step is AgentStep.Back
        if (inPlace && now == null) return StepResult(false, "ShieldLark cannot see the screen right now, so it did nothing.")
        if (inPlace && closed) return StepResult(false, SensitiveRules.message(why ?: SensitiveRules.Why.MONEY_OR_SECRET_APP))
        ControlRules.refusal(step, last?.screen?.takeIf { step is AgentStep.Tap || step is AgentStep.Type } ?: now?.screen, app.packageName)?.let { return StepResult(false, it) }
        if (!going()) return StepResult(false, ControlSession.STOPPED)
        val settings = DriverSettings(service, ::going) { left -> swipe(service, left, 0.3f) }
        return when (step) {
            is AgentStep.Tap -> tap(service, step, state, now!!, ::going)
            is AgentStep.Type -> type(step, state, now!!)
            is AgentStep.Scroll -> scroll(service, step.down, now!!)
            is AgentStep.Back -> {
                val before = DriverScreen.signature(now)
                if (!service.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK)) StepResult(false, "Android did not accept Back.")
                else {
                    delay(700)
                    if (DriverScreen.signature(DriverScreen.read(service)) != before) StepResult(true, "Went back.")
                    else StepResult(false, "Pressed Back, but the screen did not change.")
                }
            }
            is AgentStep.Home -> {
                if (!service.performGlobalAction(AccessibilityService.GLOBAL_ACTION_HOME)) StepResult(false, "Android did not accept Home.")
                else {
                    val home = app.packageManager.resolveActivity(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME), 0)?.activityInfo?.packageName
                    if (await(service) { it == home }) StepResult(true, "On the home screen.") else StepResult(false, "The home screen did not appear.")
                }
            }
            is AgentStep.OpenApp -> openApp(service, step.name)
            is AgentStep.OpenUrl -> openUrl(service, step.url)
            is AgentStep.Toggle -> settings.toggle(step.setting, step.on)
            is AgentStep.Level -> settings.level(step.kind, step.percent)
            is AgentStep.Wait -> { delay(1500); StepResult(true, "Waited.") }
            is AgentStep.Ask, is AgentStep.Done -> StepResult(false, "That is not a phone step.")
        }
    }

    /**
     * The live node the planner meant: it must still be the same app and carry the same words as when it was read
     * (and approved). Anything that changed in between is refused.
     */
    private fun target(id: Int, state: ScreenState?, now: Snapshot): AccessibilityNodeInfo? {
        val seen = last ?: return null
        val n = seen.screen.nodes.getOrNull(id) ?: return null
        if (now.screen.pkg != seen.screen.pkg) return null
        // The words the planner saw (and the owner approved) must be the words of this node, also after a second read.
        if (state != null && (state.pkg != now.screen.pkg || state.nodes.firstOrNull { it.id == id }?.text != SensitiveRules.redact(n.label.ifBlank { n.hint }))) return null
        val node = seen.live.getOrNull(id) ?: return null
        if (!node.refresh() || !node.isVisibleToUser) return null
        val matches = now.screen.nodes.any { it.label == n.label && it.viewId == n.viewId && it.editable == n.editable && now.live[it.id] == node }
        return node.takeIf { matches }
    }

    private suspend fun tap(service: AccessibilityService, step: AgentStep.Tap, state: ScreenState?, now: Snapshot, going: () -> Boolean): StepResult {
        val node = target(step.id, state, now) ?: return StepResult(false, "The screen changed, so ShieldLark did not tap. Read it again.")
        val label = last?.screen?.nodes?.getOrNull(step.id)?.label.orEmpty().take(60)
        val before = DriverScreen.signature(now)
        if (!going()) return StepResult(false, ControlSession.STOPPED)
        var clicker: AccessibilityNodeInfo? = node
        var d = 0
        while (clicker != null && !clicker.isClickable && d++ < 4) clicker = clicker.parent
        val done = (clicker?.isClickable == true && clicker.performAction(AccessibilityNodeInfo.ACTION_CLICK)) || run {
            val r = Rect().also { node.getBoundsInScreen(it) }
            if (r.isEmpty || !canGesture(service)) false else {
                ControlOverlay.avoid(service, r.centerX(), r.centerY()); delay(150)
                if (going()) gesture(service, r.exactCenterX(), r.exactCenterY(), r.exactCenterX(), r.exactCenterY(), 60) else false
            }
        }
        if (!done) return StepResult(false, "The tap on “$label” did not go through.")
        delay(800)
        val changed = DriverScreen.signature(DriverScreen.read(service)) != before
        return StepResult(true, if (changed) "Tapped “$label”." else "Tapped “$label”, but nothing visibly changed.")
    }

    private suspend fun type(step: AgentStep.Type, state: ScreenState?, now: Snapshot): StepResult {
        val node = target(step.id, state, now) ?: return StepResult(false, "The screen changed, so ShieldLark did not type. Read it again.")
        if (DriverScreen.secret(node)) return StepResult(false, "ShieldLark never types passwords, codes or card numbers.")
        val args = Bundle().apply { putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, step.text) }
        if (!node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)) return StepResult(false, "This text box does not let ShieldLark type in it.")
        delay(400)
        val there = node.refresh() && node.text?.toString() == step.text
        // A search box or address bar does nothing until Enter is pressed. Never in a box that writes to someone.
        val box = now.screen.nodes.getOrNull(now.live.indexOfFirst { it == node })
        if (there && box != null && android.os.Build.VERSION.SDK_INT >= 30 && ControlRules.searchBox(box)) {
            node.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
            if (node.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)) { delay(1800); return StepResult(true, "Typed the text and pressed search.") }
        }
        return if (there) StepResult(true, "Typed the text. Nothing was sent.") else StepResult(false, "The text box does not show what ShieldLark typed. Please check it.")
    }

    private suspend fun scroll(service: AccessibilityService, down: Boolean, now: Snapshot): StepResult {
        val before = DriverScreen.signature(now)
        val biggest = now.live.indices.filter { now.screen.nodes[it].scrollable }.maxByOrNull { i ->
            Rect().also { now.live[i].getBoundsInScreen(it) }.let { it.width().toLong() * it.height() }
        }
        val accepted = biggest != null && now.live[biggest].performAction(if (down) AccessibilityNodeInfo.ACTION_SCROLL_FORWARD else AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD)
        if (!accepted && !swipe(service, down, null)) return StepResult(false, "ShieldLark could not scroll this screen.")
        delay(700)
        return if (DriverScreen.signature(DriverScreen.read(service)) != before) StepResult(true, if (down) "Scrolled down." else "Scrolled up.")
        else StepResult(false, "There is nothing more to scroll.")
    }

    /** [atY] null: a vertical swipe that scrolls ([forward] = down the page). Otherwise a sideways swipe at that height. */
    private suspend fun swipe(service: AccessibilityService, forward: Boolean, atY: Float?): Boolean {
        if (!canGesture(service)) return false
        val m = service.resources.displayMetrics
        val w = m.widthPixels.toFloat(); val h = m.heightPixels.toFloat()
        return if (atY == null) gesture(service, w / 2, h * if (forward) 0.72f else 0.38f, w / 2, h * if (forward) 0.38f else 0.72f, 350)
        else gesture(service, w * if (forward) 0.85f else 0.15f, h * atY, w * if (forward) 0.15f else 0.85f, h * atY, 250)
    }

    private suspend fun gesture(service: AccessibilityService, x1: Float, y1: Float, x2: Float, y2: Float, ms: Long): Boolean {
        val path = Path().apply { moveTo(x1, y1); if (x1 != x2 || y1 != y2) lineTo(x2, y2) }
        val g = GestureDescription.Builder().addStroke(GestureDescription.StrokeDescription(path, 0, ms)).build()
        return suspendCancellableCoroutine { c ->
            val sent = service.dispatchGesture(g, object : AccessibilityService.GestureResultCallback() {
                override fun onCompleted(d: GestureDescription?) { if (c.isActive) c.resume(true) }
                override fun onCancelled(d: GestureDescription?) { if (c.isActive) c.resume(false) }
            }, null)
            if (!sent && c.isActive) c.resume(false)
        }
    }

    private suspend fun openApp(service: AccessibilityService, name: String): StepResult {
        val pm = app.packageManager
        val apps = pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
            .map { it.loadLabel(pm).toString() to it.activityInfo.packageName }
        val found = ControlLabels.matchApp(name, apps)
        if (found.isEmpty()) return StepResult(false, "There is no app called $name on this phone.")
        if (found.size > 1) return StepResult(false, "More than one app matches $name: ${found.take(5).joinToString(", ") { it.first }}.")
        val (label, pkg) = found.single()
        val intent = pm.getLaunchIntentForPackage(pkg) ?: return StepResult(false, "$label cannot be opened.")
        service.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        return if (await(service) { it == pkg }) StepResult(true, "$label is open.") else StepResult(false, "ShieldLark asked for $label but it did not come to the front.")
    }

    private suspend fun openUrl(service: AccessibilityService, url: String): StepResult {
        val web = ControlRules.webUrl(url) ?: return StepResult(false, "ShieldLark only opens web addresses.")
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(web)).addCategory(Intent.CATEGORY_BROWSABLE).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val before = DriverScreen.signature(DriverScreen.read(service))
        if (runCatching { service.startActivity(intent) }.isFailure) return StepResult(false, "No browser could open that address.")
        delay(2500)
        val after = DriverScreen.read(service)
        return if (after != null && DriverScreen.signature(after) != before) StepResult(true, "Opened ${SensitiveRules.host(web)} in ${after.screen.app}.")
        else StepResult(false, "ShieldLark could not see the page open.")
    }

    private suspend fun await(service: AccessibilityService, test: (String) -> Boolean): Boolean {
        repeat(20) {
            delay(250)
            if (DriverScreen.front(service)?.packageName?.toString()?.let(test) == true) return true
        }
        return false
    }

    /** Both lists count: the screen rules, and the app names the planner's rules keep closed. */
    private fun sensitive(screen: UiScreen) = SensitiveRules.why(screen, app.packageName, userSensitive()) != null ||
        (screen.pkg != app.packageName && AgentSafety.sensitiveApp(screen.pkg, screen.app))

    private fun userSensitive() = runCatching { Prefs.sensitiveApps }.getOrDefault(emptySet())

    private fun locked(): Boolean = runCatching {
        app.getSystemService(KeyguardManager::class.java).isKeyguardLocked || !app.getSystemService(PowerManager::class.java).isInteractive
    }.getOrDefault(true)

    companion object {
        private val session = ControlSession({ SystemClock.elapsedRealtime() })
        private val one = Mutex()
        @Volatile private var last: Snapshot? = null
        private var screenOff: BroadcastReceiver? = null

        /** True while a task runs, for the chat screen. */
        val running = MutableStateFlow(false)

        /** Taps and swipes are possible: the edition's service config asks for gestures and Android granted it. */
        fun canGesture(service: AccessibilityService): Boolean = Edition.FULL &&
            (service.serviceInfo?.capabilities ?: 0) and AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES != 0

        /** The owner's Stop, from the overlay, the card or the chat. */
        fun stop(context: Context) {
            PrivacySwitches.cancelTap()
            if (session.running) finish(context.applicationContext, ControlSession.STOPPED, "Stopped by you.")
        }

        /** The accessibility service is going away. */
        fun onServiceGone(context: Context) {
            if (session.running) finish(context.applicationContext, "Accessibility access was turned off.", "Accessibility access was turned off.")
        }

        private fun finish(app: Context, why: String, line: String) {
            session.end(why)
            if (!running.value) return
            last = null
            running.value = false
            ControlOverlay.hide(VigilAccessibilityService.current())
            screenOff?.let { r -> runCatching { app.unregisterReceiver(r) } }
            screenOff = null
            ControlStore.log(app, line)
        }

        private fun watchScreenOff(service: AccessibilityService) {
            if (screenOff != null) return
            val app = service.applicationContext
            val r = object : BroadcastReceiver() {
                override fun onReceive(c: Context?, i: Intent?) { if (session.running) finish(app, ControlSession.LOCKED, ControlSession.LOCKED) }
            }
            runCatching { app.registerReceiver(r, IntentFilter(Intent.ACTION_SCREEN_OFF)); screenOff = r }
        }
    }
}
