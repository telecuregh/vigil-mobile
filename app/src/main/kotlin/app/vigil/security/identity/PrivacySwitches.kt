package app.vigil.security.identity

import android.accessibilityservice.AccessibilityService
import android.os.SystemClock
import app.vigil.security.agent.ControlDriver
import app.vigil.security.agent.ControlOverlay
import app.vigil.security.agent.ControlStore
import app.vigil.security.overlay.VigilAccessibilityService
import app.vigil.security.edition.Edition
import android.view.accessibility.AccessibilityNodeInfo
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow

/** Explicit short session. Only known control names and their states survive a scan, in RAM. */
internal object PrivacySwitches {
    enum class Result { OBSERVING, WAITING, UNCONFIRMED, OFF, STILL_ON }
    data class Binding(val name: String, val viewId: String, val widget: String)
    data class Session(val pkg: String, val until: Long, val values: Map<String,Boolean> = emptyMap(),
                       val target: String? = null, val result: Result = Result.OBSERVING,
                       val binding: Binding? = null)
    // Only affirmative, directly labelled permission switches. Opt-out controls vary by provider.
    private val direct = setOf("Sell my personal information", "Sell my personal data",
        "Allow sale of my personal information", "Allow sale of my personal data",
        "Allow the sale of my personal information", "Allow the sale of my personal data",
        "Allow my personal information to be sold", "Allow my personal data to be sold",
        "Permitir la venta de mis datos personales", "Permitir la venta de mi información personal",
        "Vender mis datos personales")
    fun saleAllowed(values: Map<String, Boolean>): Boolean? =
        values.filterKeys { it in direct }.values.singleOrNull()

    fun target(values: Map<String, Boolean>): String? =
        values.keys.singleOrNull { it in direct }?.takeIf { values[it] == true }
    val session = MutableStateFlow<Session?>(null)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var expiry: Job? = null
    private val names = listOf("Do not sell or share my personal information","Do not sell my personal information",
        "Do not sell or share","Do not sell","Sell or share my personal information","Sell my personal information",
        "Share my personal information","Share my data","Data sharing","Personalized ads","Personalized advertising",
        "Targeted advertising","Ad personalization","Interest-based ads","Advertising preferences","Share data with partners",
        "Allow personalized ads","Allow data sharing","Limit the use of my sensitive personal information",
        "Personalised ads","Personalised advertising","Ad personalisation","Allow personalised ads",
        "No vender mis datos personales","No vender ni compartir mi información personal",
        "Opt out of sale of my personal information","Opt out of the sale of my personal data") + direct
    fun known(label: String): String? {
        if (label.length > 160) return null
        val plain = label.trim().replace(Regex("""\s+""")," ").trimEnd('.',':')
        return names.firstOrNull { it.equals(plain,true) }
    }
    private fun binding(node: AccessibilityNodeInfo, pkg: String, name: String): Binding? {
        val id = node.viewIdResourceName ?: return null
        if (!id.startsWith("$pkg:id/") || id.length > 200 || !node.isEnabled || !node.isClickable) return null
        return Binding(name, id, node.className?.toString() ?: return null)
    }

    @Synchronized fun start(pkg: String, approved: Session? = null) {
        check(!PrivacyActivity.paused.value && Edition.FULL)
        val label = approved?.let {
            check(session.value === it && it.pkg == pkg && it.result != Result.WAITING)
            check(it.binding != null && it.binding.name == target(it.values))
            it.binding.name
        }
        val service = if (label != null) requireNotNull(VigilAccessibilityService.current()) else null
        if (service != null) check(!ControlDriver.running.value && ControlStore.enabled(service))
        clear()
        val until = SystemClock.elapsedRealtime() + 120000
        session.value = if (label == null) Session(pkg, until)
            else Session(pkg, until, target = label, result = Result.WAITING, binding = approved?.binding)
        if (service != null) ControlOverlay.show(service) { clear() }
        expiry = scope.launch {
            if (service != null) {
                while (session.value?.result == Result.WAITING && active(pkg)) {
                    delay(500)
                    if (!ControlStore.enabled(service) || ControlDriver.running.value ||
                        service.getSystemService(android.app.KeyguardManager::class.java).isKeyguardLocked ||
                        !service.getSystemService(android.os.PowerManager::class.java).isInteractive) {
                        cancelTap()
                        break
                    }
                }
            }
            delay((until - SystemClock.elapsedRealtime()).coerceAtLeast(0))
            if (session.value?.result == Result.WAITING) cancelTap()
            val current = session.value
            if (current?.until == until) session.compareAndSet(current,current.copy(until = 0,
                result = if (current.result == Result.WAITING) Result.UNCONFIRMED else current.result))
            delay(600000)
            val last = session.value
            if (last?.until == 0L) session.compareAndSet(last,null)
        }
    }
    private fun hideStop() {
        if (!ControlDriver.running.value) ControlOverlay.hide(VigilAccessibilityService.current())
    }
    @Synchronized fun cancelTap() {
        val current = session.value ?: return
        if (current.target != null && current.result in setOf(Result.WAITING, Result.UNCONFIRMED)) {
            session.value = current.copy(target = null, result = Result.UNCONFIRMED)
            hideStop()
        }
    }
    @Synchronized fun clear() {
        expiry?.cancel()
        if (session.value?.target != null) hideStop()
        session.value = null
    }
    fun active(pkg: String): Boolean {
        val state = session.value ?: return false
        return !PrivacyActivity.paused.value && state.pkg == pkg && state.until > SystemClock.elapsedRealtime()
    }
    private fun switchName(node: AccessibilityNodeInfo): String? {
        if (node.isEditable || !node.isCheckable || node.isPassword) return null
        if (node.className?.toString()?.substringAfterLast('.') !in
            setOf("Switch", "SwitchCompat", "CheckBox", "ToggleButton", "MaterialSwitch", "SwitchMaterial")) return null
        val labels = listOfNotNull(node.text?.toString(), node.contentDescription?.toString()).filter { it.isNotBlank() }
        return labels.map { known(it) ?: return null }.distinct().singleOrNull()
    }

    // Refuse a partial traversal, secret fields, foreign windows, or duplicate labels.
    private fun controls(root: AccessibilityNodeInfo, pkg: String): Map<String, AccessibilityNodeInfo>? {
        val found = mutableMapOf<String, AccessibilityNodeInfo>()
        val duplicate = mutableSetOf<String>()
        var count = 0
        fun visit(n: AccessibilityNodeInfo, depth: Int): Boolean {
            if (++count > 350 || depth > 35) return false
            if (!n.isVisibleToUser) return true
            if (n.packageName?.toString() != pkg || n.isPassword) return false
            switchName(n)?.let { if (found.put(it, n) != null) duplicate += it }
            for (i in 0 until n.childCount) {
                val child = n.getChild(i) ?: return false
                if (!visit(child, depth + 1)) return false
            }
            return true
        }
        return if (visit(root, 0) && duplicate.none { it in direct }) found - duplicate else null
    }

    /** A checkable node itself, never its parent, a screen coordinate or a general confirmation button. */
    fun turnOff(root: AccessibilityNodeInfo, pkg: String, expected: String,
                authorized: (AccessibilityNodeInfo) -> Boolean): Boolean {
        if (!Edition.FULL || expected !in direct || root.packageName?.toString() != pkg) return false
        val found = controls(root, pkg) ?: return false
        if (target(found.mapValues { it.value.isChecked }) != expected) return false
        val node = found[expected] ?: return false
        if (!node.refresh() || !node.isEnabled || !node.isVisibleToUser ||
            !node.isClickable || !node.isChecked || node.packageName?.toString() != pkg ||
            switchName(node) != expected || node.windowId != root.windowId || !authorized(node)) return false
        return node.performAction(AccessibilityNodeInfo.ACTION_CLICK)
    }

    fun inspect(service: AccessibilityService) {
        val current = session.value ?: return
        if (!active(current.pkg)) return
        val root = service.rootInActiveWindow ?: return
        if (root.packageName?.toString() != current.pkg || !root.isVisibleToUser) return
        PrivacyActivity.note(PrivacyActivity.Use.CONTROLS)
        val nodes = controls(root, current.pkg) ?: return
        val found = nodes.mapValues { it.value.isChecked }
        if (found.isEmpty() || !active(current.pkg)) return
        val values = if (found.keys.any { it in direct }) (current.values - direct) + found else current.values + found
        val label = current.target
        val visible = nodes.keys.singleOrNull { it in direct }
        val key = visible?.let { binding(nodes.getValue(it), current.pkg, it) }
        if (label != null && visible != null && current.binding != key) {
            cancelTap()
            return
        }
        if (label != null && current.result == Result.WAITING && label in found) {
            // Consume the authorization before calling Android, even on failure. Never retry a toggle.
            val used = current.copy(values = values, result = Result.UNCONFIRMED)
            if (!session.compareAndSet(current, used)) return
            if (found[label] == false) {
                session.compareAndSet(used, used.copy(result = Result.OFF))
                hideStop()
                return
            }
            try {
                turnOff(root, current.pkg, label) { node ->
                    ControlOverlay.showing && ControlDriver(service).allowPrivacyTap(service, current.pkg, node) &&
                        node.refresh() && node.isVisibleToUser && node.isChecked && node.isEnabled &&
                        node.packageName?.toString() == current.pkg && switchName(node) == label &&
                        binding(node, current.pkg, label) == current.binding && ControlStore.enabled(service) &&
                        active(current.pkg) && session.value === used
                }
            } finally { hideStop() }
            // Some controls don't send a change event. Verify the state, never trust the click result.
            scope.launch {
                delay(750)
                if (session.value === used) runCatching { inspect(service) }
            }
            return
        }
        val result = when {
            label == null || label !in found -> current.result
            found[label] == false -> Result.OFF
            else -> Result.STILL_ON
        }
        if (active(current.pkg)) session.compareAndSet(current, current.copy(values = values, result = result,
            binding = if (visible == null) current.binding else key))
    }
}
