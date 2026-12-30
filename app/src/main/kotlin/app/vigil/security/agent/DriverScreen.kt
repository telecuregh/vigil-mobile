package app.vigil.security.agent

import android.accessibilityservice.AccessibilityService
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo

/** A screen as read: the plain copy the rules look at, and the live Android node behind each entry. */
internal class Snapshot(val screen: UiScreen, val live: List<AccessibilityNodeInfo>)

/** Reads node trees. Nothing read here is stored or logged. */
internal object DriverScreen {
    private const val MAX_WALK = 6000
    private const val MAX_KEPT = 250

    fun front(service: AccessibilityService): AccessibilityNodeInfo? = runCatching { service.rootInActiveWindow }.getOrNull()

    fun read(service: AccessibilityService): Snapshot? {
        val root = front(service) ?: return null
        val pkg = root.packageName?.toString() ?: return null
        val app = runCatching { service.packageManager.let { it.getApplicationLabel(it.getApplicationInfo(pkg, 0)).toString() } }.getOrDefault(pkg)
        val others = runCatching {
            service.windows.filter { it.type == AccessibilityWindowInfo.TYPE_APPLICATION }.mapNotNull { it.root?.packageName?.toString() }.filter { it != pkg }
        }.getOrDefault(emptyList())
        val (nodes, live) = tree(listOf(root))
        val title = runCatching { root.window?.title?.toString() }.getOrNull().orEmpty()
        return Snapshot(UiScreen(pkg, app, nodes, title, others), live)
    }

    /** Every window of [pkg], for the quick settings panel. */
    fun windowsOf(service: AccessibilityService, pkg: String): Snapshot {
        val roots = runCatching { service.windows.mapNotNull { it.root }.filter { it.packageName?.toString() == pkg } }.getOrDefault(emptyList())
        val (nodes, live) = tree(roots)
        return Snapshot(UiScreen(pkg, pkg, nodes), live)
    }

    /** Also true for a password that "show password" made readable: its text is never read and nothing is typed there. */
    fun secret(n: AccessibilityNodeInfo): Boolean = app.vigil.security.remote.RemoteHelpRules.isSecretField(n.isPassword, if (n.isEditable) n.inputType else 0,
        n.hintText?.toString().orEmpty() + " " + n.viewIdResourceName.orEmpty().substringAfter('/').replace('_', ' ') + " " + n.contentDescription?.toString().orEmpty())

    private fun tree(roots: List<AccessibilityNodeInfo>): Pair<List<UiNode>, List<AccessibilityNodeInfo>> {
        val nodes = ArrayList<UiNode>(); val live = ArrayList<AccessibilityNodeInfo>()
        var walked = 0
        fun walk(n: AccessibilityNodeInfo?, parent: Int, depth: Int) {
            if (n == null || depth > 60 || walked++ > MAX_WALK) return
            var me = parent
            // Password fields count even off screen or past the limit: they decide whether the page is read at all.
            val secret = secret(n)
            val keep = secret || (nodes.size < MAX_KEPT && n.isVisibleToUser)
            if (keep) {
                me = nodes.size
                val own = (n.text?.toString()?.takeIf { it.isNotBlank() } ?: n.contentDescription?.toString()).orEmpty()
                val cls = n.className?.toString().orEmpty()
                val role = when {
                    n.isEditable -> "field"
                    cls.endsWith("Switch") || cls.endsWith("SwitchCompat") || cls.endsWith("ToggleButton") -> "switch"
                    cls.endsWith("CheckBox") || cls.endsWith("RadioButton") -> "checkbox"
                    n.rangeInfo != null -> "slider"
                    n.isClickable -> "button"
                    cls.endsWith("ImageView") -> "image"
                    else -> "text"
                }
                nodes += UiNode(me, parent, if (secret) "" else own.take(200), n.viewIdResourceName.orEmpty(),
                    n.hintText?.toString().orEmpty().take(80), role, n.isClickable, n.isEditable, n.isScrollable,
                    if (n.isCheckable) n.isChecked else null, secret)
                live += n
            }
            for (i in 0 until n.childCount) walk(n.getChild(i), me, depth + 1)
        }
        roots.forEach { walk(it, -1, 0) }
        return nodes to live
    }

    /** A button without words of its own answers to the words inside it. */
    fun named(nodes: List<UiNode>): List<UiNode> {
        val inner = HashMap<Int, StringBuilder>()
        for (n in nodes) {
            if (n.label.isBlank()) continue
            var p = n.parent; var d = 0
            while (p >= 0 && d++ < 12) {
                val up = nodes[p]
                if (up.clickable || up.checked != null) {
                    val sb = inner.getOrPut(p) { StringBuilder() }
                    if (sb.length < 200) { if (sb.isNotEmpty()) sb.append(", "); sb.append(n.label) }
                    break
                }
                p = up.parent
            }
        }
        return nodes.map { if (it.label.isBlank() && !it.editable) inner[it.id]?.let { s -> it.copy(label = s.toString().take(200)) } ?: it else it }
    }

    /** Changes when what is on screen changes. */
    fun signature(s: Snapshot?): Int = s?.screen?.let { sc -> (sc.pkg + sc.nodes.joinToString("|") { "${it.label}/${it.checked}" }).hashCode() } ?: 0
}
