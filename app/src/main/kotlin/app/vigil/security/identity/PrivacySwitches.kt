package app.vigil.security.identity

import android.accessibilityservice.AccessibilityService
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow

/** Explicit short session. Only known control names and their states survive a scan, in RAM. */
internal object PrivacySwitches {
    data class Session(val pkg: String, val until: Long, val values: Map<String,Boolean> = emptyMap())
    val session = MutableStateFlow<Session?>(null)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var expiry: Job? = null
    private val names = listOf("Do not sell or share my personal information","Do not sell my personal information",
        "Do not sell or share","Do not sell","Sell or share my personal information","Sell my personal information",
        "Share my personal information","Share my data","Data sharing","Personalized ads","Personalized advertising",
        "Targeted advertising","Ad personalization","Interest-based ads","Advertising preferences","Share data with partners",
        "Allow personalized ads","Allow data sharing","Limit the use of my sensitive personal information",
        "Personalised ads","Personalised advertising","Ad personalisation","Allow personalised ads")
    fun known(label: String): String? {
        val plain = label.take(160).trim().replace(Regex("""\s+""")," ").trimEnd('.',':')
        return names.firstOrNull { it.equals(plain,true) }
    }
    fun start(pkg: String) {
        check(!PrivacyActivity.paused.value)
        expiry?.cancel()
        val until = SystemClock.elapsedRealtime() + 120000
        session.value = Session(pkg,until)
        expiry = scope.launch {
            delay(120000)
            val current = session.value
            if (current?.until == until) session.compareAndSet(current,current.copy(until=0))
            delay(600000)
            val last = session.value
            if (last?.until == 0L) session.compareAndSet(last,null)
        }
    }
    fun clear() { expiry?.cancel(); session.value = null }
    fun active(pkg: String): Boolean {
        val state = session.value ?: return false
        return state.pkg == pkg && state.until > SystemClock.elapsedRealtime()
    }
    fun inspect(service: AccessibilityService) {
        val current = session.value ?: return
        if (!active(current.pkg)) return
        val root = service.rootInActiveWindow ?: return
        if (root.packageName?.toString() != current.pkg || !root.isVisibleToUser) return
        val found = mutableMapOf<String,Boolean>()
        val duplicates = mutableSetOf<String>()
        var count = 0
        var secret = false
        fun visit(n: AccessibilityNodeInfo, depth: Int) {
            if (++count > 350 || depth > 35 || secret || !n.isVisibleToUser || n.packageName?.toString() != current.pkg) return
            if (n.isPassword) { secret = true; return }
            if (n.isEditable) return
            if (n.isCheckable && n.className?.toString()?.let { it.endsWith("Switch") || it.endsWith("SwitchCompat") || it.endsWith("CheckBox") || it.endsWith("ToggleButton") } == true) {
                val label = known(n.text?.toString().orEmpty()) ?: known(n.contentDescription?.toString().orEmpty())
                if (label != null && found.put(label,n.isChecked) != null) duplicates.add(label)
            }
            for (i in 0 until n.childCount) {
                if (count >= 350 || secret) break
                n.getChild(i)?.let { visit(it,depth+1) }
            }
        }
        PrivacyActivity.note(PrivacyActivity.Use.CONTROLS)
        visit(root,0)
        if (secret || found.isEmpty() || !active(current.pkg)) return
        session.compareAndSet(current,current.copy(values=(current.values + found) - duplicates))
    }
}
