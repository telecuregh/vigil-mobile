package app.vigil.security.guardian

import android.Manifest
import android.accessibilityservice.AccessibilityService
import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper
import android.view.accessibility.AccessibilityEvent
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity

/**
 * One calm pause when a bank, payment or crypto app is opened during an answered call from a number that is not saved.
 * It opens Vigil's own screen; it draws nothing over the bank app. Works on this phone only and sends nothing.
 */
object BankPause {
    /** The plan check, set by the app. */
    @Volatile var allowed: () -> Boolean = { true }
    private val main = Handler(Looper.getMainLooper())
    private const val SHOWN_WITHIN_MS = 1_500L

    private fun on() = GuardianPrefs.bankPause && runCatching(allowed).getOrDefault(false)

    /** From the accessibility service, for a new window. Costs nothing unless a call is going on. */
    fun onWindow(service: AccessibilityService, event: AccessibilityEvent) {
        if (event.eventType == AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED || !CallWatch.live.value || !on()) return
        // Keyboards, toasts and call bubbles report windows too, so the app really in front is read, not the event's.
        val pkg = front(service) ?: return
        val d = CallWatch.onFront(service, pkg, PauseRules.isMoneyApp(pkg, Prefs.sensitiveApps, service.packageName))
        if (d is PauseDecision.Show) show(service, pkg, d)
    }

    fun front(service: AccessibilityService): String? = runCatching { service.rootInActiveWindow?.packageName?.toString() }.getOrNull()

    private fun show(service: AccessibilityService, pkg: String, d: PauseDecision.Show) {
        val tags = listOf("bank-pause") + if (d.number.isBlank()) emptyList() else listOf("phone:" + d.number.filter { it.isDigit() })
        if (d.alert) EventLog.add(EventKind.CALL, if (d.strong) Severity.HIGH else Severity.MEDIUM, "Bank app opened during a risky call",
            d.signs.joinToString("\n"), d.number, if (d.strong) 0.9f else 0.5f, tags)
        else EventLog.add(EventKind.CALL, Severity.INFO, "ShieldLark paused before a bank app", "You were on a call with a number that is not in your contacts.", d.number, 0f, tags)
        val i = BankPauseActivity.intent(service, pkg, d)
        BankPauseActivity.shown = false
        runCatching { service.startActivity(i) }
        // Android can refuse a screen started from the background. Then the same words arrive as a notification.
        main.postDelayed({
            if (!BankPauseActivity.shown) Notifier.alert(service, PauseRules.title(d.alert, d.strong), PauseRules.caller(d.number, d.hidden) + ". " + PauseRules.ADVICE,
                if (d.alert) Severity.HIGH else Severity.MEDIUM, route = Guardian.ROUTE)
        }, SHOWN_WITHIN_MS)
    }

    enum class Missing { NONE, SWITCHED_OFF, PLAN, ADVANCED_PROTECTION, SCREEN_ACCESS, PHONE, CALL_LOG, CONTACTS }

    /** What keeps Bank pause from working right now, most basic first. */
    fun missing(ctx: Context): Missing = when {
        !GuardianPrefs.bankPause -> Missing.SWITCHED_OFF
        !runCatching(allowed).getOrDefault(false) -> Missing.PLAN
        PhoneReader.screenAccess(ctx) != true -> if (AdvancedProtection.blocksAccessibility(ctx)) Missing.ADVANCED_PROTECTION else Missing.SCREEN_ACCESS
        !PhoneReader.has(ctx, Manifest.permission.READ_PHONE_STATE) -> Missing.PHONE
        !PhoneReader.has(ctx, Manifest.permission.READ_CALL_LOG) -> Missing.CALL_LOG
        !PhoneReader.has(ctx, Manifest.permission.READ_CONTACTS) -> Missing.CONTACTS
        else -> Missing.NONE
    }
    fun missingText(m: Missing): String = when (m) {
        Missing.NONE -> "Ready: steps in once per call"
        Missing.SWITCHED_OFF -> "Switched off"
        Missing.PLAN -> "Not in your plan"
        Missing.ADVANCED_PROTECTION -> "Android's Advanced Protection does not allow it"
        Missing.SCREEN_ACCESS -> "Not working: ShieldLark is off in Android's Accessibility settings"
        Missing.PHONE -> "Not working: ShieldLark needs the Phone permission to know when you're on a call"
        Missing.CALL_LOG -> "Not working: ShieldLark needs the Call logs permission to see who is calling"
        Missing.CONTACTS -> "Not working: ShieldLark needs the Contacts permission to know who you know"
    }
}
