package app.vigil.security.agent

import android.accessibilityservice.AccessibilityService
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.content.res.Resources
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraManager
import android.location.LocationManager
import android.media.AudioManager
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import android.view.accessibility.AccessibilityNodeInfo
import kotlinx.coroutines.delay

/**
 * Switches and levels. Android's own API where an app may use it; otherwise the quick settings tile or the settings
 * switch is pressed like the owner would. Success is only reported after the phone itself shows the new state.
 */
internal class DriverSettings(
    private val service: AccessibilityService,
    private val going: () -> Boolean,
    private val swipe: suspend (left: Boolean) -> Boolean,
) {
    private val ctx: Context get() = service
    private val systemUi = "com.android.systemui"

    /** What the phone says now. Null = Android gives apps no way to read it (hotspot), or reading failed. */
    fun state(setting: String): Boolean? = runCatching {
        val cr = ctx.contentResolver
        when (setting) {
            "wifi" -> ctx.getSystemService(WifiManager::class.java).isWifiEnabled
            "bluetooth" -> ctx.getSystemService(BluetoothManager::class.java).adapter?.isEnabled
            "mobile_data" -> {
                val t = ctx.getSystemService(TelephonyManager::class.java)
                val sub = SubscriptionManager.getDefaultDataSubscriptionId()
                (if (sub != SubscriptionManager.INVALID_SUBSCRIPTION_ID) t.createForSubscriptionId(sub) else t).isDataEnabled
            }
            "airplane" -> Settings.Global.getInt(cr, Settings.Global.AIRPLANE_MODE_ON, 0) == 1
            "location" -> ctx.getSystemService(LocationManager::class.java).isLocationEnabled
            "dnd" -> ctx.getSystemService(android.app.NotificationManager::class.java).currentInterruptionFilter.let {
                if (it == android.app.NotificationManager.INTERRUPTION_FILTER_UNKNOWN) null else it != android.app.NotificationManager.INTERRUPTION_FILTER_ALL
            }
            "auto_rotate" -> Settings.System.getInt(cr, Settings.System.ACCELEROMETER_ROTATION, 0) == 1
            "dark_mode" -> (Resources.getSystem().configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
            "battery_saver" -> ctx.getSystemService(PowerManager::class.java).isPowerSaveMode
            else -> null
        }
    }.getOrNull()

    suspend fun toggle(setting: String, on: Boolean): StepResult {
        if (setting !in ControlLabels.SETTINGS) return StepResult(false, "ShieldLark has no switch called $setting.")
        val name = ControlLabels.SETTINGS.getValue(setting).first()
        val word = if (on) "on" else "off"
        if (setting == "flashlight") return torch(on)
        if (state(setting) == on) return StepResult(true, "$name is already $word.")
        if (setting == "auto_rotate" && Settings.System.canWrite(ctx)) {
            runCatching { Settings.System.putInt(ctx.contentResolver, Settings.System.ACCELEROMETER_ROTATION, if (on) 1 else 0) }
            if (confirmed(setting, on)) return StepResult(true, "$name is now $word.")
        }
        val tile = try { fromQuickSettings(setting, on) } finally { closePanel() }
        if (tile != null) return tile
        if (!going()) return StepResult(false, ControlSession.STOPPED)
        return fromSettingsPage(setting, on)
    }

    private suspend fun confirmed(setting: String, on: Boolean): Boolean {
        repeat(12) { if (state(setting) == on) return true; delay(300) }
        return false
    }

    /** Null = no tile or switch for it here, so the settings page is tried next. */
    private suspend fun fromQuickSettings(setting: String, on: Boolean): StepResult? {
        val name = ControlLabels.SETTINGS.getValue(setting).first()
        val word = if (on) "on" else "off"
        if (!service.performGlobalAction(AccessibilityService.GLOBAL_ACTION_QUICK_SETTINGS)) return null
        delay(900)
        var via: AccessibilityNodeInfo? = null
        for (page in 0 until 4) {
            if (!going()) return StepResult(false, ControlSession.STOPPED)
            val s = DriverScreen.windowsOf(service, systemUi)
            val named = DriverScreen.named(s.screen.nodes)
            val hit = named.firstOrNull { ControlLabels.names(setting, it.label) && (it.clickable || clickableUp(s, it.id) != null) }
            if (hit != null) {
                val node = s.live[hit.id]
                val shows = tileState(node, hit)
                if (state(setting) == null && shows == on) return StepResult(true, "$name is already $word.")
                if (state(setting) == null && shows == null) return StepResult(false, "ShieldLark cannot tell whether $name is on, so it did not touch it.")
                if (!click(clickableUp(s, hit.id) ?: node)) return null
                delay(900)
                // Some tiles open a small window with the real switch instead of switching.
                if (state(setting) != on) pressSwitch(DriverScreen.windowsOf(service, systemUi), setting, on)
                if (state(setting) != null) return if (confirmed(setting, on)) StepResult(true, "$name is now $word.") else null
                val again = DriverScreen.windowsOf(service, systemUi)
                val after = DriverScreen.named(again.screen.nodes).firstOrNull { ControlLabels.names(setting, it.label) }
                val now = after?.let { tileState(again.live[it.id], it) }
                return if (now == on) StepResult(true, "$name is now $word.")
                else StepResult(false, "ShieldLark pressed $name but the phone does not show it is $word. Please check.")
            }
            if (via == null) via = named.firstOrNull { ControlLabels.viaTile(setting, it.label) }?.let { clickableUp(s, it.id) }
            if (via != null) break
            if (!swipe(true)) break
            delay(500)
        }
        val opener = via ?: return null
        if (!click(opener)) return null
        delay(1200)
        pressSwitch(DriverScreen.windowsOf(service, systemUi), setting, on)
        return if (state(setting) != null && confirmed(setting, on)) StepResult(true, "$name is now $word.") else null
    }

    private fun tileState(node: AccessibilityNodeInfo, n: UiNode): Boolean? =
        ControlLabels.spokenState(if (Build.VERSION.SDK_INT >= 30) node.stateDescription?.toString() else null, node.contentDescription?.toString(), n.label) ?: n.checked

    private fun pressSwitch(s: Snapshot, setting: String, on: Boolean): Boolean {
        val sw = ControlLabels.switchFor(DriverScreen.named(s.screen.nodes), setting) ?: return false
        if (sw.checked == on) return false
        return click(clickableUp(s, sw.id) ?: s.live[sw.id])
    }

    private suspend fun closePanel() {
        if (Build.VERSION.SDK_INT >= 31) service.performGlobalAction(AccessibilityService.GLOBAL_ACTION_DISMISS_NOTIFICATION_SHADE)
        else service.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK)
        delay(400)
    }

    private suspend fun fromSettingsPage(setting: String, on: Boolean): StepResult {
        val name = ControlLabels.SETTINGS.getValue(setting).first()
        val word = if (on) "on" else "off"
        val action = when (setting) {
            "wifi" -> Settings.Panel.ACTION_WIFI
            "mobile_data" -> Settings.Panel.ACTION_INTERNET_CONNECTIVITY
            "bluetooth" -> Settings.ACTION_BLUETOOTH_SETTINGS
            "airplane" -> Settings.ACTION_AIRPLANE_MODE_SETTINGS
            "location" -> Settings.ACTION_LOCATION_SOURCE_SETTINGS
            "battery_saver" -> Settings.ACTION_BATTERY_SAVER_SETTINGS
            "dark_mode", "auto_rotate" -> Settings.ACTION_DISPLAY_SETTINGS
            "hotspot" -> "android.settings.TETHER_SETTINGS"
            "dnd" -> "android.settings.ZEN_MODE_SETTINGS"
            else -> return StepResult(false, "ShieldLark could not switch $name $word on this phone.")
        }
        if (runCatching { ctx.startActivity(Intent(action).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }.isFailure)
            return StepResult(false, "ShieldLark could not switch $name $word on this phone.")
        delay(1500)
        var shown = false
        if (going()) {
            val s = DriverScreen.read(service)
            if (s != null && SensitiveRules.why(s.screen, service.packageName) == null) {
                val sw = ControlLabels.switchFor(DriverScreen.named(s.screen.nodes), setting)
                if (sw != null && sw.checked != on) { click(clickableUp(s, sw.id) ?: s.live[sw.id]); delay(900) }
                shown = DriverScreen.read(service)?.let { a -> ControlLabels.switchFor(DriverScreen.named(a.screen.nodes), setting)?.checked == on } == true
            }
        }
        val good = if (state(setting) != null) confirmed(setting, on) else shown
        return if (good) {
            service.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK)
            StepResult(true, "$name is now $word.")
        } else StepResult(false, "ShieldLark could not switch $name $word. The settings page is open so you can do it.")
    }

    private fun clickableUp(s: Snapshot, id: Int): AccessibilityNodeInfo? {
        var i = id; var d = 0
        while (i >= 0 && d++ < 6) { if (s.screen.nodes[i].clickable) return s.live[i]; i = s.screen.nodes[i].parent }
        return null
    }

    private fun click(n: AccessibilityNodeInfo) = going() && n.performAction(AccessibilityNodeInfo.ACTION_CLICK)

    private suspend fun torch(on: Boolean): StepResult {
        val word = if (on) "on" else "off"
        val cameras = ctx.getSystemService(CameraManager::class.java)
        val id = runCatching { cameras.cameraIdList.firstOrNull { cameras.getCameraCharacteristics(it).get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true } }.getOrNull()
            ?: return StepResult(false, "This phone has no flashlight ShieldLark can use.")
        var seen: Boolean? = null
        val watch = object : CameraManager.TorchCallback() {
            override fun onTorchModeChanged(cameraId: String, enabled: Boolean) { if (cameraId == id) seen = enabled }
        }
        cameras.registerTorchCallback(watch, Handler(Looper.getMainLooper()))
        try {
            if (runCatching { cameras.setTorchMode(id, on) }.isFailure) return StepResult(false, "The camera is busy, so the flashlight did not change.")
            repeat(10) { if (seen == on) return StepResult(true, "flashlight is now $word."); delay(200) }
            return StepResult(false, "ShieldLark asked for the flashlight to be $word but the phone did not confirm it.")
        } finally { cameras.unregisterTorchCallback(watch) }
    }

    suspend fun level(kind: String, percent: Int): StepResult {
        val p = percent.coerceIn(0, 100)
        return when (kind) {
            "media" -> volume(AudioManager.STREAM_MUSIC, "Media volume", p)
            "ring" -> volume(AudioManager.STREAM_RING, "Ring volume", p)
            "brightness" -> brightness(p)
            else -> StepResult(false, "ShieldLark has no level called $kind.")
        }
    }

    private fun volume(stream: Int, name: String, p: Int): StepResult {
        val audio = ctx.getSystemService(AudioManager::class.java)
        val max = audio.getStreamMaxVolume(stream)
        val want = ControlLabels.level(p, audio.getStreamMinVolume(stream), max)
        val set = runCatching { audio.setStreamVolume(stream, want, AudioManager.FLAG_SHOW_UI) }
        val now = audio.getStreamVolume(stream)
        return if (set.isSuccess && now == want) StepResult(true, "$name is now at step $now of $max.")
        else StepResult(false, "Android did not let ShieldLark set $name. Do Not Disturb or silent mode may be holding it.")
    }

    private suspend fun brightness(p: Int): StepResult {
        val cr = ctx.contentResolver
        if (Settings.System.canWrite(ctx)) {
            val want = ControlLabels.level(p, 1, 255)
            runCatching {
                Settings.System.putInt(cr, Settings.System.SCREEN_BRIGHTNESS_MODE, Settings.System.SCREEN_BRIGHTNESS_MODE_MANUAL)
                Settings.System.putInt(cr, Settings.System.SCREEN_BRIGHTNESS, want)
            }
            if (runCatching { Settings.System.getInt(cr, Settings.System.SCREEN_BRIGHTNESS) }.getOrNull() == want)
                return StepResult(true, "Brightness is set to about $p percent.")
        }
        try {
            if (!service.performGlobalAction(AccessibilityService.GLOBAL_ACTION_QUICK_SETTINGS)) return StepResult(false, "ShieldLark could not set the brightness on this phone.")
            delay(900)
            val s = DriverScreen.windowsOf(service, systemUi)
            val sliders = s.live.indices.filter { s.live[it].rangeInfo != null }
            val i = sliders.firstOrNull { ControlLabels.norm(s.screen.nodes[it].label).let { l -> "bright" in l || "brillo" in l } || "bright" in s.screen.nodes[it].viewId }
                ?: sliders.singleOrNull() ?: return StepResult(false, "ShieldLark could not find the brightness slider.")
            val node = s.live[i]
            val r = node.rangeInfo
            val want = r.min + (r.max - r.min) * p / 100f
            if (!going()) return StepResult(false, ControlSession.STOPPED)
            node.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SET_PROGRESS.id,
                Bundle().apply { putFloat(AccessibilityNodeInfo.ACTION_ARGUMENT_PROGRESS_VALUE, want) })
            delay(600)
            val now = if (node.refresh()) node.rangeInfo?.current else null
            return if (now != null && Math.abs(now - want) <= (r.max - r.min) * 0.04f) StepResult(true, "Brightness is set to about $p percent.")
            else StepResult(false, "The brightness slider did not move where ShieldLark asked. Please check.")
        } finally { closePanel() }
    }
}
