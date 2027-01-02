package app.vigil.security.guardian

import android.Manifest
import android.app.role.RoleManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import app.vigil.security.core.A11y
import app.vigil.security.driving.DriveMonitorService
import app.vigil.security.radar.CellGuard
import app.vigil.security.radar.CellGuardService
import app.vigil.security.radar.TrackerWatchService
import app.vigil.security.screening.VigilNotificationListener
import app.vigil.security.parental.ParentalPinDialog
import app.vigil.security.parental.ParentalWatch
import app.vigil.security.parental.SettingsGuard
import app.vigil.security.ui.MainActivity
import app.vigil.security.ui.theme.VigilTheme
import app.vigil.security.vpnguard.GuardState
import app.vigil.security.vpnguard.LocalVpnService

/** The one-tap fix: asks Android for exactly the thing that is missing, or starts the guard again, then closes. Has no screen of its own. */
class FixActivity : ComponentActivity() {
    companion object {
        private const val KEY = "protection"
        fun intent(ctx: Context, p: Protection): Intent =
            Intent(ctx, FixActivity::class.java).putExtra(KEY, p.key).setAction("fix.${p.key}").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }

    private var protection: Protection? = null
    private val ask = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        when (protection) {
            // Android answers at once, without a dialog, after a person has said no before. Then only the settings page helps.
            Protection.CALLS -> if (r.resultCode != RESULT_OK) open(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS))
            Protection.NETWORK -> if (r.resultCode == RESULT_OK) startNetwork()
            else -> Unit
        }
        done()
    }
    private val permissions = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { got ->
        val p = protection
        if (got.isNotEmpty() && got.values.all { it }) p?.let { startGuard(it) }
        else if (got.keys.any { !got.getValue(it) && !shouldShowRequestPermissionRationale(it) })
            return@registerForActivityResult vigilPage { open(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))) }
        done()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val p = Protection.of(intent.getStringExtra(KEY)) ?: return finish()
        protection = p
        if (savedInstanceState != null) return   // an answer is on its way
        when (p) {
            Protection.CALLS -> {
                val i = runCatching { getSystemService(RoleManager::class.java).createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING) }.getOrNull()
                if (i == null || runCatching { ask.launch(i) }.isFailure) { open(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)); done() }
            }
            Protection.TEXTS -> permissions.launch(if (app.vigil.security.edition.Edition.FULL) arrayOf(Manifest.permission.RECEIVE_SMS, Manifest.permission.READ_SMS) else arrayOf(Manifest.permission.RECEIVE_SMS))
            Protection.CHATS -> vigilPage {
                val page = if (Build.VERSION.SDK_INT >= 30) Intent(Settings.ACTION_NOTIFICATION_LISTENER_DETAIL_SETTINGS).putExtra(
                    Settings.EXTRA_NOTIFICATION_LISTENER_COMPONENT_NAME, ComponentName(this, VigilNotificationListener::class.java).flattenToString()) else null
                if (page == null || !open(page)) open(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            }
            Protection.SCREEN -> vigilPage { A11y.open(this) }
            Protection.ALERTS -> vigilPage { open(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName)) }
            Protection.DOWNLOADS -> vigilPage {
                if (Build.VERSION.SDK_INT < 30 || !open(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:$packageName"))))
                    open(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
            }
            Protection.NETWORK -> if (LocalVpnService.status.value.state.let { it == GuardState.PRIVATE_DNS || it == GuardState.LOCKDOWN }) {
                // An Android setting is in the way. Vigil's own page says which one and opens it.
                open(Intent(this, MainActivity::class.java).putExtra("route", "vpn").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)); done()
            } else {
                // The person asked for it, so taking the VPN slot back from another app is what they want here.
                val i = runCatching { VpnService.prepare(this) }.getOrNull()
                if (i == null) { startNetwork(); done() } else if (runCatching { ask.launch(i) }.isFailure) done()
            }
            Protection.CELL, Protection.TRACKERS, Protection.DRIVES -> {
                val need = needs(p).filter { !PhoneReader.has(this, it) }
                if (need.isEmpty()) { startGuard(p); done() } else permissions.launch(need.toTypedArray())
            }
        }
    }

    private fun needs(p: Protection): List<String> = buildList {
        add(Manifest.permission.ACCESS_FINE_LOCATION); add(Manifest.permission.ACCESS_COARSE_LOCATION)
        if (p == Protection.CELL) add(Manifest.permission.READ_PHONE_STATE)
        if (p == Protection.TRACKERS && Build.VERSION.SDK_INT >= 31) { add(Manifest.permission.BLUETOOTH_SCAN); add(Manifest.permission.BLUETOOTH_CONNECT) }
    }

    private fun startGuard(p: Protection) {
        runCatching {
            when (p) {
                Protection.CELL -> if (CellGuard.hasPermissions(this)) CellGuardService.start(this)
                Protection.TRACKERS -> if (PhoneReader.trackerPermissions(this)) TrackerWatchService.start(this)
                Protection.DRIVES -> DriveMonitorService.start(this)
                else -> Unit
            }
        }
    }

    // A guard that is paused is already "wanted", so a plain start would do nothing: ask it to try again now.
    private fun startNetwork() { runCatching { ContextCompat.startForegroundService(this, Intent(this, LocalVpnService::class.java).setAction(LocalVpnService.ACTION_CHECK)) } }

    /**
     * Opens one of Vigil's own pages in Android settings, then closes. With parental controls on, Vigil closes those pages
     * itself and tells the parent, so the parental PIN is asked first.
     */
    private fun vigilPage(go: () -> Unit) {
        if (!ParentalWatch.guardSettings || SettingsGuard.openMsLeft() > 0) { go(); return done() }
        setContent {
            VigilTheme {
                ParentalPinDialog("open ShieldLark's Android settings", onOk = { SettingsGuard.allowForAWhile(); go(); done() }, onCancel = { done() },
                    onForgot = { open(Intent(this, MainActivity::class.java).putExtra("route", "parental").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)) })
            }
        }
    }

    private fun open(i: Intent): Boolean = runCatching { startActivity(i); true }.getOrDefault(false)
    private fun done() { Guardian.checkSoon(this); finish() }
}
