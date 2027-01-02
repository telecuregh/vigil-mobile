package app.vigil.security.core

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit

/** Simple settings store. Nothing here is secret; secrets live in the Vault (encrypted) or Android Keystore. */
object Prefs {
    private lateinit var sp: SharedPreferences
    fun init(ctx: Context) { NewMessages.init(ctx); sp = ctx.getSharedPreferences("vigil_prefs", Context.MODE_PRIVATE); trustedAppsFlow.value = trustedApps }

    /** "system" (follow the phone), "light" or "dark". */
    var themeMode: String get() = sp.getString("theme_mode", "system") ?: "system"; set(v) = sp.edit { putString("theme_mode", v) }
    var onboarded: Boolean get() = sp.getBoolean("onboarded", false); set(v) = sp.edit { putBoolean("onboarded", v) }
    var callerIdOnline: Boolean get() = sp.getBoolean("callerid_online_consent_v2", false); set(v) = sp.edit { putBoolean("callerid_online_consent_v2", v) }
    /** Caregiver mode: this person agrees to share scam alerts (never message content) with their family. */
    var caregiverShare: Boolean get() = sp.getBoolean("caregiver_share", false); set(v) = sp.edit { putBoolean("caregiver_share", v) }
    var caregiverLastAlertTs: Long get() = sp.getLong("caregiver_last_ts", 0L); set(v) = sp.edit { putLong("caregiver_last_ts", v) }
    /** Only drives that started after this explicit choice are eligible. Off by default. */
    var shareDrivesSince: Long get() = sp.getLong("drive_share_since", 0L); set(v) = sp.edit { putLong("drive_share_since", v) }
    var driveDetection: Boolean get() = sp.getBoolean("drive_detection", false); set(v) = sp.edit { putBoolean("drive_detection", v) }
    var trackerWatch: Boolean get() = sp.getBoolean("tracker_watch", false); set(v) = sp.edit { putBoolean("tracker_watch", v) }
    var cellGuard: Boolean get() = sp.getBoolean("cell_guard", false); set(v) = sp.edit { putBoolean("cell_guard", v) }
    /** Last answer from Vigil's server: is Vigil VPN offered (an admin can switch it off)? */
    var vigilVpnOffered: Boolean get() = sp.getBoolean("vigil_vpn_offered", true); set(v) = sp.edit { putBoolean("vigil_vpn_offered", v) }
    var lastSpyFindings: String get() = sp.getString("last_spy_findings", "") ?: ""; set(v) = sp.edit { putString("last_spy_findings", v) }
    var callScreening: Boolean get() = sp.getBoolean("call_screening", true); set(v) = sp.edit { putBoolean("call_screening", v) }
    var smsScreening: Boolean get() = sp.getBoolean("sms_screening", true); set(v) { if (v && !smsScreening) NewMessages.smsEnabled(); sp.edit { putBoolean("sms_screening", v) } }
    var notifScreening: Boolean get() = sp.getBoolean("notif_screening", true); set(v) = sp.edit { putBoolean("notif_screening", v) }
    var autoRejectHighRisk: Boolean get() = sp.getBoolean("auto_reject", false); set(v) = sp.edit { putBoolean("auto_reject", v) }
    var overlayGuard: Boolean get() = sp.getBoolean("overlay_guard", true); set(v) = sp.edit { putBoolean("overlay_guard", v) }
    /** Applies only to additional provider attachment requests during mailbox screening. */
    var mailAttachmentDownloads: Boolean
        get() = ::sp.isInitialized && sp.getBoolean("mail_attachment_downloads", false)
        set(value) = sp.edit { putBoolean("mail_attachment_downloads", value) }

    /** Reads the email the user has open in a mail app (on screen, on the phone) and checks it for scams. No login needed. */
    /** Remember the emails of connected mailboxes on this phone, sealed, so Vigil can answer from all of them. */
    var mailMemory: Boolean get() = sp.getBoolean("mail_memory", true); set(v) = sp.edit { putBoolean("mail_memory", v) }
    /** Registration and public reports for unfamiliar domains. */
    var senderLookup: Boolean
        get() = sp.getBoolean("sender_lookup", app.vigil.security.edition.Edition.FULL)
        set(v) {
            sp.edit { putBoolean("sender_lookup", v) }
            if (!v) app.vigil.security.ml.SiteFacts.clear()
        }
    var emailScreenScan: Boolean get() = sp.getBoolean("email_screen_scan", true); set(v) = sp.edit { putBoolean("email_screen_scan", v) }
    var linkScanOnScreen: Boolean get() = sp.getBoolean("link_scan_screen", true); set(v) = sp.edit { putBoolean("link_scan_screen", v) }
    var watchOtherApps: Boolean get() = sp.getBoolean("watch_other_apps", false); set(v) = sp.edit { putBoolean("watch_other_apps", v) }
    var screenMessageScan: Boolean get() = sp.getBoolean("screen_message_scan", true); set(v) = sp.edit { putBoolean("screen_message_scan", v) }
    var honeypotEnabled: Boolean get() = sp.getBoolean("honeypot", true); set(v) = sp.edit { putBoolean("honeypot", v) }
    var updateChannelUrl: String get() = sp.getString("update_url", "") ?: ""; set(v) = sp.edit { putString("update_url", v) }
    var updateAutoDownload: Boolean get() = sp.getBoolean("update_auto_dl", true); set(v) = sp.edit { putBoolean("update_auto_dl", v) }
    var updateWifiOnly: Boolean get() = sp.getBoolean("update_wifi", true); set(v) = sp.edit { putBoolean("update_wifi", v) }
    var pendingUpdateVersion: Int get() = sp.getInt("pending_update_vc", 0); set(v) = sp.edit { putInt("pending_update_vc", v) }
    /** versionCode whose update card on Home the person put off ("Later"); the Updates screen still shows it. */
    var dismissedUpdateVersion: Int get() = sp.getInt("dismissed_update_vc", 0); set(v) = sp.edit { putInt("dismissed_update_vc", v) }
    /** The user tapped "Got it" on the rooted/instrumented-device warning (shown again only if it recurs after a reset). */
    var dismissedDeviceRisk: Boolean get() = sp.getBoolean("dismissed_device_risk", false); set(v) = sp.edit { putBoolean("dismissed_device_risk", v) }
    var pendingUpdatePath: String get() = sp.getString("pending_update_path", "") ?: ""; set(v) = sp.edit { putString("pending_update_path", v) }
    var pendingUpdateNotes: String get() = sp.getString("pending_update_notes", "") ?: ""; set(v) = sp.edit { putString("pending_update_notes", v) }
    var pendingDownloadId: Long get() = sp.getLong("pending_dl_id", -1); set(v) = sp.edit { putLong("pending_dl_id", v) }
    var lastUpdateCheck: Long get() = sp.getLong("last_update_check", 0); set(v) = sp.edit { putLong("last_update_check", v) }
    var sensitiveApps: Set<String>
        get() = sp.getStringSet("sensitive_apps", null) ?: DEFAULT_SENSITIVE
        set(v) = sp.edit { putStringSet("sensitive_apps", v) }
    var onlineLinkCheck: Boolean get() = sp.getBoolean("online_link_check", true); set(v) = sp.edit { putBoolean("online_link_check", v) }
    var trustedSites: Set<String>
        get() = sp.getStringSet("trusted_sites", null) ?: emptySet()
        set(v) = sp.edit { putStringSet("trusted_sites", HashSet(v)) }
    var ownNumber: String get() = sp.getString("own_number", "") ?: ""; set(v) = sp.edit { putString("own_number", v) }
    var licenseKey: String get() = sp.getString("license_key", "") ?: ""; set(v) = sp.edit { putString("license_key", v) }
    var orgUrl: String get() = sp.getString("org_url", "") ?: ""; set(v) = sp.edit { putString("org_url", v) }
    var orgToken: String get() = sp.getString("org_token", "") ?: ""; set(v) = sp.edit { putString("org_token", v) }
    var orgName: String get() = sp.getString("org_name", "") ?: ""; set(v) = sp.edit { putString("org_name", v) }
    var orgDeviceId: String get() = sp.getString("org_device", "") ?: ""; set(v) = sp.edit { putString("org_device", v) }
    var orgLastSync: Long get() = sp.getLong("org_sync", 0); set(v) = sp.edit { putLong("org_sync", v) }
    var orgPolicyJson: String get() = sp.getString("org_policy", "") ?: ""; set(v) = sp.edit { putString("org_policy", v) }
    var vaultBiometric: Boolean get() = sp.getBoolean("vault_bio", false); set(v) = sp.edit { putBoolean("vault_bio", v) }
    var vaultAutoLockSec: Int get() = sp.getInt("vault_autolock", 120); set(v) = sp.edit { putInt("vault_autolock", v) }
    /** Reminders before a document or card in the vault expires. */
    var expiryReminders: Boolean get() = sp.getBoolean("vault_expiry_reminders", true); set(v) = sp.edit { putBoolean("vault_expiry_reminders", v) }

    // Per-app biometric lock (task #1)
    /** Apps the user reviewed and trusts: no longer flagged for their permissions (known stalkerware is always flagged). */
    var trustedApps: Set<String> get() = sp.getStringSet("trusted_apps", null) ?: emptySet(); set(v) { sp.edit { putStringSet("trusted_apps", v) }; trustedAppsFlow.value = v }
    /** Apps the person said they know ("I know this app"), so every screen can hide them the moment they're trusted. */
    val trustedAppsFlow = kotlinx.coroutines.flow.MutableStateFlow<Set<String>>(emptySet())
    var lockedApps: Set<String> get() = sp.getStringSet("locked_apps", null) ?: emptySet(); set(v) = sp.edit { putStringSet("locked_apps", v) }
    var appLockTimeoutSec: Int get() = sp.getInt("app_lock_timeout", 0); set(v) = sp.edit { putInt("app_lock_timeout", v) }

    // Ransomware behavior detection (task #5)
    var ransomwareGuardEnabled: Boolean get() = sp.getBoolean("ransomware_guard", true); set(v) = sp.edit { putBoolean("ransomware_guard", v) }

    // SOS emergency button (task #18)
    var sosContacts: Set<String> get() = sp.getStringSet("sos_contacts", null) ?: emptySet(); set(v) = sp.edit { putStringSet("sos_contacts", v) }
    var sosMessage: String get() = sp.getString("sos_message", "This is an emergency. I need help — see my location below.") ?: ""; set(v) = sp.edit { putString("sos_message", v) }
    var sosShareLocation: Boolean get() = sp.getBoolean("sos_share_location", true); set(v) = sp.edit { putBoolean("sos_share_location", v) }

    // Battery optimization (task #19): Turbo/Balanced/Max power profile

    // Simple/expert mode (task #21)
    var expertMode: Boolean get() = sp.getBoolean("expert_mode", false); set(v) = sp.edit { putBoolean("expert_mode", v) }

    // Behavioral authentication
    var behavioralEnabled: Boolean get() = sp.getBoolean("behavioral_enabled", false); set(v) = sp.edit { putBoolean("behavioral_enabled", v) }

    // Local VPN anomaly detector (task #13)
    var vpnGuardEnabled: Boolean get() = sp.getBoolean("vpn_guard", false); set(v) = sp.edit { putBoolean("vpn_guard", v) }

    // Autofill (task #23)
    var autofillEnabled: Boolean get() = sp.getBoolean("autofill_enabled", true); set(v) = sp.edit { putBoolean("autofill_enabled", v) }

    // Screen time / parental controls (task #17): per-package daily limit in minutes

    // Family location sharing (task #16): explicit, user-controlled opt-in — separate from anti-theft
    /** The name family members see for this person on the map (instead of a phone number or model). */
    /** Ask Vigil may use Vigil's cloud AI when the on-device AI isn't installed or can't answer. */
    var assistantCloud: Boolean get() = false; set(v) = sp.edit { putBoolean("assistant_cloud", false) }
    /** Vigil's AI reads messages its rules didn't flag (on the phone when the on-device AI is installed). */
    var aiScamCheck: Boolean get() = sp.getBoolean("ai_scam_check", true); set(v) = sp.edit { putBoolean("ai_scam_check", v) }
    /** The AI check may use Vigil's cloud AI when the on-device AI isn't installed (emails, numbers and link paths removed first). */
    /** The on-phone AI reads every message from people who are not contacts, not only the ones with risky words. */
    var aiReadsAll: Boolean get() = sp.getBoolean("ai_reads_all", true); set(v) = sp.edit { putBoolean("ai_reads_all", v) }
    /** The on-phone AI reads web pages on sites Vigil does not know, in the person's own browser. */
    var aiReadsPages: Boolean get() = sp.getBoolean("ai_reads_pages", true); set(v) = sp.edit { putBoolean("ai_reads_pages", v) }
    /** The live AI card on scan screens (ai/live): Smart or Max says in plain words what a scan or the camera shows. */
    var aiWatchesScans: Boolean get() = sp.getBoolean("ai_watches_scans", true); set(v) = sp.edit { putBoolean("ai_watches_scans", v) }
    var aiScamCloud: Boolean get() = false; set(v) = sp.edit { putBoolean("ai_scam_cloud", false) }
    var familyDisplayName: String get() = sp.getString("family_display_name", "") ?: ""; set(v) = sp.edit { putString("family_display_name", v) }
    var familyLocationSharing: Boolean get() = sp.getBoolean("family_location", false); set(v) = sp.edit { putBoolean("family_location", v); if (!v) remove("drive_share_since") }

    // Deep-link enrollment pre-fill: cleared immediately after OrganizationScreen reads them
    var pendingEnrollCode: String get() = sp.getString("pending_enroll_code", "") ?: ""; set(v) = sp.edit { putString("pending_enroll_code", v) }
    var pendingEnrollUrl: String get() = sp.getString("pending_enroll_url", "") ?: ""; set(v) = sp.edit { putString("pending_enroll_url", v) }
    var pendingFamilyToken: String get() = sp.getString("pending_family_token", "") ?: ""; set(v) = sp.edit { putString("pending_family_token", v) }

    // === v2.0 Feature preferences ===

    // VPN (Feature #3)

    // Identity Protection (Feature #2)

    // Parental Controls (Feature #4)

    // Family SOS (Feature #1 enhancement)
    /** Speed and distance units: false = miles / mph (US default), true = kilometers / km/h. */
    /** Check new downloads/documents automatically (needs All files access). */
    var fileWatch: Boolean get() = sp.getBoolean("file_watch", true); set(v) = sp.edit { putBoolean("file_watch", v) }
    var lastInstallPing: Long get() = sp.getLong("last_install_ping", 0L); set(v) = sp.edit { putLong("last_install_ping", v) }
    /** This phone's "Request access" status from the console: "", pending, granted, declined, revoked or expired. */
    var accessStatus: String get() = sp.getString("access_status", "") ?: ""; set(v) = sp.edit { putString("access_status", v) }
    var unitsMetric: Boolean get() = sp.getBoolean("units_metric", false); set(v) = sp.edit { putBoolean("units_metric", v) }

    // Receipt Verifier
    var receiptAutoScan: Boolean get() = sp.getBoolean("receipt_auto_scan", true); set(v) = sp.edit { putBoolean("receipt_auto_scan", v) }

    // Scam Intelligence

    val DEFAULT_SENSITIVE = setOf(
        "com.chase.sig.android", "com.wf.wellsfargomobile", "com.infonow.bofa", "com.citi.citimobile", "com.paypal.android.p2pmobile",
        "com.squareup.cash", "com.venmo", "com.coinbase.android", "com.binance.dev", "io.metamask", "com.revolut.revolut",
        "com.transferwise.android", "com.monzo.android", "com.barclays.android.barclaysmobilebanking", "com.hsbc.hsbcuk",
        "com.google.android.apps.walletnfcrel", "com.google.android.apps.authenticator2", "com.authy.authy", "com.microsoft.authenticator",
        "com.lastpass.lpandroid", "com.bitwarden.mobile", "com.agilebits.onepassword", "com.x8bit.bitwarden", "com.okta.android.auth",
        "com.safaricom.mpesa.lifestyle", "com.globe.gcash.android", "net.one97.paytm", "com.phonepe.app", "com.mtn.momo", "br.com.nubank",
        "com.ing.mobile", "com.bbva.bbvacontigo", "au.com.cba.android.netbank", "com.anz.android.gomoney", "com.td", "com.rbc.mobile.android"
    )
}
