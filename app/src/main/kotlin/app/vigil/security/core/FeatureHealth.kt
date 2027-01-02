package app.vigil.security.core

import android.Manifest
import android.app.role.RoleManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import app.vigil.security.edition.Edition
import app.vigil.security.license.Licensing
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.vpnguard.VigilVpnService
import app.vigil.security.vpnguard.VpnState

/**
 * Live health of every Protection Hub feature / sub-feature.
 * Status is derived from real permissions, roles, prefs, and service state — never assumed green.
 */
object FeatureHealth {

    enum class State {
        AVAILABLE,        // On-demand tool
        ACTIVE,           // Fully working
        MONITORING,       // On but limited (e.g. no network)
        WARNING,          // Preference on but permission/role missing
        BLOCKED,          // Policy or circuit breaker
        UNAVAILABLE,      // Feature code missing or OS cannot support
        REQUIRES_PERMISSION,
        REQUIRES_LICENSE,
        OFF,              // User disabled
        NOT_VERIFIED      // Cannot confirm on this device without further checks
    }

    data class Item(
        val id: String,
        val center: String,
        val name: String,
        val state: State,
        val detail: String,
        val route: String
    )

    private fun hasPerm(ctx: Context, p: String) =
        ContextCompat.checkSelfPermission(ctx, p) == PackageManager.PERMISSION_GRANTED

    private fun hasScreeningRole(ctx: Context): Boolean {
        if (Build.VERSION.SDK_INT < 29) return false
        return runCatching {
            ctx.getSystemService(RoleManager::class.java)?.isRoleHeld(RoleManager.ROLE_CALL_SCREENING) == true
        }.getOrDefault(false)
    }

    internal fun routeStatus(items: List<Item>): Item? {
        val priority = listOf(State.BLOCKED, State.UNAVAILABLE, State.WARNING, State.REQUIRES_LICENSE,
            State.REQUIRES_PERMISSION, State.OFF, State.NOT_VERIFIED, State.MONITORING, State.ACTIVE, State.AVAILABLE)
        val item = items.minByOrNull { priority.indexOf(it.state) } ?: return null
        if (items.size == 1) return item
        if (item.state == State.ACTIVE && items.all { it.state == State.ACTIVE || it.state == State.AVAILABLE }) return item.copy(detail = items.joinToString { it.name })
        return if (items.any { it.state != item.state })
            item.copy(detail = "${item.name} — ${item.detail}")
        else item.copy(detail = items.joinToString { it.name })
    }

    /** Knowledge updates: the state of the knowledge on this phone, from the hub's real status. */
    private fun knowledgeState(licensed: Boolean): State {
        if (!licensed) return State.REQUIRES_LICENSE
        val k = app.vigil.security.knowledge.KnowledgeHub.status.value
        return when {
            !k.loaded -> State.NOT_VERIFIED
            k.lastFailure.isNotEmpty() -> State.WARNING
            k.lastSuccess > 0 -> State.ACTIVE
            else -> State.MONITORING
        }
    }
    private fun knowledgeDetail(): String {
        val k = app.vigil.security.knowledge.KnowledgeHub.status.value
        return when {
            !k.loaded -> "The knowledge on this phone has not been read yet"
            k.lastFailure.isNotEmpty() -> k.lastFailure
            k.version > 0 -> "Version ${k.version} · ${k.playbooks} playbooks · ${k.patterns} wording patterns · ${k.indicators} indicators"
            else -> "Built-in knowledge · ${k.playbooks} playbooks · no update downloaded yet"
        }
    }

    /** Change Watch: what its tile says, from the engine's real state. */
    private fun baselineState(licensed: Boolean): State {
        if (!licensed) return State.REQUIRES_LICENSE
        val bl = app.vigil.security.baseline.Baseline.health()
        return when {
            bl.needsReview > 0 || bl.storeError -> State.WARNING
            !bl.everChecked -> State.NOT_VERIFIED
            bl.learning -> State.MONITORING
            else -> State.ACTIVE
        }
    }

    fun snapshot(ctx: Context): List<Item> {
        val items = mutableListOf<Item>()

        fun licensed(feature: Licensing.Feature, state: State) =
            if (Licensing.has(feature)) state else State.REQUIRES_LICENSE
        val locationActive = Edition.FULL && app.vigil.security.family.FamilyLocationService.running.value
        val accessibility = OverlayGuard.isAccessibilityEnabled(ctx)
        val connected = app.vigil.security.overlay.VigilAccessibilityService.connected.value
        // Not null only when Android's Advanced Protection keeps Vigil from using accessibility at all.
        val screenBlocked = app.vigil.security.guardian.GuardianHealth.screenFeature(ctx)
        // ── Scam Shield ───────────────────────────────────────────────────
        val callRole = hasScreeningRole(ctx)
        val chatLicensed = Licensing.has(Licensing.Feature.NOTIFICATION_GUARD) && Licensing.has(Licensing.Feature.EMAIL)
        val overlayLicensed = Licensing.has(Licensing.Feature.OVERLAY_GUARD)
        val notifsAllowed = Notifier.canAlert(ctx)
        items += Item(
            "call_screening", "Scam Shield", "Call screening",
            when {
                !Prefs.callScreening -> State.OFF
                !callRole -> State.REQUIRES_PERMISSION
                !notifsAllowed -> State.WARNING
                else -> State.ACTIVE
            },
            when {
                !Prefs.callScreening -> "Switched off in settings"
                !callRole -> "ShieldLark is not the default call screening app"
                !notifsAllowed -> "Android is blocking ShieldLark notifications"
                else -> "Role held · spam/scam number + name checks active"
            },
            "screening"
        )
        items += Item(
            "sms_screening", "Scam Shield", "SMS screening",
            when {
                !Prefs.smsScreening -> State.OFF
                !hasPerm(ctx, Manifest.permission.RECEIVE_SMS) -> State.REQUIRES_PERMISSION
                !notifsAllowed -> State.WARNING
                else -> State.ACTIVE
            },
            when {
                !Prefs.smsScreening -> "Switched off"
                !hasPerm(ctx, Manifest.permission.RECEIVE_SMS) -> "RECEIVE_SMS permission missing"
                !notifsAllowed -> "Android is blocking ShieldLark's notifications, so no scam alert can appear"
                else -> "Scam text model + name/sender + payment checks"
            },
            "screening"
        )
        items += Item(
            "notif_screening", "Scam Shield", "Chat & email notification screening",
            when {
                !Prefs.notifScreening -> State.OFF
                !chatLicensed -> State.REQUIRES_LICENSE
                !OverlayGuard.isNotificationListenerEnabled(ctx) -> State.REQUIRES_PERMISSION
                !app.vigil.security.screening.VigilNotificationListener.connected -> State.WARNING
                !notifsAllowed -> State.WARNING
                else -> State.ACTIVE
            },
            when {
                !Prefs.notifScreening -> "Switched off"
                !chatLicensed -> "Requires Personal or higher"
                !OverlayGuard.isNotificationListenerEnabled(ctx) -> "Notification listener access off"
                !app.vigil.security.screening.VigilNotificationListener.connected -> "Waiting for Android to reconnect notification screening"
                !notifsAllowed -> "Android is blocking ShieldLark notifications"
                else -> "Notification access enabled"
            },
            "screening"
        )
        items += Item(
            "callerid", "Scam Shield", "Caller ID",
            licensed(Licensing.Feature.CALLER_ID, State.AVAILABLE),
            if (Licensing.has(Licensing.Feature.CALLER_ID)) "Local hints + optional online directory"
            else "Requires Personal or higher",
            "callerid"
        )
        items += Item(
            "links", "Scam Shield", "Link scanner",
            State.AVAILABLE,
            "On-device URL model + lookalike / typosquat checks",
            "links"
        )
        items += Item(
            "email", "Scam Shield", "Email protection",
            licensed(Licensing.Feature.EMAIL, if (app.vigil.security.email.MailSignIn.lapsed(ctx).isEmpty()) State.AVAILABLE else State.WARNING),
            if (Licensing.has(Licensing.Feature.EMAIL) && app.vigil.security.email.MailSignIn.lapsed(ctx).isNotEmpty()) "A mailbox needs you to sign in again. Its new mail is not being checked"
            else if (Licensing.has(Licensing.Feature.EMAIL)) "Checks email for signs of phishing"
            else "Requires Personal or higher",
            "email"
        )
        items += Item(
            "payment", "Scam Shield", "Trusted payees",
            State.AVAILABLE,
            "Call the number you saved before paying somewhere new",
            "payment"
        )
        items += Item(
            "spam_seeds", "Scam Shield", "Spam number seeds",
            State.AVAILABLE,
            "Built-in wangiri/premium prefixes + NameAndSpamDetector",
            "screening"
        )

        // ── AI Shield ─────────────────────────────────────────────────────
        items += Item(
            "deepfake_shield", "AI Shield", "Media analysis",
            licensed(Licensing.Feature.DEEPFAKE_MEDIA, State.AVAILABLE),
            "Image and English speech models · optional lip-sync classifier",
            "deepfake_shield"
        )
        items += Item(
            "deepfake_voice", "AI Shield", "Voice-clone scam precautions",
            licensed(Licensing.Feature.DEEPFAKE, if (app.vigil.security.deepfake.CallAudioService.state.value.active) State.MONITORING else State.AVAILABLE),
            "Manual English voice check and caller ID precautions.",
            "deepfake"
        )
        items += Item(
            "ai_gateway", "AI Shield", "AI Security Gateway",
            if (app.vigil.security.ai.AiScamCheck.available(ctx)) State.ACTIVE else State.AVAILABLE,
            "Screens every message and email before ShieldLark's AI reads it, and checks the AI's answer",
            "ai_gateway"
        )
        items += Item(
            "assistant", "Ask ShieldLark", "ShieldLark Personal AI",
            licensed(Licensing.Feature.AI_ASSISTANT, State.AVAILABLE),
            "On-device assistant",
            "assistant"
        )
        items += Item(
            "knowledge", "Ask ShieldLark", "Knowledge updates",
            knowledgeState(Licensing.has(Licensing.Feature.AI_ASSISTANT)),
            knowledgeDetail(),
            "knowledge"
        )

        if (Edition.FULL) items += Item(
            "outbox", "Ask ShieldLark", "Texts ShieldLark sent",
            State.AVAILABLE, "Review approved texts and their delivery status",
            "outbox"
        )

        // ── Internet Shield ───────────────────────────────────────────────
        val vpn = VigilVpnService.connectionState.value
        val guard = app.vigil.security.vpnguard.LocalVpnService.status.value
        items += Item(
            "vpn", "Internet Shield", "VPN / DNS Guard",
            when {
                !Licensing.has(Licensing.Feature.VPN_GUARD) -> State.REQUIRES_LICENSE
                vpn == VpnState.CONNECTED -> State.ACTIVE
                guard.active -> State.ACTIVE
                guard.state == app.vigil.security.vpnguard.GuardState.PRIVATE_DNS || guard.state == app.vigil.security.vpnguard.GuardState.PAUSED || guard.state == app.vigil.security.vpnguard.GuardState.LOCKDOWN -> State.WARNING
                guard.on -> State.NOT_VERIFIED
                else -> State.OFF
            },
            when {
                !Licensing.has(Licensing.Feature.VPN_GUARD) -> "Requires license"
                vpn == VpnState.CONNECTED -> if (app.vigil.security.vpnguard.VpnConfigStore.dnsBlockingEnabled) "VPN connected · DNS blocking enabled" else "VPN connected · DNS blocking off"
                guard.on -> "Network Guard: " + guard.line
                else -> "Not connected — open VPN screen to start"
            },
            "vpn"
        )
        items += Item(
            "browser", "Internet Shield", "Secure browser",
            licensed(Licensing.Feature.SECURE_BROWSER, State.AVAILABLE),
            "In-app browser with link checks",
            "browser"
        )
        items += Item(
            "threat_intel", "Internet Shield", "Threat intelligence",
            if (app.vigil.security.threatintel.ThreatIntelEngine.hasList()) State.ACTIVE else State.AVAILABLE,
            app.vigil.security.threatintel.ThreatIntelEngine.healthLine(Licensing.has(Licensing.Feature.AI_ASSISTANT)),
            "threat_intel"
        )

        // ── Identity Shield ───────────────────────────────────────────────
        items += Item(
            "identity", "Identity Shield", "Identity protection",
            licensed(Licensing.Feature.IDENTITY, State.AVAILABLE),
            "Monitored identifiers & broker tools",
            "identity"
        )
        items += Item(
            "breach", "Identity Shield", "Breach monitor",
            licensed(Licensing.Feature.BREACH_MONITOR, State.NOT_VERIFIED),
            "Scheduled breach checks when licensed",
            "breach"
        )
        items += Item(
            "hacked_sites", "Identity Shield", "Hacked companies",
            licensed(Licensing.Feature.VAULT, State.AVAILABLE),
            "Check companies in the breach directory",
            "hacked_sites"
        )
        items += Item(
            "safe_share", "Identity Shield", "Safe to share",
            State.AVAILABLE, "Review sensitive details before sharing",
            "safe_share"
        )
        items += Item(
            "vault", "Identity Shield", "Secure vault",
            licensed(Licensing.Feature.VAULT, if (app.vigil.security.vault.VaultStore.exists()) State.ACTIVE else State.OFF),
            "Encrypted vault store",
            "vault_manager"
        )
        items += Item(
            "applock", "Identity Shield", "App lock",
            licensed(Licensing.Feature.APP_LOCK, when { Prefs.lockedApps.isEmpty() -> State.OFF; !accessibility -> screenBlocked?.first ?: State.REQUIRES_PERMISSION; !connected -> State.WARNING; else -> State.MONITORING }),
            screenBlocked?.second ?: if (accessibility && !connected) "Waiting for Android to reconnect app lock" else "Biometric / PIN app lock",
            "applock"
        )

        // ── Family Shield ─────────────────────────────────────────────────
        // Family location, Caregiver and Organization are not in the Google Play edition, so they have no health there either.
        if (Edition.FULL) items += Item(
            "family_location", "Family Shield", "Family location",
            licensed(Licensing.Feature.FAMILY_LOCATION, when { !Prefs.familyLocationSharing -> State.OFF; !hasPerm(ctx, Manifest.permission.ACCESS_FINE_LOCATION) && !hasPerm(ctx, Manifest.permission.ACCESS_COARSE_LOCATION) -> State.REQUIRES_PERMISSION; !locationActive -> State.WARNING; else -> State.MONITORING }),
            "Consent-based location sharing",
            "family_location"
        )
        // The other half of the family screens in the full editions.
        if (Edition.FULL) items += Item(
            "caregiver", "Family Shield", "Caregiver",
            licensed(Licensing.Feature.CAREGIVER, if (Prefs.caregiverShare) State.NOT_VERIFIED else State.OFF),
            "Alert sharing for caregivers",
            "caregiver"
        )
        // The Google Play edition shows the family group itself instead of the map.
        if (!Edition.FULL) items += Item(
            "family", "Family Shield", "Family",
            licensed(Licensing.Feature.FAMILY_LOCATION, State.AVAILABLE),
            "Phones on your Family plan",
            "family"
        )
        items += Item(
            "codeword", "Family Shield", "Family code word",
            State.AVAILABLE, "Set up or review your family code word",
            "codeword"
        )
        items += Item(
            "parental", "Family Shield", "Parental controls",
            licensed(Licensing.Feature.PARENTAL, State.NOT_VERIFIED),
            "Screen time / content filters",
            "parental"
        )
        items += Item(
            "sos", "Family Shield", "SOS",
            when {
                Prefs.sosContacts.isEmpty() -> State.OFF
                !hasPerm(ctx, Manifest.permission.SEND_SMS) -> State.REQUIRES_PERMISSION
                else -> State.AVAILABLE
            },
            when {
                Prefs.sosContacts.isEmpty() -> "Set up emergency contacts"
                !hasPerm(ctx, Manifest.permission.SEND_SMS) -> "Allow SMS to send emergency texts"
                else -> "Emergency contacts configured"
            },
            "sos"
        )

        val motion = app.vigil.security.motion.MotionWatchService.state.value
        val fallProblem = if (app.vigil.security.motion.MotionPrefs.fall(ctx)) app.vigil.security.motion.MotionWatchService.fallProblem(ctx) else null
        items += Item(
            "motion", "Family Shield", "Motion safety",
            if (fallProblem != null) State.WARNING else if (motion.snatch || motion.fall) State.MONITORING else State.OFF,
            fallProblem ?: if (motion.snatch || motion.fall) "Watching for a snatch or a fall" else "Turn on snatch lock or fall alert",
            "motion"
        )

        // ── Operations ────────────────────────────────────────────────────
        val attacks = app.vigil.security.incident.IncidentCorrelationEngine.active.value.size
        items += Item("incidents", "Operations Center", "Attack stories",
            if (attacks > 0) State.WARNING else State.MONITORING,
            if (attacks == 0) "Reads what all tools find together" else if (attacks == 1) "1 attack in progress" else "$attacks attacks in progress", "incidents")
        items += Item("evidence", "Operations Center", "Evidence Center", State.AVAILABLE, "Hash-chained evidence store", "evidence")
        items += Item(
            "baseline", "Operations Center", app.vigil.security.baseline.Baseline.TITLE,
            baselineState(Licensing.has(Licensing.Feature.BASELINE)),
            if (Licensing.has(Licensing.Feature.BASELINE)) app.vigil.security.baseline.Baseline.health().detail else "Check your plan for access",
            "baseline"
        )

        val watch = app.vigil.security.guardian.GuardianHealth.watch(ctx)
        items += Item("guardian", "Operations Center", "Protection watch", watch.first, watch.second, "guardian")
        val pause = app.vigil.security.guardian.GuardianHealth.bankPause(ctx)
        items += Item("bank_pause", "Scam Shield", "Bank pause", pause.first, pause.second, "guardian")

        // ── Advanced (summary of presence) ────────────────────────────────
        fun advanced(route: String, name: String, feature: Licensing.Feature? = null, state: State = State.AVAILABLE) {
            val status = if (feature == null) state else licensed(feature, state)
            items += Item(route, "Advanced Protection", name, status, when (status) {
                State.REQUIRES_LICENSE -> "Check your plan for access"
                State.NOT_VERIFIED -> "Open to check configuration and permissions"
                State.OFF -> "Switched off"
                State.WARNING -> if (route == "iot") "Home Guardian needs review" else "Service is not running"
                else -> name
            }, route)
        }
        advanced("brokers", "Data removal")
        items += Item("live_traffic", "Internet Shield", "Live traffic", State.AVAILABLE,
            "Incoming and outgoing data for this phone and ShieldLark", "live_traffic")
        advanced("app_notices", "App privacy notices")
        val ads = app.vigil.security.identity.AdNoticeWatch
        val reports = ads.records.value.values
        val adStatus = when {
            !ads.enabled(ctx) -> State.OFF to "Automatic checks off"
            app.vigil.security.identity.PrivacyActivity.paused.value -> State.OFF to "Paused in Privacy activity"
            !notifsAllowed -> State.WARNING to "Alerts are blocked"
            ads.busy.value -> State.MONITORING to "Checking notices"
            reports.isEmpty() -> State.NOT_VERIFIED to "Waiting for the first check"
            reports.any { it.unavailable } -> State.WARNING to "Some notices could not be checked"
            reports.any { it.due(System.currentTimeMillis()) } -> State.WARNING to "Some notices need a fresh check"
            else -> State.ACTIVE to "Public notices checked"
        }
        items += Item("ad_privacy", "Identity Shield", "Ad privacy", adStatus.first, adStatus.second, "ad_privacy")
        val paused = app.vigil.security.identity.PrivacyActivity.paused.value
        items += Item(
            "privacy_activity", "Identity Shield", "Privacy activity",
            if (paused) State.OFF else State.AVAILABLE,
            if (paused) "Optional checks paused" else "Review checks on this phone",
            "privacy_activity"
        )
        advanced("subscriptions", "Subscriptions", Licensing.Feature.AI_ASSISTANT)
        advanced("detective", "ShieldLark Detective")
        advanced("app_check", "Check installed apps", Licensing.Feature.FILE_SCAN)
        advanced("threat_radar", "Threat Radar", Licensing.Feature.THREAT_RADAR)
        val appWatch = app.vigil.security.files.AppWatch.status.value
        val appWatchAge = System.currentTimeMillis() - (appWatch?.at ?: 0L)
        items += Item("app_watch", "Advanced Protection", "App check", when {
            appWatch == null || appWatch.at == 0L -> State.NOT_VERIFIED
            appWatch.listDate.isEmpty() || appWatchAge > 3 * 86_400_000L -> State.WARNING
            !notifsAllowed -> State.WARNING
            else -> State.ACTIVE
        }, when {
            appWatch == null || appWatch.at == 0L -> "The first check has not finished yet"
            appWatch.listDate.isEmpty() -> "ShieldLark could not read its list of known spy apps"
            appWatchAge > 3 * 86_400_000L -> "No check has finished for more than 3 days"
            !notifsAllowed -> "Android is blocking ShieldLark notifications"
            else -> "${appWatch.apps} apps compared with the stalkerware list of ${appWatch.listDate}"
        }, "scan")
        advanced("cell_guard", "Cell Guard", state = when {
            !Prefs.cellGuard -> State.OFF
            app.vigil.security.radar.CellGuard.running.value -> State.MONITORING
            else -> State.WARNING
        })
        advanced("cell_guard_pro", "Cell Guard Pro", Licensing.Feature.CELL_GUARD_PRO)
        advanced("followed", "Tracker checks")
        advanced("map", "Satellite map")
        advanced("sensor_vision", "Sensor vision")
        advanced("tracker_map", "Tracker map", Licensing.Feature.THREAT_RADAR)
        advanced("drone_watch", "Drone Watch", Licensing.Feature.THREAT_RADAR)
        advanced("receipt", "Receipt verifier", Licensing.Feature.RECEIPT)
        advanced("scam_intel", "Scam intelligence", Licensing.Feature.SCAM_INTEL)
        advanced("filescan", "File scanner", Licensing.Feature.FILE_SCAN)
        advanced("ransomware", "Ransomware Guard", Licensing.Feature.RANSOMWARE,
            if (Prefs.ransomwareGuardEnabled) State.NOT_VERIFIED else State.OFF)
        advanced("honeypot", "Honeypot", Licensing.Feature.HONEYPOT,
            if (Prefs.honeypotEnabled) State.NOT_VERIFIED else State.OFF)
        val smartHome = app.vigil.security.iot.HomeGuardian.status.value
        advanced("iot", "Home Guardian", Licensing.Feature.IOT_SCANNER, when {
            smartHome.error -> State.WARNING
            smartHome.home == null -> State.AVAILABLE
            app.vigil.security.identity.PrivacyActivity.paused.value -> State.OFF
            smartHome.home.pending > 0 -> State.WARNING
            else -> State.AVAILABLE
        })
        advanced("behavioral", "Behavioral auth", Licensing.Feature.BEHAVIORAL,
            if (Prefs.behavioralEnabled) State.NOT_VERIFIED else State.OFF)
        advanced("driving", "Driving safety", Licensing.Feature.DRIVE_SAFETY,
            if (Prefs.driveDetection) State.NOT_VERIFIED else State.OFF)
        advanced("remotehelp", "Remote help", Licensing.Feature.REMOTE_HELP)
        advanced("privacy", "Privacy dashboard", Licensing.Feature.PRIVACY)
        if (Edition.FULL) advanced("org", "Organization", state = if (app.vigil.security.enterprise.EnterpriseClient.enrolled.value) State.NOT_VERIFIED else State.OFF)
        advanced("more", "Wear OS and settings")

        // Overlay guard (cross-cutting)
        items += Item(
            "overlay", "Advanced Protection", "Overlay / accessibility guard",
            when {
                !Prefs.overlayGuard -> State.OFF
                !overlayLicensed -> State.REQUIRES_LICENSE
                !accessibility -> screenBlocked?.first ?: State.REQUIRES_PERMISSION
                !connected -> State.WARNING
                else -> State.ACTIVE
            },
            when {
                !Prefs.overlayGuard -> "Switched off"
                !overlayLicensed -> "Requires Personal or higher"
                !accessibility -> "Accessibility service not enabled"
                !connected -> "Waiting for Android to reconnect accessibility"
                else -> "Accessibility access enabled"
            },
            "privacy"
        )

        return items
    }

    fun summary(ctx: Context): Pair<Int, Int> {
        val all = snapshot(ctx)
        val ok = all.count { it.state == State.ACTIVE || it.state == State.MONITORING }
        return ok to all.size
    }
}
