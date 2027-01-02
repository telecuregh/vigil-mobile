package app.vigil.security

import app.vigil.security.identity.PrivacyActivity
import app.vigil.security.i18n.tr
import kotlinx.coroutines.launch
import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import androidx.work.Configuration
import androidx.work.WorkManager
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventLog
import app.vigil.security.core.IntegrityGuard
import app.vigil.security.core.Prefs
import app.vigil.security.honeypot.HoneypotManager
import app.vigil.security.ml.Models
import app.vigil.security.ransomware.RansomwareGuard
import app.vigil.security.update.UpdateScheduler

class VigilApp : Application() {
    override fun onCreate() {
        super.onCreate()
        CrashReporter.install(this)
        instance = this
        CrashReporter.collectExits(this)
        // Before anything that may schedule work (MoneyWorker, the watchers): Vigil has no automatic WorkManager start.
        CrashReporter.guard("WorkManager.initialize") { WorkManager.initialize(this, Configuration.Builder().setMinimumLoggingLevel(android.util.Log.WARN).build()) }
        // Vigil's language first: everything below may already show or announce something.
        CrashReporter.guard("I18n.init") { app.vigil.security.i18n.I18n.init(this) { CrashReporter.guard("createChannels") { createChannels() } } }
        Prefs.init(this)
        PrivacyActivity.init(this)
        app.vigil.security.ml.UrlFeaturizer.suffixes = { app.vigil.security.autofill.AutofillContext.suffixes(this) }
        // Read-only mailbox rechecks omit Context to avoid recording history twice.
        // Make the same bundled evidence available lazily in those checks.
        app.vigil.security.ml.GovernmentDirectory.openAsset = { assets.open(app.vigil.security.ml.GovernmentDirectory.ASSET) }
        app.vigil.security.ml.MessageIntentModel.openAsset = { assets.open(app.vigil.security.ml.MessageIntentModel.MODEL) }
        app.vigil.security.ui.theme.ThemeState.load(Prefs.themeMode)
        app.vigil.security.core.ServiceFlags.load()
        // Open record stores before any background detector can forward its first event.
        CrashReporter.guard("EvidenceRepository.init") { app.vigil.security.evidence.EvidenceRepository.init(this) }
        // Attack stories are on every plan: they run entirely on the phone. To gate them, set IncidentCorrelationEngine.allowed here.
        CrashReporter.guard("IncidentCorrelationEngine.init") { app.vigil.security.incident.IncidentCorrelationEngine.init(this) }
        // Trusted payees are on every plan: they run entirely on the phone. To gate them, set PaymentGuard.allowed here.
        CrashReporter.guard("PaymentGuard.init") { app.vigil.security.payment.PaymentGuard.init(this) }
        CrashReporter.guard("MoneyWorker") { app.vigil.security.money.MoneyWorker.sync(this) }
        CrashReporter.guard("MoneyAgent") {
            app.vigil.security.money.MoneyAgent.ready = { c -> app.vigil.security.agent.AgentRunner.unavailable(c) == null }
            app.vigil.security.money.MoneyAgent.start = { c, task -> app.vigil.security.agent.AgentFlow.startFromHub(c, task) }
        }
        CrashReporter.guard("EventLog.init") { EventLog.init(this) }
        CrashReporter.guard("PhoneDetection.start") { app.vigil.security.ai.PhoneDetection.start() }
        Thread { CrashReporter.guard("SafeFiles.sweep") { app.vigil.security.safeshare.SafeFiles.sweep(this) } }.start()
        CrashReporter.guard("OldEmailAlerts") { app.vigil.security.email.FamiliarSenders.app = applicationContext; app.vigil.security.email.OldEmailAlerts.calmDown(this) }
        app.vigil.security.motion.SnatchLock.accessibilityReady = { app.vigil.security.overlay.VigilAccessibilityService.connected.value }
        app.vigil.security.motion.SnatchLock.accessibilityLock = { app.vigil.security.overlay.VigilAccessibilityService.lockScreen() }
        CrashReporter.guard("MotionWatch") { app.vigil.security.motion.MotionWatchService.sync(this) }
        CrashReporter.guard("Feedback.init") { app.vigil.security.core.Feedback.init(this) }
        CrashReporter.guard("Licensing.init") { app.vigil.security.license.Licensing.init(this) }
        CrashReporter.guard("Models.preload") { Models.preload(this) }
        if (app.vigil.security.edition.Edition.FULL) app.vigil.security.core.UpdateReview.start(this)
        CrashReporter.guard("IntegrityGuard.check") { IntegrityGuard.check(this) }
        CrashReporter.guard("createChannels") { createChannels() }
        // An SOS text that was waiting when Android closed Vigil or the phone restarted goes on.
        CrashReporter.guard("SosSender.resume") { app.vigil.security.sos.SosSender.resume(this) }
        CrashReporter.guard("UpdateScheduler.ensureScheduled") { UpdateScheduler.ensureScheduled(this) }
        CrashReporter.guard("UpdateManager.checkIfDue") { app.vigil.security.update.UpdateManager.checkIfDue(this) }
        CrashReporter.guard("LicenseValidation.schedule") { app.vigil.security.enterprise.EnterpriseClient.scheduleLicenseValidation(this) }
        CrashReporter.guard("EnterpriseClient.schedule") { app.vigil.security.enterprise.EnterpriseClient.schedule(this) }
        CrashReporter.guard("Caregiver.poll") { app.vigil.security.family.CaregiverPollWorker.schedule(this) }
        CrashReporter.guard("Push.init") { app.vigil.security.push.Push.init(this); app.vigil.security.push.Push.register(this) }
        CrashReporter.guard("Caregiver.foregroundPoll") { startForegroundCaregiverPoll() }
        // Only when Android allows a background location service; otherwise MainActivity starts it when Vigil is opened.
        if (app.vigil.security.core.Prefs.driveDetection && app.vigil.security.driving.DriveMonitorService.canStartInBackground(this))
            CrashReporter.guard("DriveMonitor") { app.vigil.security.driving.DriveMonitorService.start(this) }
        CrashReporter.guard("License.revalidate") { val appCtx = this; kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO).launch { runCatching { app.vigil.security.enterprise.EnterpriseClient.revalidateLicense(appCtx) } } }
        CrashReporter.guard("DownloadWatcher.start") { app.vigil.security.files.DownloadWatcher.start(this) }
        CrashReporter.guard("Install.ping") { val appCtx = this; kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO).launch { app.vigil.security.enterprise.EnterpriseClient.pingInstall(appCtx) } }
        // A phone that asked for access (More → License → Request access) picks up its plan on launch once it's granted.
        CrashReporter.guard("Access.check") {
            val appCtx = this
            if (app.vigil.security.core.Prefs.accessStatus == "pending") kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO).launch {
                app.vigil.security.enterprise.EnterpriseClient.requestAccess(appCtx, request = false)
            }
        }
        CrashReporter.guard("EnterpriseClient.scheduleFamilyLocation") { app.vigil.security.enterprise.EnterpriseClient.scheduleFamilyLocation(this) }
        CrashReporter.guard("HoneypotManager.startWatching") { HoneypotManager.startWatching(this) }
        CrashReporter.guard("RansomwareGuard.start") { RansomwareGuard.start(this) }

        // === New feature initializations (v2.0) ===
        // Family location sharing
        if (app.vigil.security.edition.Edition.FULL) CrashReporter.guard("FamilyLocationStore.init") { app.vigil.security.family.FamilyLocationStore.init(this) }
        if (app.vigil.security.edition.Edition.FULL) CrashReporter.guard("GeofenceManager.init") { app.vigil.security.family.GeofenceManager.init(this) }
        // Identity theft monitoring
        CrashReporter.guard("IdentityStore.init") { app.vigil.security.identity.IdentityStore.init(this) }
        CrashReporter.guard("BreachMonitor.schedule") { app.vigil.security.identity.BreachMonitor.schedule(this) }
        CrashReporter.guard("DataBrokerRemoval.scheduleMonthlyRecheck") { app.vigil.security.identity.DataBrokerRemoval.scheduleMonthlyRecheck(this) }
        // VPN & DNS blocking
        CrashReporter.guard("DnsBlocker.init") { app.vigil.security.vpnguard.DnsBlocker.init(this) }
        CrashReporter.guard("PhishList.init") { app.vigil.security.ml.PhishList.init(this) }
        CrashReporter.guard("VpnConfigStore.init") { app.vigil.security.vpnguard.VpnConfigStore.init(this) }
        // Parental controls
        CrashReporter.guard("UsageDatabase.get") { app.vigil.security.parental.UsageDatabase.get(this) }
        CrashReporter.guard("AppCategoryManager.init") { app.vigil.security.parental.AppCategoryManager.init(this) }
        CrashReporter.guard("ContentFilter.init") { app.vigil.security.parental.ContentFilter.init(this) }
        CrashReporter.guard("ParentalPin.init") { app.vigil.security.parental.ParentalPin.init(this) }
        CrashReporter.guard("LostPhoneAlarm.restoreVolume") { app.vigil.security.antitheft.LostPhoneAlarm.restoreVolume(this) }
        CrashReporter.guard("WatchBridge.init") { app.vigil.security.watch.WatchBridge.init(this) }
        // Password vault (VaultStore.init already called via existing code path)
        CrashReporter.guard("PasswordGenerator.initHistory") { app.vigil.security.vault.PasswordGenerator.initHistory(this) }

        // === Futuristic features (v3.0) ===
        // Continuous Behavioral Authentication
        CrashReporter.guard("ProfileStore.init") { app.vigil.security.behavioral.ProfileStore.init(this) }
        CrashReporter.guard("BehavioralEngine.init") { app.vigil.security.behavioral.BehavioralEngine.init(this) }
        CrashReporter.guard("TrustManager.init") { app.vigil.security.behavioral.TrustManager.init(this) }
        // Ambient Threat Radar
        CrashReporter.guard("BluetoothTracker.init") { app.vigil.security.radar.BluetoothTracker.init(this) }
        CrashReporter.guard("NetworkThreatDetector.init") { app.vigil.security.radar.NetworkThreatDetector.init(this) }
        CrashReporter.guard("SkimmerDetector.init") { app.vigil.security.radar.SkimmerDetector.init(this) }
        // Deepfake Shield
        CrashReporter.guard("VoiceAuthenticator.init") { app.vigil.security.deepfakeshield.VoiceAuthenticator.init(this) }
        CrashReporter.guard("LivenessProver.init") { app.vigil.security.deepfakeshield.LivenessProver.init(this) }

        // === Receipt Verifier + Scam Intelligence (v4.0) ===
        CrashReporter.guard("ReceiptScanner.init") { app.vigil.security.receipt.ReceiptScanner.init(this) }
        CrashReporter.guard("ScamIntelligence.init") { app.vigil.security.scamintel.ScamIntelligence.init(this) }

        // Spam / scam number seeds (offline prefixes + known high-risk patterns)
        CrashReporter.guard("NumberIntel.loadSeeds") { app.vigil.security.screening.NumberIntel.loadSeeds(this) }

        // === Independent security engines (v5.0) — no Castra required ===
        CrashReporter.guard("ThreatIntelEngine.init") { app.vigil.security.threatintel.ThreatIntelEngine.init(this) }
        // Knowledge packs: the signed scam knowledge the assistant answers from, new wording patterns and the threat list.
        // The built-in knowledge always loads; downloads and pattern matching follow the plan.
        CrashReporter.guard("KnowledgeHub.init") {
            app.vigil.security.knowledge.KnowledgeHub.allowed = { app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.AI_ASSISTANT) }
            app.vigil.security.knowledge.KnowledgeHub.init(this)
        }
        CrashReporter.guard("ModelUpdate.schedule") { app.vigil.security.ml.ModelUpdate.schedule(this) }
        CrashReporter.guard("OwnerFiles.init") { app.vigil.security.train.OwnerFiles.init(this) }
        CrashReporter.guard("SecurityPolicyEngine.init") { app.vigil.security.policy.SecurityPolicyEngine.init(this) }
        CrashReporter.guard("ThreatFeedClient.schedule") { app.vigil.security.threatintel.ThreatFeedClient.schedule(this) }
        // Quiet check of installed apps against the stalkerware list and the threat list: after each install and once a day.
        CrashReporter.guard("AppWatch.start") { app.vigil.security.files.AppWatch.start(this) }
        if (app.vigil.security.edition.Edition.FULL) CrashReporter.guard("FleetCommandVerifier.init") { app.vigil.security.enterprise.FleetCommandVerifier.init(this) }

        // === Change Watch: learns what is normal on this phone and reports risky changes (plan gated) ===
        CrashReporter.guard("Baseline.init") {
            app.vigil.security.baseline.Baseline.allowed = { app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.BASELINE) }
            app.vigil.security.baseline.Baseline.init(this)
        }

        // Protection watch (free on every plan): notices when a protection stops working.
        CrashReporter.guard("Guardian.init") { app.vigil.security.guardian.Guardian.init(this) }
        // A changed SIM, or a line gone silent while sign-in codes arrive (free on every plan).
        CrashReporter.guard("SimWatch.schedule") { app.vigil.security.guardian.SimWatch.schedule(this) }
    }

    private fun createChannels() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH_ALERTS, tr(getString(R.string.notif_channel_alerts)), NotificationManager.IMPORTANCE_HIGH).apply {
            description = tr("Scam, phishing, overlay and honeypot alerts"); enableVibration(true)
        })
        nm.createNotificationChannel(NotificationChannel(CH_SERVICE, tr(getString(R.string.notif_channel_service)), NotificationManager.IMPORTANCE_LOW))
        // The one notice Android demands while Vigil listens. A channel of its own, so nothing set for others can give it a sound.
        nm.createNotificationChannel(NotificationChannel(CH_LISTEN, tr("Hey ShieldLark"), NotificationManager.IMPORTANCE_LOW).apply {
            description = tr("The notice Android shows while ShieldLark listens. It never makes a sound.")
            setSound(null, null); enableVibration(false); enableLights(false); setShowBadge(false)
        })
        nm.createNotificationChannel(NotificationChannel(CH_UPDATES, tr(getString(R.string.notif_channel_updates)), NotificationManager.IMPORTANCE_DEFAULT))
        nm.createNotificationChannel(NotificationChannel(CH_FAMILY, tr("Family Safety"), NotificationManager.IMPORTANCE_HIGH).apply {
            description = tr(if (app.vigil.security.edition.Edition.FULL) "Family location, geofence, and SOS alerts" else "SOS and crash alerts on this phone"); enableVibration(true)
        })
        nm.createNotificationChannel(NotificationChannel(CH_IDENTITY, tr("Identity Protection"), NotificationManager.IMPORTANCE_HIGH).apply {
            description = tr("Breach alerts and identity monitoring notifications")
        })
        nm.createNotificationChannel(NotificationChannel(CH_PARENTAL, tr("Parental Controls"), NotificationManager.IMPORTANCE_DEFAULT).apply {
            description = tr("Screen time limits and content filter notifications")
        })
        nm.createNotificationChannel(NotificationChannel(CH_VPN, tr("VPN Status"), NotificationManager.IMPORTANCE_LOW).apply {
            description = tr("VPN connection status and DNS blocking")
        })
        nm.createNotificationChannel(NotificationChannel(CH_BEHAVIORAL, tr("Behavioral Auth"), NotificationManager.IMPORTANCE_HIGH).apply {
            description = tr("Trust score alerts and security challenges"); enableVibration(true)
        })
        nm.createNotificationChannel(NotificationChannel(CH_RADAR, tr("Threat Radar"), NotificationManager.IMPORTANCE_HIGH).apply {
            description = tr("Physical threat detection: cameras, skimmers, trackers, stalkerware"); enableVibration(true)
        })
        nm.createNotificationChannel(NotificationChannel(CH_DEEPFAKE, tr("Deepfake Shield"), NotificationManager.IMPORTANCE_HIGH).apply {
            description = tr("AI deepfake detection alerts for calls, video, and images"); enableVibration(true)
        })
    }

    /** Instant caregiver alerts while the app is open (every 30 s); the 15-minute worker covers the background. */
    private fun startForegroundCaregiverPoll() {
        val scope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.IO)
        var job: kotlinx.coroutines.Job? = null
        var started = 0
        registerActivityLifecycleCallbacks(object : android.app.Application.ActivityLifecycleCallbacks {
            override fun onActivityStarted(a: android.app.Activity) {
                if (started++ == 0) { job?.cancel(); job = scope.launch { while (true) { if (app.vigil.security.core.Prefs.orgToken.isNotBlank()) runCatching { app.vigil.security.family.Caregiver.pollAndNotify(this@VigilApp) }; kotlinx.coroutines.delay(30_000) } } }
            }
            override fun onActivityStopped(a: android.app.Activity) { if (--started <= 0) { started = 0; job?.cancel() } }
            override fun onActivityCreated(a: android.app.Activity, b: android.os.Bundle?) {}
            override fun onActivityResumed(a: android.app.Activity) { app.vigil.security.remote.RemoteInput.vigilOnScreen = true }
            override fun onActivityPaused(a: android.app.Activity) { app.vigil.security.remote.RemoteInput.vigilOnScreen = false }
            override fun onActivitySaveInstanceState(a: android.app.Activity, b: android.os.Bundle) {}
            override fun onActivityDestroyed(a: android.app.Activity) {}
        })
    }

    companion object {
        lateinit var instance: VigilApp; private set
        const val CH_ALERTS = "alerts"
        const val CH_LISTEN = "listen"
        const val CH_SERVICE = "service"
        const val CH_UPDATES = "updates"
        const val CH_FAMILY = "family"
        const val CH_IDENTITY = "identity"
        const val CH_PARENTAL = "parental"
        const val CH_VPN = "vpn"
        const val CH_BEHAVIORAL = "behavioral"
        const val CH_RADAR = "radar"
        const val CH_DEEPFAKE = "deepfake_shield"
    }
}
