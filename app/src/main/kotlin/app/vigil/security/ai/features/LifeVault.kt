package app.vigil.security.ai.features

import android.Manifest
import android.content.Context
import android.view.autofill.AutofillManager
import app.vigil.security.ai.PersonalAi
import app.vigil.security.ai.features.Life.say
import app.vigil.security.behavioral.BehavioralCollector
import app.vigil.security.behavioral.BehavioralEngine
import app.vigil.security.behavioral.ProfileStore
import app.vigil.security.behavioral.TrustManager
import app.vigil.security.core.Prefs
import app.vigil.security.edition.Edition
import app.vigil.security.license.Licensing
import app.vigil.security.license.Licensing.Feature
import app.vigil.security.looking.LookingSettings
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.vault.ItemType
import app.vigil.security.vault.PasswordHealth
import app.vigil.security.vault.VaultStore
import app.vigil.security.vault.VaultSyncStopped

/** The vault, its settings, app lock and the behavior profile. Nothing saved in the vault is ever a fact here, only how many. */
internal object LifeVault {
    private fun lockLine() = when {
        !VaultStore.exists() -> "No vault has been created on this phone yet."
        VaultStore.unlocked.value -> "The vault is unlocked right now."
        else -> "The vault is locked."
    }

    /** Null when the vault can be read now. */
    private fun closed(): Outcome? = when {
        !Licensing.has(Feature.VAULT) -> Life.noPlan(Feature.VAULT)
        TrustManager.restrictions.value?.canAccessVault == false -> Outcome.NeedsYou("The vault is closed while someone other than the owner uses the phone.", "vault_manager")
        !VaultStore.exists() -> Outcome.NeedsYou("No vault has been created on this phone yet.", "vault_manager")
        !VaultStore.unlocked.value -> Outcome.NeedsYou("The vault is locked. Unlock it here, then ask again.", "vault_manager")
        else -> null
    }

    private val hub = FeatureLink("vault_hub", listOf("vault options", "vault overview"),
        facts = Life.facts(Feature.VAULT) {
            say(lockLine())
            if (VaultStore.unlocked.value) say(syncLine())
        },
        // Whether sync is on is itself sealed in the vault, so this is a check and not a switch that would read "Off" while locked.
        actions = listOf(FeatureAction("sync", "Check vault sync", listOf("vault sync check", "check my vault sync", "is my vault syncing", "is vault sync on")) { closed() ?: Outcome.Done(syncLine()) }))

    private fun syncLine() = VaultStore.syncState.value?.let { "Vault sync between your own phones is on." }
        ?: if (VaultStore.syncStopped.value != VaultSyncStopped.NONE) "Vault sync stopped by itself. Open Sync between my devices in the vault's settings to see why."
        else "Vault sync is off. You can turn it on in the vault's settings."

    private val vault = FeatureLink("vault", listOf("my vault", "vault"),
        facts = Life.facts(Feature.VAULT) {
            say(lockLine())
            say(when (val s = Prefs.vaultAutoLockSec) { 0 -> "The vault does not lock itself after a time."; else -> "The vault locks itself after this many seconds without use: $s" })
            say(if (Prefs.expiryReminders) "Document reminders are on." else "Document reminders are off.")
        },
        switches = listOf(
            FeatureSwitch("reminders", "Document reminders", listOf("expiry reminders", "passport reminders", "document expiry reminders", "reminders for my documents"), { Prefs.expiryReminders },
                { ctx -> if (!Licensing.has(Feature.VAULT)) Life.noPlan(Feature.VAULT) else { app.vigil.security.vault.docs.ExpiryReminders.switch(ctx, true); Outcome.Done("Document reminders are on. ShieldLark tells you before an ID, insurance or card in your vault expires.") } }),
            Life.yours("biometric", "Biometric unlock", listOf("fingerprint unlock for the vault", "vault fingerprint", "face unlock for the vault", "vault biometrics"), "vault",
                "Unlock the vault and turn on Biometric unlock in its settings. Android then asks for your fingerprint or face.", Feature.VAULT) { VaultStore.biometricEnrolled() },
            FeatureSwitch("looking", "Someone's looking watch", listOf("someone is looking watch", "shoulder surfing watch", "looking watch", "second face watch", "shoulder surfing guard"),
                { LookingSettings.on(it) && Life.granted(it, Manifest.permission.CAMERA) },
                { ctx -> when {
                    !Licensing.has(Feature.VAULT) -> Life.noPlan(Feature.VAULT)
                    !Life.granted(ctx, Manifest.permission.CAMERA) -> Outcome.NeedsYou("This needs the camera. Unlock the vault and tap Turn on at the top.", "vault")
                    else -> { LookingSettings.set(ctx, true); Outcome.Done("While the vault is open, the camera watches for a second face and hides the screen. No picture is saved.") }
                } }),
        ))

    /** The vault's logins without the planted decoys, counted. */
    internal fun health(r: PasswordHealth.HealthReport): String = if (r.entries.isEmpty()) "There are no saved login passwords to check." else
        Life.lines("Password health, out of 100: ${r.overallScore}", "Logins checked: ${r.entries.size}", "Reused passwords: ${r.reusedCount}", "Weak passwords: ${r.weakCount}", "Old passwords: ${r.oldCount}",
            "This was checked on the phone only, not against known breaches.")

    private fun autofillService(ctx: Context) = runCatching { ctx.getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true }.getOrDefault(false)

    private val manager = FeatureLink("vault_manager", listOf("saved passwords", "password safe", "my passwords"),
        facts = Life.facts(Feature.VAULT) { ctx ->
            say(lockLine())
            if (VaultStore.unlocked.value) {
                val items = VaultStore.items.value.filter { !it.decoy }
                say("Items in the vault: ${items.size}")
                say("Saved logins: ${items.count { it.type == ItemType.LOGIN }}")
                say("Saved passkeys: ${items.count { it.type == ItemType.PASSKEY }}")
            }
            say(if (autofillService(ctx)) "ShieldLark is this phone's autofill service." else "ShieldLark is not this phone's autofill service.")
        },
        switches = listOf(FeatureSwitch("autofill", "Autofill", listOf("password autofill", "login autofill", "filling in passwords", "auto fill"),
            { Prefs.autofillEnabled && autofillService(it) },
            { ctx -> when {
                !Licensing.has(Feature.AUTOFILL) -> Life.noPlan(Feature.AUTOFILL)
                !autofillService(ctx) -> Outcome.NeedsYou("Android first needs you to choose ShieldLark as the autofill service. Tap Autofill Service here.", "settings")
                else -> Life.closed("settings") ?: run { Prefs.autofillEnabled = true; Outcome.Done("Autofill is on. It offers your logins in other apps while the vault is unlocked.") }
            } })),
        actions = listOf(FeatureAction("health", "Check my passwords", listOf("password health", "password check", "check password health", "check my saved passwords", "password health check", "find weak passwords")) {
            closed() ?: Outcome.Done(health(PasswordHealth.audit(VaultStore.items.value.filter { i -> !i.decoy })))
        }))

    private val applock = FeatureLink("applock", listOf("locked apps", "app locks"),
        facts = Life.facts(Feature.APP_LOCK) { ctx ->
            say(if (Prefs.lockedApps.isEmpty()) "No app is locked yet." else "Apps that ask for your fingerprint, face or screen lock: ${Prefs.lockedApps.size}")
            if (Prefs.lockedApps.isNotEmpty() && !OverlayGuard.isAccessibilityEnabled(ctx)) say("App lock is not working now: ShieldLark is off in Android's Accessibility settings.")
            say(if (Prefs.appLockTimeoutSec == 0) "A locked app asks every time." else "A locked app asks again after this many seconds: ${Prefs.appLockTimeoutSec}")
        },
        switches = listOf(Life.yours("lock", "App lock", listOf("app locking", "locking my apps", "lock for my apps"), "applock", "Choose here which apps to lock.", Feature.APP_LOCK) {
            Prefs.lockedApps.isNotEmpty() && OverlayGuard.isAccessibilityEnabled(it) }))

    // ── Behavior ─────────────────────────────────────────────────────

    private fun response(key: String, label: String, names: List<String>, camera: Boolean, on: () -> Boolean, set: () -> Unit) = FeatureSwitch(key, label, names, { on() && (!camera || Life.granted(it, Manifest.permission.CAMERA)) }, { ctx -> when {
        !Licensing.has(Feature.BEHAVIORAL) -> Life.noPlan(Feature.BEHAVIORAL)
        camera && !Life.granted(ctx, Manifest.permission.CAMERA) -> Outcome.NeedsYou("ShieldLark does not have the camera permission, so it cannot take that photo. Allow the camera for ShieldLark in Android's settings, then turn this on here.", "behavioral")
        else -> { set(); TrustManager.saveSettings(); Outcome.Done("It is on now.") }
    } })

    private val behavioral = FeatureLink("behavioral", listOf("behavior lock", "behavior profile", "behavioral profile", "intruder photos"),
        facts = Life.facts(Feature.BEHAVIORAL) {
            val owner = ProfileStore.ownerProfile()
            say(when {
                owner == null -> "You have no behavior profile yet."
                !owner.isReliable -> "ShieldLark is still learning how you use the phone. Samples so far: ${owner.sampleCount}"
                else -> "Your behavior profile is ready. Samples: ${owner.sampleCount}"
            })
            if (BehavioralEngine.running.value) say(when (BehavioralEngine.bestMatch.value.state) {
                BehavioralEngine.MatchState.OWNER -> "The phone is being used the way you use it."
                BehavioralEngine.MatchState.TRUSTED -> "A trusted person was recognized."
                BehavioralEngine.MatchState.UNKNOWN -> "The phone is being used in a way ShieldLark does not know."
                else -> "ShieldLark has not seen enough use to compare yet."
            })
            if (BehavioralEngine.lastEvalMs.value > 0) say("Last compared: ${PersonalAi.time(BehavioralEngine.lastEvalMs.value)}")
            say("Photos taken of unfamiliar use: ${TrustManager.listCaptures().size}")
        },
        switches = listOfNotNull(
            FeatureSwitch("watch", "Behavioral authentication", listOf("behavioral auth", "behavior lock", "behavior check", "behavioural authentication", "behavior watch"), { Prefs.behavioralEnabled },
                { ctx -> when {
                    !Licensing.has(Feature.BEHAVIORAL) -> Life.noPlan(Feature.BEHAVIORAL)
                    ProfileStore.ownerProfile() == null -> Outcome.NeedsYou("Create your profile here first. That also turns it on.", "behavioral")
                    else -> { Life.onMain { BehavioralCollector.setEnabled(ctx, true) }; Outcome.Done("Behavioral authentication is on.") }
                } }),
            response("lock_vault", "Lock the vault on unfamiliar use", listOf("vault lock on unfamiliar use", "locking the vault for strangers"), false, { TrustManager.tier1LockVault }) { TrustManager.tier1LockVault = true },
            response("photo", "Photo on unfamiliar use", listOf("intruder photo", "intruder photos", "photo of strangers"), true, { TrustManager.tier1SilentCapture }) { TrustManager.tier1SilentCapture = true },
            response("lockdown_photo", "Photo on lockdown", listOf("lockdown photo", "lockdown photos"), true, { TrustManager.tier3CameraCapture }) { TrustManager.tier3CameraCapture = true },
            if (!Edition.FULL) null else Life.yours("lockdown_text", "Text my emergency contacts on lockdown", listOf("lockdown texts", "lockdown alert", "texting my contacts on lockdown"), "behavioral",
                "This texts your emergency contacts when an unfamiliar person uses the phone. Turn it on here yourself.", Feature.BEHAVIORAL) { TrustManager.tier3AlertFamily },
        ))

    val all: List<FeatureLink> = listOf(hub, vault, manager, applock, behavioral)
}
