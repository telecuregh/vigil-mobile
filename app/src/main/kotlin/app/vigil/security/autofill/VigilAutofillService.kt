package app.vigil.security.autofill

import app.vigil.security.i18n.tr
import android.app.PendingIntent
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.service.autofill.AutofillService
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.widget.Toast
import app.vigil.security.core.CrashReporter
import app.vigil.security.vault.AutofillHelper
import app.vigil.security.vault.VaultStore
import java.util.concurrent.Executors

/**
 * Password-manager autofill.
 *
 * While the vault is locked this offers one line, "Unlock Vigil", which opens Vigil's own screen; the vault is never
 * opened from here. Who is asking, and what they may be offered, is decided in [AutofillPolicy]: a website counts only
 * when a browser on the trusted list reports it, and any other app is known by its package and signing certificate.
 * Screens that Vigil cannot identify get nothing at all.
 */
class VigilAutofillService : AutofillService() {
    private val worker = Executors.newSingleThreadExecutor()

    override fun onDestroy() { worker.shutdown(); super.onDestroy() }

    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        worker.execute {
            // Never crash the app being filled; offering nothing is the safe failure.
            val response = try { if (cancellationSignal.isCanceled) null else respond(request) } catch (e: Exception) { CrashReporter.recordCaught("Autofill", e); null }
            if (!cancellationSignal.isCanceled) runCatching { callback.onSuccess(response) }
        }
    }

    private fun respond(request: FillRequest): FillResponse? {
        if (!AutofillContext.allowed() || !AutofillContext.vaultReady(this)) return null
        val structure = request.fillContexts.lastOrNull()?.structure ?: return null
        // Android itself stamps this name on the structure; the app cannot choose it.
        val pkg = structure.activityComponent?.packageName ?: return null
        if (pkg == packageName || pkg == "android" || pkg == "com.android.systemui") return null
        val screen = AutofillHelper.screen(pkg, AutofillHelper.extractFields(structure))?.withoutValues() ?: return null
        val unlocked = VaultStore.unlocked.value
        return AutofillHelper.buildFillResponse(this, screen, AutofillContext.target(this, screen), unlocked, if (unlocked) VaultStore.items.value else emptyList(), request.clientState)
    }

    /** Runs only after the person tapped Save in Android's own question. */
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        worker.execute {
            try { save(request, callback) } catch (e: Exception) {
                CrashReporter.recordCaught("AutofillSave", e)
                runCatching { callback.onFailure("ShieldLark could not save this login.") }
            }
        }
    }

    private fun save(request: SaveRequest, callback: SaveCallback) {
        if (!AutofillContext.allowed() || !AutofillContext.vaultReady(this)) return callback.onFailure("Autofill is off in ShieldLark, so this login was not saved.")
        val typed = AutofillHelper.typedLogin(request.fillContexts) ?: return callback.onFailure("ShieldLark could not read the password from this screen. Add the login in the vault instead.")
        val target = AutofillContext.target(this, typed.screen)
        if (typed.screen.packageName == packageName || target is AutofillPolicy.Target.Unknown) return callback.onFailure("ShieldLark could not tell which site or app this is, so it did not save the login.")
        if (VaultStore.unlocked.value) when (AutofillSaver.plan(this, typed, target)) {
            AutofillPolicy.SavePlan.AlreadySaved -> { callback.onSuccess(); return say("This login is already in your vault.") }
            AutofillPolicy.SavePlan.New -> {
                if (AutofillSaver.saveNew(this, typed, target)) { callback.onSuccess(); say("Saved to your ShieldLark vault.") }
                else callback.onFailure(VaultStore.lastError ?: "ShieldLark could not save this login.")
                return
            }
            else -> Unit   // Changing or linking something already saved needs one more yes.
        }
        val intent = AutofillAuthActivity.intent(this, AutofillAuthActivity.MODE_SAVE).putExtra(AutofillAuthActivity.EXTRA_TOKEN, PendingSaves.put(typed))
        callback.onSuccess(PendingIntent.getActivity(this, java.security.SecureRandom().nextInt(), intent, PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE).intentSender)
    }

    private fun say(text: String) { Handler(Looper.getMainLooper()).post { Toast.makeText(applicationContext, tr(text), Toast.LENGTH_SHORT).show() } }
}
