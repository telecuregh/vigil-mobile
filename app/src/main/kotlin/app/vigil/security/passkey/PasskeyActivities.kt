package app.vigil.security.passkey

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import androidx.activity.OnBackPressedCallback
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.annotation.RequiresApi
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import app.vigil.security.i18n.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.exceptions.domerrors.ConstraintError
import androidx.credentials.exceptions.domerrors.DomError
import androidx.credentials.exceptions.domerrors.EncodingError
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotAllowedError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.domerrors.UnknownError as DomUnknownError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.ui.MainActivity
import app.vigil.security.ui.theme.VigilTheme
import app.vigil.security.vault.VaultStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private fun PasskeyError.dom(): DomError = when (this) {
    PasskeyError.ENCODING -> EncodingError()
    PasskeyError.NOT_SUPPORTED -> NotSupportedError()
    PasskeyError.CONSTRAINT -> ConstraintError()
    PasskeyError.INVALID_STATE -> InvalidStateError()
    PasskeyError.SECURITY -> SecurityError()
    PasskeyError.NOT_ALLOWED -> NotAllowedError()
    PasskeyError.UNKNOWN -> DomUnknownError()
}

/** Where one of the passkey screens is in its work. */
internal sealed interface FlowStep {
    /** Something is being checked or written; [text] says what. */
    data class Busy(val text: String) : FlowStep

    /** Everything checked out; waiting for the person to say yes (creating a passkey only). */
    data object Ready : FlowStep

    /** The vault is locked and has to be unlocked, which also proves who is holding the phone. */
    data object Unlock : FlowStep

    /** The vault is open; the person confirms it is them with the phone's screen lock. */
    data object Verify : FlowStep

    /**
     * The request stops here. [onClose] returns the outcome to Android; [onRetry] is offered when trying again can
     * help, and [openVigil] when the fix is inside the app.
     */
    class Stopped(val title: String, val text: String, val onClose: () -> Unit, val onRetry: (() -> Unit)? = null, val openVigil: Boolean = false) : FlowStep
}

/**
 * What the three passkey screens have in common. Each is started by Android (never by another app: none is exported)
 * through the pending intent behind a row in its sign-in sheet, and each must hand Android a result before closing:
 * a response, an error the calling app can understand, or "cancelled", which brings Android's sheet back.
 *
 * The screens cannot be recorded or drawn over, and they do nothing until the person has been verified.
 */
@RequiresApi(34)
abstract class PasskeyFlowActivity : FragmentActivity() {
    internal var step by mutableStateOf<FlowStep>(FlowStep.Busy("Checking the request…"))
    private var whenAuthorized: (() -> Unit)? = null

    /** The line under the heading while the person unlocks or confirms, e.g. "to sign in to example.com as alice". */
    protected abstract val purpose: String
    protected abstract val heading: String

    /** Reads the request Android attached and decides the first step. Runs once, before anything is shown. */
    protected abstract fun begin()

    /** The details of the request (site, account, who asked), shown on every step so the person always sees them. */
    @Composable protected abstract fun Details()

    /** The extra control for [FlowStep.Ready], if this screen has that step. */
    @Composable protected open fun ReadyControls() {}

    /** Returns [error] to the app or browser that asked, in its own terms. */
    protected abstract fun deliverError(error: PasskeyError, message: String)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        OverlayGuard.harden(this)
        Passkeys.ready(this)
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() = cancel()
        })
        try { begin() } catch (t: Throwable) { Passkeys.report("flow-begin", t); stop(PasskeyError.UNKNOWN, "ShieldLark could not read the request.") }
        setContent {
            VigilTheme {
                val current = step
                PasskeyFrame(heading, onCancel = if (current is FlowStep.Stopped) null else ::cancel) {
                    Details()
                    when (current) {
                        is FlowStep.Busy -> PasskeyBusy(current.text)
                        FlowStep.Ready -> ReadyControls()
                        FlowStep.Unlock -> VaultUnlockPanel("Unlock your vault $purpose.", onUnlocked = ::proceed)
                        FlowStep.Verify -> VerifyPanel("Confirm it's you $purpose.", onVerified = ::proceed)
                        is FlowStep.Stopped -> {
                            Text(current.title, style = MaterialTheme.typography.titleMedium)
                            Text(current.text, style = MaterialTheme.typography.bodyMedium)
                            current.onRetry?.let { retry -> Button(onClick = retry, modifier = Modifier.fillMaxWidth()) { Text("Try again") } }
                            if (current.openVigil) Button(onClick = ::openVigil, modifier = Modifier.fillMaxWidth()) { Text("Open ShieldLark") }
                            OutlinedButton(onClick = current.onClose, modifier = Modifier.fillMaxWidth()) { Text("Close") }
                        }
                    }
                }
            }
        }
    }

    /** The plan and trusted-person checks every request passes first. False means the request was stopped. */
    protected fun permitted(): Boolean {
        if (!Passkeys.allowed()) {
            stop(PasskeyError.NOT_ALLOWED, "Passkeys are part of ShieldLark's vault, which this phone's plan does not include. Open ShieldLark to see the plans.", title = "Not included in your plan", openVigil = true)
            return false
        }
        Passkeys.blockedFor()?.let { name ->
            stop(PasskeyError.NOT_ALLOWED, "ShieldLark recognized $name from how the phone is being used, and $name's profile does not allow the vault. The owner can open ShieldLark and confirm it's them.", title = "$name can't use passkeys", openVigil = true)
            return false
        }
        return true
    }

    /**
     * Gets the vault open and the person verified, then runs [then]. Nothing is ever unlocked silently: a locked
     * vault needs the master password or the enrolled biometric, and an open one still needs the screen lock.
     * [allowRecent] lets a verification given seconds ago in this same sign-in count (see [PasskeySession]).
     */
    protected fun authorize(allowRecent: Boolean, then: () -> Unit) {
        whenAuthorized = then
        when {
            !Passkeys.vaultExists() -> step = FlowStep.Stopped(
                "Set up your vault first",
                "ShieldLark keeps passkeys in its encrypted vault, and there is no vault on this phone yet. Open ShieldLark, create your vault, then come back and try again.",
                onClose = ::cancel, openVigil = true)
            !Passkeys.vaultUnlocked() -> step = FlowStep.Unlock
            allowRecent && PasskeySession.consumeRecentVerification() -> then()
            else -> step = FlowStep.Verify
        }
    }

    /** Called once the person has unlocked or confirmed. The vault can auto-lock while a prompt is up, so look again. */
    private fun proceed() {
        if (!Passkeys.vaultUnlocked()) { step = FlowStep.Unlock; return }
        VaultStore.touch()
        whenAuthorized?.invoke()
    }

    /** Runs the last part (key work and writing the vault) off the main thread, with every failure turned into a plain stop. */
    protected fun finishOffMain(busy: String, work: () -> Unit) {
        step = FlowStep.Busy(busy)
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.Default) { work() }
            } catch (e: CancellationException) {
                throw e   // the screen is going away; not a failure
            } catch (e: PasskeyException) {
                stop(e.error, e.message ?: "ShieldLark could not finish.")
            } catch (t: Throwable) {
                Passkeys.report("flow-finish", t)
                stop(PasskeyError.UNKNOWN, "Something went wrong and nothing was changed. Try again.")
            }
        }
    }

    /** Shows why the request cannot go on; closing the screen then reports [error] to whoever asked. */
    protected fun stop(error: PasskeyError, message: String, title: String = "ShieldLark can't do this", openVigil: Boolean = false) {
        step = FlowStep.Stopped(title, message, onClose = { deliverError(error, message) }, openVigil = openVigil)
    }

    /** Hands [data] back to Android as the outcome (a response or an error) and closes. */
    protected fun deliver(fill: (Intent) -> Unit) {
        val data = Intent()
        fill(data)
        runOnUiThread { setResult(Activity.RESULT_OK, data); finish() }
    }

    /** Closes without an answer. Android shows its sheet again, so the person can pick something else. */
    protected fun cancel() {
        setResult(Activity.RESULT_CANCELED)
        finish()
    }

    private fun openVigil() {
        startActivity(Intent(this, MainActivity::class.java).putExtra("route", if (Passkeys.allowed()) "vault" else "license").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        cancel()
    }

    /** The checks on who is asking and for which site, shared by creating and signing in. Null means stopped. */
    protected fun resolveSite(caller: PasskeyCaller, requestedRpId: String?): String? {
        if (caller is PasskeyCaller.Refused) { stop(PasskeyError.SECURITY, caller.message); return null }
        val rpId = requestedRpId ?: (caller as? PasskeyCaller.Web)?.let { PasskeyOrigins.hostOfWebOrigin(it.origin) }
        if (rpId == null) { stop(PasskeyError.SECURITY, "The request does not say which website the passkey is for."); return null }
        if (!PasskeyOrigins.isValidRpId(rpId)) { stop(PasskeyError.SECURITY, "\"$rpId\" is not a website address a passkey can belong to."); return null }
        return rpId
    }

    /**
     * For an app (not a browser): asks the website whether the app is one of its own, then runs [then]. A browser on
     * Vigil's list has done the matching check itself, so [then] runs at once.
     */
    protected fun checkAppBelongsToSite(caller: PasskeyCaller, rpId: String, then: () -> Unit) {
        val app = caller as? PasskeyCaller.App ?: return then()
        val name = PasskeyCallers.label(this, app.packageName)
        step = FlowStep.Busy("Asking $rpId whether $name is one of its apps…")
        lifecycleScope.launch {
            val outcome = try { PasskeyLinks.verify(this@PasskeyFlowActivity, rpId, app) } catch (e: CancellationException) { throw e } catch (t: Throwable) { Passkeys.report("links", t); AssetLinkChecker.Outcome.UNREACHABLE }
            when (outcome) {
                AssetLinkChecker.Outcome.LINKED -> then()
                AssetLinkChecker.Outcome.NOT_LINKED -> stop(PasskeyError.SECURITY,
                    "$rpId does not list $name as one of its apps, so ShieldLark will not use a passkey for $rpId there. If you trust this app, tell its maker that it is not linked to the website.",
                    title = "This app is not linked to $rpId")
                AssetLinkChecker.Outcome.UNREACHABLE -> step = FlowStep.Stopped(
                    "Couldn't reach $rpId",
                    "ShieldLark has to ask $rpId whether $name is one of its apps, and could not get an answer. Check your internet connection and try again.",
                    onClose = ::cancel, onRetry = { checkAppBelongsToSite(caller, rpId, then) })
            }
        }
    }

    /** The client data for this request, and the hash the signature must cover. */
    protected class ClientDataParts(val json: ByteArray, val hash: ByteArray)

    /**
     * A listed browser writes the client data itself and gives Vigil its hash; Vigil's own copy then only fills the
     * slot in the response (the browser swaps in the real one). For an app, Vigil's copy is the real one, and a hash
     * the app supplied is ignored: honoring it would let an app have a passkey sign a statement of the app's choosing,
     * such as one that claims a website's address.
     */
    protected fun clientData(type: String, challenge: ByteArray, caller: PasskeyCaller, suppliedHash: ByteArray?): ClientDataParts = when (caller) {
        is PasskeyCaller.Web -> {
            val json = ClientData.serialize(type, challenge, caller.origin, null)
            if (suppliedHash != null && suppliedHash.size != 32) throw PasskeyException(PasskeyError.ENCODING, "The browser sent a client data hash of the wrong length.")
            ClientDataParts(json, suppliedHash ?: ClientData.hash(json))
        }
        is PasskeyCaller.App -> ClientData.serialize(type, challenge, caller.origin, caller.packageName).let { ClientDataParts(it, ClientData.hash(it)) }
        is PasskeyCaller.Refused -> throw PasskeyException(PasskeyError.SECURITY, caller.message)
    }

    protected fun requesterLine(caller: PasskeyCaller): String = when (caller) {
        is PasskeyCaller.Web -> PasskeyCallers.label(this, caller.packageName) + " (browser)"
        is PasskeyCaller.App -> PasskeyCallers.label(this, caller.packageName) + " (app)"
        is PasskeyCaller.Refused -> "Unknown"
    }
}

/** Creates a passkey for a site and saves it in the vault, after showing the site and account and verifying the person. */
@RequiresApi(34)
class PasskeyCreateActivity : PasskeyFlowActivity() {
    private var options: CreationOptions? = null
    private var caller: PasskeyCaller = PasskeyCaller.Refused("")
    private var rpId: String = ""
    private var suppliedHash: ByteArray? = null

    override val heading = "Create a passkey"
    override val purpose get() = "to create a passkey for $rpId"

    override fun begin() {
        val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) ?: return cancel()
        val call = request.callingRequest as? CreatePublicKeyCredentialRequest
            ?: return stop(PasskeyError.NOT_SUPPORTED, "ShieldLark saves passkeys only. Passwords are handled by ShieldLark's autofill.")
        if (!permitted()) return
        val parsed = try {
            WebAuthnRequests.parseCreation(call.requestJson).also { PasskeyAuthenticator.requireCreatable(it) }
        } catch (e: PasskeyException) { return stop(e.error, e.message ?: "The request could not be read.") }
        options = parsed
        caller = PasskeyCallers.resolve(this, request.callingAppInfo)
        rpId = resolveSite(caller, parsed.rp.id) ?: return
        suppliedHash = call.clientDataHash
        checkAppBelongsToSite(caller, rpId) { step = FlowStep.Ready }
    }

    @Composable override fun Details() {
        val o = options ?: return
        PasskeyDetail("Website", if (o.rp.name.isBlank() || o.rp.name == rpId) rpId else "${o.rp.name} ($rpId)")
        PasskeyDetail("Account", listOf(o.user.name, o.user.displayName).filter { it.isNotBlank() }.distinct().joinToString(" · ").ifBlank { "No account name given" })
        PasskeyDetail("Asked by", requesterLine(caller))
    }

    @Composable override fun ReadyControls() {
        // Only an open vault can say so; when it is locked the person hears it in the activity log instead.
        val held = remember { options?.let { o -> PasskeyMatch.sameAccount(Passkeys.usable().mapNotNull { it.passkey }, rpId, o.user.id).firstOrNull() } }
        if (held != null) Text("This replaces your current passkey for ${held.accountLabel} at $rpId. ShieldLark keeps the current one until the new one has worked, so you can still sign in if something goes wrong.", style = MaterialTheme.typography.bodyMedium)
        Text("The passkey will be saved in your encrypted vault. Next time you can sign in to $rpId without a password.", style = MaterialTheme.typography.bodyMedium)
        Button(onClick = { authorize(allowRecent = false) { create() } }, modifier = Modifier.fillMaxWidth()) { Text("Create passkey") }
    }

    private fun create() = finishOffMain("Saving the passkey in your vault…") {
        val o = options ?: throw PasskeyException(PasskeyError.UNKNOWN, "The request is no longer available.")
        val saved = Passkeys.usable()
        // The site lists the passkeys it already has for this account. If Vigil holds one of them, a second one must
        // not be made. The person has confirmed by now, which is when the specification allows saying so.
        if (PasskeyMatch.excluded(saved.mapNotNull { it.passkey }, rpId, o.excludeCredentials) != null)
            throw PasskeyException(PasskeyError.INVALID_STATE, "ShieldLark already has a passkey for this account at $rpId. Sign in with that one instead.")
        val sameAccount = PasskeyMatch.sameAccount(saved.mapNotNull { it.passkey }, rpId, o.user.id).map { old -> saved.first { it.passkey === old }.item.id }
        val client = clientData(ClientData.TYPE_CREATE, o.challenge, caller, suppliedHash)
        val registration = PasskeyAuthenticator.register(o, rpId, client.json, Passkeys.backedUp(), System.currentTimeMillis())
        // Saved first, answered second: a site must never hold a passkey that Vigil failed to keep.
        if (!Passkeys.store(this, registration.passkey.replacing(sameAccount)))
            throw PasskeyException(PasskeyError.UNKNOWN, "ShieldLark could not save the passkey in your vault, so none was created. " + (VaultStore.lastError ?: "Try again."))
        deliver { PendingIntentHandler.setCreateCredentialResponse(it, CreatePublicKeyCredentialResponse(registration.responseJson)) }
    }

    override fun deliverError(error: PasskeyError, message: String) =
        deliver { PendingIntentHandler.setCreateCredentialException(it, CreatePublicKeyCredentialDomException(error.dom(), message)) }
}

/** Signs in with the passkey the person picked in Android's sheet. */
@RequiresApi(34)
class PasskeyGetActivity : PasskeyFlowActivity() {
    private var options: AssertionOptions? = null
    private var caller: PasskeyCaller = PasskeyCaller.Refused("")
    private var rpId: String = ""
    private var suppliedHash: ByteArray? = null
    private var itemId: String = ""
    /** The account name, known only once the vault is open. */
    private var account by mutableStateOf("")

    override val heading = "Sign in with a passkey"
    override val purpose get() = if (account.isBlank()) "to sign in to $rpId" else "to sign in to $rpId as $account"

    override fun begin() {
        val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return cancel()
        val option = request.credentialOptions.firstNotNullOfOrNull { it as? GetPublicKeyCredentialOption }
            ?: return stop(PasskeyError.NOT_SUPPORTED, "ShieldLark signs in with passkeys only. Passwords are handled by ShieldLark's autofill.")
        itemId = intent.getStringExtra(PasskeyEntries.EXTRA_ITEM_ID) ?: return cancel()
        if (!permitted()) return
        val parsed = try { WebAuthnRequests.parseAssertion(option.requestJson) } catch (e: PasskeyException) { return stop(e.error, e.message ?: "The request could not be read.") }
        options = parsed
        caller = PasskeyCallers.resolve(this, request.callingAppInfo)
        rpId = resolveSite(caller, parsed.rpId) ?: return
        suppliedHash = option.clientDataHash
        showAccount()
        // Picking the row in Android's sheet was the "yes". What is left is proving it was the owner who picked it.
        checkAppBelongsToSite(caller, rpId) { authorize(allowRecent = true) { showAccount(); signIn() } }
    }

    private fun showAccount() { Passkeys.find(itemId)?.passkey?.let { account = it.accountLabel } }

    @Composable override fun Details() {
        if (rpId.isEmpty()) return
        PasskeyDetail("Website", rpId)
        if (account.isNotBlank()) PasskeyDetail("Account", account)
        PasskeyDetail("Asked by", requesterLine(caller))
    }

    private fun signIn() = finishOffMain("Signing in…") {
        val o = options ?: throw PasskeyException(PasskeyError.UNKNOWN, "The request is no longer available.")
        val saved = Passkeys.find(itemId)
        val passkey = saved?.passkey
        if (saved == null || passkey == null) {
            deliver { PendingIntentHandler.setGetCredentialException(it, NoCredentialException("That passkey is no longer in ShieldLark's vault.")) }
            return@finishOffMain
        }
        // A passkey answers only for the exact site it was made for, and only if the site accepts it.
        if (PasskeyMatch.forSignIn(listOf(passkey), rpId, o.allowCredentials).isEmpty())
            throw PasskeyException(PasskeyError.NOT_ALLOWED, "That passkey does not belong to $rpId, so ShieldLark did not use it.")
        val client = clientData(ClientData.TYPE_GET, o.challenge, caller, suppliedHash)
        val assertion = PasskeyAuthenticator.assert(passkey, client.json, client.hash, Passkeys.backedUp())
        val now = System.currentTimeMillis()
        val recorded = Passkeys.recordUse(this, saved.item, assertion.signCount, now, PasskeyMatch.accepted(passkey, o.allowCredentials, now))
        // A counter that is running must be stored before the signature leaves: sending the same number twice looks
        // like a copied key to the site. Vigil's own passkeys do not count, so for them a failed note of the time is harmless.
        if (!recorded && assertion.signCount > 0)
            throw PasskeyException(PasskeyError.UNKNOWN, "ShieldLark could not update your vault, so it did not sign in. " + (VaultStore.lastError ?: "Try again."))
        deliver { PendingIntentHandler.setGetCredentialResponse(it, GetCredentialResponse(PublicKeyCredential(assertion.responseJson))) }
    }

    override fun deliverError(error: PasskeyError, message: String) =
        deliver { PendingIntentHandler.setGetCredentialException(it, GetPublicKeyCredentialDomException(error.dom(), message)) }
}

/**
 * Opened from "Unlock Vigil to use your passkeys" in Android's sheet. After the vault is unlocked it hands Android
 * the passkeys that match, and Android shows its sheet again with them.
 */
@RequiresApi(34)
class PasskeyUnlockActivity : PasskeyFlowActivity() {
    override val heading = "Unlock ShieldLark"
    override val purpose = "to see your passkeys for this sign-in"

    override fun begin() {
        if (PendingIntentHandler.retrieveBeginGetCredentialRequest(intent) == null) return cancel()
        if (!permitted()) return
        if (!Passkeys.vaultExists()) return cancel()
        // If the vault was opened in the meantime there is nothing to unlock: the rows only name accounts, and using
        // one still asks for the screen lock.
        if (Passkeys.vaultUnlocked()) return offerPasskeys()
        authorize(allowRecent = false) {
            PasskeySession.markVerified()
            offerPasskeys()
        }
    }

    private fun offerPasskeys() {
        val request = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent) ?: return cancel()
        if (!PasskeyCallers.acceptable(this, request.callingAppInfo)) return cancel()
        Passkeys.rememberCount(this)
        val entries = PasskeyEntries.forSignIn(this, request)
        val finish = { deliver { PendingIntentHandler.setBeginGetCredentialResponse(it, BeginGetCredentialResponse(credentialEntries = entries)) } }
        if (entries.isEmpty()) {
            step = FlowStep.Stopped("No passkey for this site", "Your vault is unlocked, but ShieldLark has no passkey for the site or app you are signing in to.", onClose = finish)
        } else finish()
    }

    @Composable override fun Details() {}

    /** An unlock screen has no error of its own to report; closing simply returns to Android's sheet. */
    override fun deliverError(error: PasskeyError, message: String) = cancel()
}
