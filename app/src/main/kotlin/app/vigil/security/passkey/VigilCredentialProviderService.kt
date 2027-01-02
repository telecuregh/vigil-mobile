package app.vigil.security.passkey

import app.vigil.security.i18n.tr
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import app.vigil.security.R
import java.time.Instant

/**
 * Vigil as a passkey provider. Android binds this service (only after the person turned Vigil on under "Passwords,
 * passkeys and accounts") whenever an app or browser asks to create or use a passkey, and shows what it returns in
 * its own sign-in sheet. No key is used here: this step only says what Vigil could offer. The work happens in the
 * activity behind the entry the person picks ([PasskeyCreateActivity], [PasskeyGetActivity], [PasskeyUnlockActivity]).
 *
 * Passkeys only. Passwords stay with Vigil's autofill service.
 */
@RequiresApi(34)
class VigilCredentialProviderService : CredentialProviderService() {

    override fun onCreate() {
        super.onCreate()
        Passkeys.ready(this)
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        try {
            callback.onResult(BeginCreateCredentialResponse(createEntries = createEntries(request)))
        } catch (t: Throwable) {
            Passkeys.report("begin-create", t)
            callback.onError(CreateCredentialUnknownException("ShieldLark could not prepare to save a passkey."))
        }
    }

    /** Vigil is offered as a place to save the passkey only when it could really create it. Otherwise it stays out of the sheet. */
    private fun createEntries(request: BeginCreateCredentialRequest): List<CreateEntry> {
        if (request !is BeginCreatePublicKeyCredentialRequest) return emptyList()
        if (!Passkeys.allowed() || Passkeys.blockedFor() != null) return emptyList()
        if (!PasskeyCallers.acceptable(this, request.callingAppInfo)) return emptyList()
        val options = try {
            WebAuthnRequests.parseCreation(request.requestJson).also { PasskeyAuthenticator.requireCreatable(it) }
        } catch (_: PasskeyException) { return emptyList() }
        if (options.rp.id?.let(PasskeyOrigins::isValidRpId) == false) return emptyList()

        val intent = Intent(this, PasskeyCreateActivity::class.java)
        val pending = PendingIntent.getActivity(this, REQUEST_CREATE, intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val entry = CreateEntry.Builder("ShieldLark vault", pending)
            .setDescription(tr("The passkey is saved in your encrypted vault."))
            .setIcon(Icon.createWithResource(this, R.drawable.ic_shield))
        if (Passkeys.vaultUnlocked()) {
            entry.setPublicKeyCredentialCount(Passkeys.saved().size)
            Passkeys.rememberCount(this)
        }
        return listOf(entry.build())
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        try {
            callback.onResult(signInResponse(request))
        } catch (t: Throwable) {
            Passkeys.report("begin-get", t)
            callback.onError(GetCredentialUnknownException("ShieldLark could not look up your passkeys."))
        }
    }

    private fun signInResponse(request: BeginGetCredentialRequest): BeginGetCredentialResponse {
        val nothing = BeginGetCredentialResponse()
        if (request.beginGetCredentialOptions.none { it is BeginGetPublicKeyCredentialOption }) return nothing
        if (!Passkeys.allowed() || Passkeys.blockedFor() != null) return nothing
        if (!PasskeyCallers.acceptable(this, request.callingAppInfo)) return nothing
        if (!Passkeys.vaultExists()) return nothing
        if (!Passkeys.vaultUnlocked()) {
            // A locked vault cannot say which sites it has passkeys for. Offer to unlock, unless it is certain there
            // are none at all, in which case an "Unlock Vigil" row in every sign-in sheet would only be noise.
            if (Passkeys.knownEmpty(this)) return nothing
            val intent = Intent(this, PasskeyUnlockActivity::class.java)
            val pending = PendingIntent.getActivity(this, REQUEST_UNLOCK, intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            return BeginGetCredentialResponse(authenticationActions = listOf(AuthenticationAction("Unlock ShieldLark to use your passkeys", pending)))
        }
        Passkeys.rememberCount(this)
        return BeginGetCredentialResponse(credentialEntries = PasskeyEntries.forSignIn(this, request))
    }

    /** Vigil keeps no "last chosen account" or other per-app sign-in state, so there is nothing to clear. */
    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }

    private companion object {
        const val REQUEST_CREATE = 0x504B01
        const val REQUEST_UNLOCK = 0x504B02
    }
}

/** The rows Android shows for a sign-in: one per saved passkey that belongs to the site being signed in to. */
@RequiresApi(34)
internal object PasskeyEntries {
    const val EXTRA_ITEM_ID = "app.vigil.security.passkey.ITEM_ID"

    fun forSignIn(ctx: Context, request: BeginGetCredentialRequest): List<CredentialEntry> {
        // A request without a site id means "the site of the page that is asking", which only a browser can have.
        val pageHost = (PasskeyCallers.resolve(ctx, request.callingAppInfo) as? PasskeyCaller.Web)?.let { PasskeyOrigins.hostOfWebOrigin(it.origin) }
        val usable = Passkeys.usable()
        val entries = ArrayList<CredentialEntry>()
        for (option in request.beginGetCredentialOptions) {
            if (option !is BeginGetPublicKeyCredentialOption) continue
            val options = try { WebAuthnRequests.parseAssertion(option.requestJson) } catch (_: PasskeyException) { continue }
            val rpId = (options.rpId ?: pageHost)?.takeIf(PasskeyOrigins::isValidRpId) ?: continue
            val matching = PasskeyMatch.forSignIn(usable.mapNotNull { it.passkey }, rpId, options.allowCredentials)
            val beingReplaced = matching.flatMapTo(HashSet()) { it.replaces }
            for (saved in usable) {
                val passkey = saved.passkey ?: continue
                if (passkey !in matching) continue
                val entry = PublicKeyCredentialEntry.Builder(ctx, passkey.accountLabel, pendingIntent(ctx, saved.item.id), option)
                    .setIcon(Icon.createWithResource(ctx, R.drawable.ic_shield))
                passkey.userDisplayName.takeIf { it.isNotBlank() && it != passkey.accountLabel }?.let { entry.setDisplayName(it) }
                // Two rows for one account, until the new passkey is known to work: say which is which.
                if (passkey.replaces.isNotEmpty()) entry.setDisplayName("New passkey") else if (saved.item.id in beingReplaced) entry.setDisplayName("Earlier passkey")
                if (passkey.lastUsed > 0) entry.setLastUsedTime(Instant.ofEpochMilli(passkey.lastUsed))
                entries += entry.build()
            }
        }
        return entries
    }

    /**
     * Each passkey gets its own pending intent (the item id is part of the intent's identity). It must be mutable so
     * Android can attach the full request when the person picks the row. It names the activity explicitly, so what
     * Android adds cannot send it anywhere else.
     */
    private fun pendingIntent(ctx: Context, itemId: String): PendingIntent {
        val intent = Intent(ctx, PasskeyGetActivity::class.java)
            .setData(Uri.fromParts("vigil-passkey", itemId, null))
            .putExtra(EXTRA_ITEM_ID, itemId)
        return PendingIntent.getActivity(ctx, itemId.hashCode(), intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }
}
