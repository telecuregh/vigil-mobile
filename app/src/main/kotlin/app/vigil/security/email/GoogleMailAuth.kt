package app.vigil.security.email

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import com.google.android.gms.auth.api.identity.AuthorizationRequest
import com.google.android.gms.auth.api.identity.AuthorizationResult
import com.google.android.gms.auth.api.identity.Identity
import com.google.android.gms.common.ConnectionResult
import com.google.android.gms.common.GoogleApiAvailability
import com.google.android.gms.common.api.ApiException
import com.google.android.gms.common.api.CommonStatusCodes
import com.google.android.gms.common.api.Scope
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

/**
 * Gmail sign-in through Google Play services' account picker (the same one Android apps use).
 * Asks only for gmail.readonly: Vigil can read mail to check it, and cannot send, delete or change anything.
 * No browser, no client secret: Google matches this app by package name + signing certificate.
 */
object GoogleMailAuth {
    const val GMAIL_READONLY = "https://www.googleapis.com/auth/gmail.readonly"

    sealed class Outcome {
        data class Token(val accessToken: String) : Outcome()
        data class NeedsUser(val pendingIntent: PendingIntent) : Outcome()
        data class Failed(val message: String) : Outcome()
    }

    fun available(ctx: Context): Boolean =
        runCatching { GoogleApiAvailability.getInstance().isGooglePlayServicesAvailable(ctx) == ConnectionResult.SUCCESS }.getOrDefault(false)

    private fun request(email: String?) = AuthorizationRequest.builder()
        .setRequestedScopes(listOf(Scope(GMAIL_READONLY), Scope("email")))
        .apply { if (email != null) setAccount(android.accounts.Account(email, "com.google")) }
        .build()

    private fun fromResult(r: AuthorizationResult): Outcome {
        val pi = r.pendingIntent
        if (r.hasResolution() && pi != null) return Outcome.NeedsUser(pi)
        val t = r.accessToken
        return if (!t.isNullOrBlank()) Outcome.Token(t) else Outcome.Failed("Google returned no access")
    }

    /** Silent when access was already granted; otherwise returns [Outcome.NeedsUser] to show Google's consent sheet. */
    suspend fun authorize(ctx: Context, email: String? = null): Outcome {
        if (!available(ctx)) return Outcome.Failed("Google Play services is missing or out of date on this phone")
        return suspendCancellableCoroutine { cont ->
            Identity.getAuthorizationClient(ctx.applicationContext).authorize(request(email))
                .addOnSuccessListener { if (cont.isActive) cont.resume(fromResult(it)) }
                .addOnFailureListener { if (cont.isActive) cont.resume(Outcome.Failed(explain(it))) }
        }
    }

    /** Android's own list of the Google accounts on this phone, with "Add account". Gives back only the chosen address. */
    fun chooser(): Intent = android.accounts.AccountManager.newChooseAccountIntent(null, null, arrayOf("com.google"), null, null, null, null)
    fun chosen(data: Intent?): String? = data?.getStringExtra(android.accounts.AccountManager.KEY_ACCOUNT_NAME)

    /** Result of Google's consent sheet. */
    fun fromIntent(ctx: Context, data: Intent?): Outcome = runCatching {
        fromResult(Identity.getAuthorizationClient(ctx.applicationContext).getAuthorizationResultFromIntent(data))
    }.getOrElse { Outcome.Failed(explain(it)) }

    fun explain(e: Throwable): String {
        val code = (e as? ApiException)?.statusCode
        return when (code) {
            CommonStatusCodes.DEVELOPER_ERROR ->
                "Google does not recognize this copy of ShieldLark (error 10). The Android OAuth client in Google Cloud must list package app.vigil.security and this build's SHA-1 signing fingerprint."
            CommonStatusCodes.CANCELED, 16 -> "Sign-in was canceled"
            CommonStatusCodes.NETWORK_ERROR -> "No connection to Google. Check the internet and try again."
            CommonStatusCodes.SIGN_IN_REQUIRED -> "Add a Google account to this phone first (Settings > Passwords & accounts)"
            null -> e.message ?: "Google sign-in failed"
            else -> "Google sign-in failed (code $code)" + (e.message?.let { ": $it" } ?: "")
        }
    }
}
