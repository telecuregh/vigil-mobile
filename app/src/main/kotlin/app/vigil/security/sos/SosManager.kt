package app.vigil.security.sos

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import androidx.core.content.ContextCompat
import app.vigil.security.core.Prefs

/**
 * SOS emergency button (task #18). Free, safety-critical — same tier as overlay guard and
 * ransomware detection. Primary action is an SMS burst to the user's own chosen contacts (never
 * 911/emergency services directly — this app has no way to verify it's not a false trigger, and a
 * misdialed emergency call has real consequences); calling a contact is a separate, explicit action.
 */
object SosManager {
    fun hasPermissions(ctx: Context) = ContextCompat.checkSelfPermission(ctx, Manifest.permission.SEND_SMS) == PackageManager.PERMISSION_GRANTED

    fun hasLocationPermission(ctx: Context) =
        ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED ||
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED

    fun hasCallPermission(ctx: Context) = ContextCompat.checkSelfPermission(ctx, Manifest.permission.CALL_PHONE) == PackageManager.PERMISSION_GRANTED

    /** Returns a dialable number ("+" and digits only, 7 to 15 digits) or null if the input is not a phone number. */
    fun normalizeNumber(raw: String): String? {
        val t = raw.trim()
        if (t.removePrefix("+").any { it !in '0'..'9' && it !in "-() ." }) return null
        val digits = t.filter { it.isDigit() }
        if (digits.length !in 7..15) return null
        return (if (t.startsWith("+")) "+" else "") + digits
    }

    /** Sends the configured message (plus a location link, if allowed and available) to every SOS contact. Returns at once; [SosSender.results] says what became of it. */
    fun start(ctx: Context, source: SosSource): Long =
        SosSender.start(ctx) { SosRequest(source, Prefs.sosMessage, Prefs.sosContacts, wantsPlace = Prefs.sosShareLocation) }

    /** The same, and waits for Android's answers. A failure when nobody could be texted at all. */
    suspend fun trigger(ctx: Context): Result<SosResult> = SosSender.result(start(ctx, SosSource.BUTTON), 30_000).let { r ->
        if (r.failed == r.total) Result.failure(IllegalStateException(SosWords.status(r))) else Result.success(r) }

    /** Explicit, separate action: dial one contact. Places the call directly only if CALL_PHONE is granted;
     *  otherwise opens the dialer pre-filled (the user taps Call), which needs no permission. */
    fun callIntent(ctx: Context, number: String): Intent =
        Intent(if (hasCallPermission(ctx)) Intent.ACTION_CALL else Intent.ACTION_DIAL, Uri.parse("tel:${Uri.encode(number)}"))
}
