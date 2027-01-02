package app.vigil.security.passkey

import android.content.Context
import androidx.annotation.RequiresApi
import androidx.credentials.provider.CallingAppInfo
import app.vigil.security.core.PrivateRecords
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/** Who asked Android for a passkey, after Vigil's own checks. */
sealed class PasskeyCaller {
    /** A browser Vigil trusts, asking on behalf of the website at [origin]. */
    class Web(val packageName: String, val origin: String) : PasskeyCaller()

    /** An app asking for itself. [origin] is its "android:apk-key-hash:" identity, [signers] its certificates. */
    class App(val packageName: String, val origin: String, val signers: AppSigners) : PasskeyCaller()

    /** A caller Vigil will not serve. [message] says why in plain words. */
    class Refused(val message: String) : PasskeyCaller()
}

/**
 * Works out who is asking. What each party is responsible for:
 *
 * - Android tells the provider, reliably, which package called and how it is signed. It does not check that the
 *   package has any right to the site named in the request.
 * - Any app may also hand Android a web origin: the permission for it (CREDENTIAL_MANAGER_SET_ORIGIN) is granted to
 *   whoever asks. So an origin counts only when the package and its signing certificate are on the browser list that
 *   ships with Vigil. That check is done by the Jetpack library's CallingAppInfo.getOrigin with Vigil's list.
 * - A listed browser has already made sure the page may use the site id it asks for, and Vigil does not second-guess
 *   that (doing so would break sites that legitimately share one passkey across related domains).
 * - For every other app the provider must make the link itself, by asking the site (see [PasskeyLinks]).
 */
@RequiresApi(34)
internal object PasskeyCallers {
    fun resolve(ctx: Context, info: CallingAppInfo?): PasskeyCaller {
        if (info == null) return PasskeyCaller.Refused("Android did not say which app is asking, so ShieldLark can't continue.")
        if (info.isOriginPopulated()) {
            val list = Passkeys.privilegedAllowlist(ctx)
                ?: return PasskeyCaller.Refused("ShieldLark's list of trusted browsers could not be read. Reinstall or update ShieldLark and try again.")
            val origin = try {
                info.getOrigin(list)
            } catch (_: IllegalStateException) {
                // The library's signal for "names a website but is not on the list".
                return PasskeyCaller.Refused("ShieldLark doesn't recognize ${label(ctx, info.packageName)} as a trusted browser, so it can't be sure which website is asking. Use a browser such as Chrome, Firefox, Brave, Edge or Samsung Internet.")
            } catch (e: IllegalArgumentException) {
                Passkeys.report("allowlist-format", e)
                return PasskeyCaller.Refused("ShieldLark's list of trusted browsers could not be read. Reinstall or update ShieldLark and try again.")
            }
            if (origin.isNullOrBlank()) return PasskeyCaller.Refused("The browser did not say which website is asking.")
            return PasskeyCaller.Web(info.packageName, origin)
        }
        val signing = info.signingInfo
        val current = signing.apkContentsSigners?.filterNotNull().orEmpty()
        val first = current.firstOrNull() ?: return PasskeyCaller.Refused("ShieldLark could not read how ${label(ctx, info.packageName)} is signed.")
        val signers = if (signing.hasMultipleSigners()) {
            AppSigners(current.map { AssetLinks.fingerprint(sha256(it.toByteArray())) }.toSet(), allRequired = true)
        } else {
            // A site may still list the certificate an app used before it rotated its key, so the whole history counts.
            val history = signing.signingCertificateHistory?.filterNotNull().orEmpty()
            AppSigners((history + first).map { AssetLinks.fingerprint(sha256(it.toByteArray())) }.toSet(), allRequired = false)
        }
        return PasskeyCaller.App(info.packageName, PasskeyOrigins.appOrigin(sha256(first.toByteArray())), signers)
    }

    /** False only for a caller that names a website without being a listed browser. Cheap; used before offering anything. */
    fun acceptable(ctx: Context, info: CallingAppInfo?): Boolean = info == null || !info.isOriginPopulated() || resolve(ctx, info) is PasskeyCaller.Web

    /** The app's name as the person knows it, falling back on the package name. */
    fun label(ctx: Context, packageName: String): String = try {
        val pm = ctx.packageManager
        pm.getApplicationLabel(pm.getApplicationInfo(packageName, 0)).toString().ifBlank { packageName }
    } catch (_: Exception) { packageName }
}

/**
 * The provider's part of the site check for apps: does the website really name this app as its own?
 *
 * This is the one place passkeys touch the network. The request goes to the website the app is signing in to (never
 * to Vigil's server or a third party), carries nothing about the person, and happens only after the person picked
 * Vigil in Android's sheet. A "yes" is remembered briefly (see [AssetLinkMemo]) in a file sealed with a Keystore key.
 */
internal object PasskeyLinks {
    private var store: PrivateRecords? = null

    suspend fun verify(ctx: Context, rpId: String, app: PasskeyCaller.App): AssetLinkChecker.Outcome = withContext(Dispatchers.IO) {
        val key = AssetLinkMemo.key(rpId, app.packageName, app.signers)
        val now = System.currentTimeMillis()
        val memo = load(ctx)
        if (AssetLinkMemo.isFresh(memo[key], now)) return@withContext AssetLinkChecker.Outcome.LINKED
        when (AssetLinkChecker(AssetLinkHttp::fetch).check(rpId, app.packageName, app.signers)) {
            AssetLinkChecker.Outcome.LINKED -> { save(AssetLinkMemo.remember(memo, key, now)); AssetLinkChecker.Outcome.LINKED }
            AssetLinkChecker.Outcome.NOT_LINKED -> { if (key in memo) save(memo - key); AssetLinkChecker.Outcome.NOT_LINKED }
            AssetLinkChecker.Outcome.UNREACHABLE ->
                if (AssetLinkMemo.usableOffline(memo[key], now)) AssetLinkChecker.Outcome.LINKED else AssetLinkChecker.Outcome.UNREACHABLE
        }
    }

    @Synchronized private fun load(ctx: Context): Map<String, Long> {
        val file = File(ctx.applicationContext.filesDir, "passkey_links.vjson")
        val records = store ?: PrivateRecords(file).also { store = it }
        return try {
            records.read(AssetLinkMemo::decode) ?: emptyMap()
        } catch (e: Exception) {
            // A memo that can no longer be opened (for example after the Keystore key was lost) is worthless: drop
            // it so the next "yes" can be remembered again.
            Passkeys.report("links-read", e)
            file.delete()
            try { records.read(AssetLinkMemo::decode) } catch (_: Exception) { null }
            emptyMap()
        }
    }

    /** Losing the memo only costs a repeat of the check next time, so a failed write is noted and otherwise ignored. */
    @Synchronized private fun save(memo: Map<String, Long>) {
        try { store?.write(AssetLinkMemo.encode(memo)) } catch (e: Exception) { Passkeys.report("links-write", e) }
    }
}
