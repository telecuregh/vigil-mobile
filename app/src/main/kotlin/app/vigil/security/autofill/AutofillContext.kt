package app.vigil.security.autofill

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import app.vigil.security.behavioral.TrustManager
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Prefs
import app.vigil.security.license.Licensing
import app.vigil.security.vault.ItemType
import app.vigil.security.vault.VaultItem
import app.vigil.security.vault.VaultStore
import java.security.MessageDigest

/** The Android side of [AutofillPolicy]: reads who an app really is and loads the lists that ship with Vigil. */
object AutofillContext {
    private const val BROWSERS = "passkey/privileged_browsers.json"
    private const val SUFFIXES = "autofill/public_suffix_list.dat"

    @Volatile private var browserList: BrowserTrust? = null
    @Volatile private var suffixList: PublicSuffixes? = null
    @Volatile private var suffixFailed = false

    /** The setting, the plan, and a borrowed phone: someone who may not open the vault may not fill from it either. */
    fun allowed(): Boolean = Prefs.autofillEnabled && Licensing.has(Licensing.Feature.AUTOFILL) && TrustManager.restrictions.value?.canAccessVault != false

    /** Autofill can start Vigil without its main screen, which is where the vault is otherwise prepared. */
    fun vaultReady(ctx: Context): Boolean { if (!VaultStore.exists()) VaultStore.init(ctx.applicationContext); return VaultStore.exists() }

    /** A list that cannot be read trusts nobody: autofill in browsers stops, and nothing is ever filled on a guess. */
    fun browsers(ctx: Context): BrowserTrust = browserList ?: try {
        BrowserTrust.parse(readAsset(ctx, BROWSERS), debugSystem = Build.TYPE == "userdebug")
    } catch (e: Exception) { CrashReporter.recordCaught("AutofillBrowsers", e); BrowserTrust.NONE }.also { browserList = it }

    fun suffixes(ctx: Context): PublicSuffixes? {
        suffixList?.let { return it }
        if (suffixFailed) return null
        return try { PublicSuffixes.parse(readAsset(ctx, SUFFIXES)).also { suffixList = it } }
        catch (e: Exception) { suffixFailed = true; CrashReporter.recordCaught("AutofillSuffixes", e); null }
    }

    private fun readAsset(ctx: Context, path: String) = ctx.assets.open(path).use { it.readBytes().toString(Charsets.UTF_8) }

    fun certs(ctx: Context, packageName: String): AppCerts = try {
        val signing = ctx.packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo
        if (signing == null) AppCerts(emptySet(), emptySet(), false) else {
            val current = signing.apkContentsSigners?.filterNotNull().orEmpty().map { sha256(it.toByteArray()) }.toSet()
            val multiple = signing.hasMultipleSigners()
            val history = if (multiple) emptySet() else signing.signingCertificateHistory?.filterNotNull().orEmpty().map { sha256(it.toByteArray()) }.toSet()
            AppCerts(current, history, multiple)
        }
    } catch (_: PackageManager.NameNotFoundException) { AppCerts(emptySet(), emptySet(), false) }

    private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02X".format(java.util.Locale.US, it) }

    /** Whether the app offers to open any website at all, which only browsers do; apps that open just their own site do not count. */
    private fun opensAnyWebsite(ctx: Context, packageName: String): Boolean = runCatching {
        val view = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.org/")).addCategory(Intent.CATEGORY_BROWSABLE).setPackage(packageName)
        ctx.packageManager.queryIntentActivities(view, PackageManager.MATCH_ALL).isNotEmpty()
    }.getOrDefault(true)

    fun target(ctx: Context, screen: AutofillScreen): AutofillPolicy.Target {
        val certs = certs(ctx, screen.packageName)
        val trusted = browsers(ctx).trusts(screen.packageName, certs)
        return AutofillPolicy.target(screen.packageName, certs, trusted, !trusted && opensAnyWebsite(ctx, screen.packageName), screen.webDomain, screen.webScheme)
    }

    fun appLabel(ctx: Context, packageName: String): String = runCatching {
        val pm = ctx.packageManager
        pm.getApplicationLabel(pm.getApplicationInfo(packageName, 0)).toString().trim().ifEmpty { packageName }
    }.getOrDefault(packageName)

    /** The name a person sees in every suggestion and question: the website for a page, the app's own name for an app. */
    fun placeName(ctx: Context, target: AutofillPolicy.Target): String = when (target) {
        is AutofillPolicy.Target.Site -> SiteHosts.display(target.host, suffixes(ctx))
        is AutofillPolicy.Target.App -> appLabel(ctx, target.packageName)
        is AutofillPolicy.Target.Unknown -> ""
    }

    /** Honeypot decoys never leave the vault screen. */
    fun logins(items: List<VaultItem>): List<AutofillPolicy.Login> = items.filter { it.type == ItemType.LOGIN && !it.decoy }.map {
        AutofillPolicy.Login(it.id, it.fields["url"], it.username(), it.fields["password"].orEmpty(), AppLinks.decode(it.fields[AppLinks.FIELD]),
            it.fields[AppLinks.BARE_FIELD]?.takeIf { p -> p.isNotBlank() }, it.favorite, it.updated)
    }

    fun VaultItem.username(): String = fields["username"]?.takeIf { it.isNotBlank() } ?: fields["email"].orEmpty()
}
