package app.vigil.security.files

import android.Manifest
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.SigningInfo
import app.vigil.security.malware.AppCheck
import app.vigil.security.radar.SpyList
import app.vigil.security.radar.StalkerwareScanner
import java.io.File

/** Reads an APK's manifest and signer with Android's own parser. The app is not installed and none of its code runs. */
internal object ApkReader {
    /** Null when Android cannot read the file as an app. Blocking. */
    fun read(ctx: Context, apk: File, sha256: String? = null): ApkFacts? = runCatching {
        val pm = ctx.packageManager
        // Switched-off parts are included: an app can ship its screen control switched off and turn it on after it is installed.
        val info = pm.getPackageArchiveInfo(apk.absolutePath, PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.MATCH_DISABLED_COMPONENTS) ?: return null
        val signers = signersOf(info.signingInfo)
        // The label is read from the file itself, not from an installed app with the same ID.
        val label = info.applicationInfo?.apply { sourceDir = apk.absolutePath; publicSourceDir = apk.absolutePath }?.let { a -> runCatching { a.loadLabel(pm).toString() }.getOrNull() }.orEmpty()
        val keys = signers.history.toSet() + signers.current
        val list = StalkerwareScanner.spyList(ctx)
        val installed: PackageInfo? = runCatching { pm.getPackageInfo(info.packageName, PackageManager.GET_SIGNING_CERTIFICATES) }.getOrNull()
        ApkFacts(
            packageName = info.packageName,
            permissions = info.requestedPermissions.orEmpty().toSet(),
            accessibility = info.services.orEmpty().any { it.permission == Manifest.permission.BIND_ACCESSIBILITY_SERVICE },
            deviceAdmin = info.receivers.orEmpty().any { it.permission == Manifest.permission.BIND_DEVICE_ADMIN },
            signers = signers,
            spy = list.match(info.packageName, signers.history.toSet() + signers.current, SpyList.Origin.INSTALLED),
            spyListDate = list.date,
            installedAs = installed?.let { it.applicationInfo?.loadLabel(pm)?.toString() ?: it.packageName },
            sameMaker = installed?.let { ApkRules.sameMaker(signers, signersOf(it.signingInfo)) } ?: SameMaker.UNKNOWN,
            check = AppCheck.file(ctx, apk, sha256, label, keys) { AppCheck.sharesSystemKey(ctx, keys) },
        )
    }.getOrNull()

    private fun signersOf(s: SigningInfo?): Signers {
        if (s == null) return Signers(emptySet(), emptyList(), false)
        val now = s.apkContentsSigners.orEmpty().map { SpyList.sha1(it.toByteArray()) }
        val history = if (s.hasMultipleSigners()) now else s.signingCertificateHistory.orEmpty().map { SpyList.sha1(it.toByteArray()) }
        return Signers(now.toSet(), history, s.hasMultipleSigners())
    }
}
