package app.vigil.security.update

import app.vigil.security.traffic.openObservedConnection

import app.vigil.security.core.Quiet.hush
import app.vigil.security.i18n.tr
import android.app.DownloadManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import app.vigil.security.BuildConfig
import app.vigil.security.R
import app.vigil.security.VigilApp
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.ui.MainActivity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection

@Serializable
data class UpdateManifest(
    val versionCode: Int, val versionName: String, val apkUrl: String, val sha256: String, val size: Long,
    val notes: String = "", val minSdk: Int = 29, val mandatory: Boolean = false, val signature: String = "",
) {
    /** Canonical string that is signed: fields joined by '\n' in this exact order. */
    fun canonical() = listOf(versionCode, versionName, apkUrl, sha256.lowercase(), size, notes, minSdk, mandatory).joinToString("\n")
}

sealed class UpdateState {
    object Idle : UpdateState()
    object Checking : UpdateState()
    data class Available(val m: UpdateManifest) : UpdateState()
    data class Downloading(val m: UpdateManifest, val progress: Float) : UpdateState()
    data class Ready(val versionCode: Int, val notes: String, val path: String) : UpdateState()
    data class Error(val msg: String) : UpdateState()
    /** Verified and ready, but Android must first allow Vigil to install apps ("Install unknown apps", asked once). */
    data class NeedsPermission(val path: String) : UpdateState()
    /** Handed to Android's installer: Vigil closes for a moment and comes back updated. */
    object Installing : UpdateState()
    class Confirm(val prompt: Intent) : UpdateState()
    object UpToDate : UpdateState()
}

/**
 * Feature 9. APK side-distribution with safe self-update:
 *   - manifest fetched over HTTPS only, Ed25519-signed with the developer key compiled into the app
 *   - APK downloaded in the background by DownloadManager (resumable, Wi-Fi-only option)
 *   - before install: SHA-256 must match the manifest AND the APK's signing certificate must equal the running app's
 *   - install through PackageInstaller session; the OS shows the final confirmation
 * Nothing here runs unless the user sets an update channel URL. Offline users can import an APK file; the same checks apply.
 */
object UpdateManager {
    val state = MutableStateFlow<UpdateState>(UpdateState.Idle)
    private val json = Json { ignoreUnknownKeys = true }

    fun channelUrl(): String = if (BuildConfig.PLAY_BUILD) "" else Prefs.updateChannelUrl.takeUnless { it.isBlank() || it=="https://vigil.getonthejob.com/update.json" }
        ?: if (PhoneUpdates.paired(VigilApp.instance)) PhoneUpdates.manifest else ""

    fun check(ctx: Context, manual: Boolean = false, backgroundTransfer:Boolean = false): UpdateManifest? {
        if (!app.vigil.security.edition.Edition.FULL) return null   // Google Play is the only source of updates; the code below is not in that edition
        when (val prior = state.value) {
            is UpdateState.Downloading, UpdateState.Installing, is UpdateState.Confirm, is UpdateState.NeedsPermission, UpdateState.Checking -> return null
            else -> if (!state.compareAndSet(prior, UpdateState.Checking)) return null
        }
        if(Prefs.pendingUpdateVersion in 1..BuildConfig.VERSION_CODE) clearPending(ctx, resetState = false)
        val url = channelUrl()
        if (url.isBlank()) { state.value = if (manual) UpdateState.Error("Pair this phone or configure a signed update channel") else UpdateState.Idle; return null }
        if (!url.startsWith("https://")) { state.value = UpdateState.Error("Update channel must be https://"); return null }
        state.value = UpdateState.Checking
        Prefs.lastUpdateCheck = System.currentTimeMillis()
        return try {
            val conn = (java.net.URL(url).openObservedConnection("Update check") as HttpsURLConnection).apply { connectTimeout = 15000; readTimeout = 15000; setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}") }
            PhoneUpdates.authorize(ctx,conn)
            if(conn.responseCode==401 && url==PhoneUpdates.manifest) {
                state.value=UpdateState.Error("Pairing expired or revoked. Disconnect and pair again.")
                return null
            }
            check(conn.responseCode==200) { "Update service unavailable" }
            val body = conn.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
            val m = json.decodeFromString<UpdateManifest>(body)
            if (!verifyManifest(m)) { state.value = UpdateState.Error("Update manifest signature is invalid — ignoring"); EventLog.add(EventKind.UPDATE, Severity.HIGH, "Rejected unsigned/forged update manifest", url); return null }
            if(url==PhoneUpdates.manifest) check(m.apkUrl==PhoneUpdates.apk)
            if (m.versionCode <= BuildConfig.VERSION_CODE) { state.value = UpdateState.UpToDate; return null }
            if (Build.VERSION.SDK_INT < m.minSdk) { state.value = UpdateState.Error("Update requires Android API ${m.minSdk}"); return null }
            if (!m.apkUrl.startsWith("https://")) { state.value = UpdateState.Error("APK URL must be https://"); return null }
            if(Prefs.pendingUpdateVersion==m.versionCode && File(Prefs.pendingUpdatePath).isFile){
                state.value=UpdateState.Ready(m.versionCode,m.notes,Prefs.pendingUpdatePath)
                return null
            }
            state.value = UpdateState.Available(m)
            if(backgroundTransfer) return m
            EventLog.add(EventKind.UPDATE, Severity.INFO, "Update available: ${m.versionName}", m.notes)
            if (!Prefs.updateAutoDownload) notifyAvailable(ctx,m)
            else if(m.apkUrl==PhoneUpdates.apk) PhoneUpdates.enqueue(ctx)
            else download(ctx,m)
            m
        } catch (e: Exception) { state.value = UpdateState.Error("Check failed: ${e.message}"); null }
    }

    /** Called when the app starts: looks for an update right away (at most every 20 minutes) instead of waiting for the background timer. */
    fun checkIfDue(ctx: Context) {
        if (!app.vigil.security.edition.Edition.FULL) return
        if (state.value == UpdateState.Idle && Prefs.pendingUpdateVersion > BuildConfig.VERSION_CODE &&
            File(Prefs.pendingUpdatePath).isFile) {
            state.compareAndSet(UpdateState.Idle, UpdateState.Ready(Prefs.pendingUpdateVersion, Prefs.pendingUpdateNotes, Prefs.pendingUpdatePath))
            return
        }
        if (channelUrl().isBlank() || state.value is UpdateState.Downloading || state.value is UpdateState.Ready) return
        if (System.currentTimeMillis() - Prefs.lastUpdateCheck < 20 * 60_000L) return
        val app = ctx.applicationContext
        Thread { runCatching { check(app, manual = false) } }.start()
    }

    /** [keyHex] is always the key built into the app; only the tests pass another one. */
    fun verifyManifest(m: UpdateManifest, keyHex: String = BuildConfig.UPDATE_PUBKEY_HEX): Boolean {
        if (keyHex.isBlank() || m.signature.isBlank()) return false
        return runCatching {
            val pub = Ed25519PublicKeyParameters(hex(keyHex), 0)
            val signer = Ed25519Signer(); signer.init(false, pub)
            val msg = m.canonical().toByteArray(); signer.update(msg, 0, msg.size)
            signer.verifySignature(hex(m.signature))
        }.getOrDefault(false)
    }

    private fun updatesDir(ctx: Context): File? =
        ctx.getExternalFilesDir("updates") ?: File(ctx.filesDir, "updates").apply { mkdirs() }.takeIf { it.isDirectory }

    /**
     * Downloads the update right now, in the app, over any connection (Wi-Fi or mobile data) with live progress,
     * then verifies it and opens the installer. This is how direct-download apps update quickly; Android's
     * DownloadManager queues the file and can sit at "waiting for Wi-Fi" with no progress, which looked frozen.
     * Falls back to DownloadManager only if the direct download can't start.
     */
    /** The person tapped Update: once downloaded and verified, go straight on to install (asking for the install permission if needed). */
    @Volatile private var installWhenDownloaded = false

    /** One tap, like an app store: reuse a verified download if there is one, otherwise download it, then verify and install. */
    fun updateNow(ctx: Context, m: UpdateManifest) {
        if (!app.vigil.security.edition.Edition.FULL) return
        if (!state.compareAndSet(UpdateState.Available(m), UpdateState.Downloading(m,0f))) return
        val p = Prefs.pendingUpdatePath
        if (p.isNotBlank() && Prefs.pendingUpdateVersion == m.versionCode && File(p).exists()) { install(ctx, p); return }
        installWhenDownloaded = true
        download(ctx, m)
    }

    fun retryCheck(ctx: Context) {
        val app = ctx.applicationContext
        Thread { runCatching { check(app, manual = true) }.onFailure {
            state.value = UpdateState.Error("Unable to check for updates. Check the connection and try again.")
        } }.start()
    }

    fun confirmInstall(ctx: Context, prompt: UpdateState.Confirm) {
        if (state.value !== prompt) return
        runCatching { ctx.startActivity(prompt.prompt) }.onFailure {
            state.compareAndSet(prompt, UpdateState.Error("Android could not open the installer. Check for updates and try again."))
        }
    }

    /** Opens Android's "Install unknown apps" page for Vigil. Back in Vigil, [onAppResumed] carries on with the install. */
    fun requestInstallPermission(ctx: Context) {
        runCatching { ctx.startActivity(Intent(android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${ctx.packageName}")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
            .onFailure { state.value = UpdateState.Error("Android could not open install settings. Check the install permission for ShieldLark in Settings.") }
    }

    /** Called when Vigil comes back to the screen: if installs were just allowed, continue straight into the install. */
    fun onAppResumed(ctx: Context) {
        if (!app.vigil.security.edition.Edition.FULL) return
        val s = state.value
        if (s is UpdateState.NeedsPermission && (Build.VERSION.SDK_INT < 26 || ctx.packageManager.canRequestPackageInstalls())) install(ctx, s.path)
    }

    fun download(ctx: Context, m: UpdateManifest) {
        if (!app.vigil.security.edition.Edition.FULL) return
        val app = ctx.applicationContext
        state.value = UpdateState.Downloading(m, 0f)
        Thread {
            val err = runCatching { downloadDirect(app, m) }.exceptionOrNull()
            if (err != null && m.apkUrl==PhoneUpdates.apk) {
                installWhenDownloaded=false
                state.value=UpdateState.Error(downloadProblem(err))
            } else if (err != null) {
                EventLog.add(EventKind.UPDATE, Severity.INFO, "Direct update download failed, using background download", err.message ?: "")
                try { downloadInner(app, m) } catch (e: Throwable) {
                    state.value = UpdateState.Error("Could not download the update: ${err.message ?: e.message ?: "network error"}. Check your connection and try again.")
                }
            }
        }.start()
    }

    internal fun downloadProblem(error: Throwable): String = when {
        error.message == "server returned HTTP 401" -> "Pairing expired or revoked. Open Updates and pair this phone again."
        error.message == "server returned HTTP 416" -> "The saved download is out of date. Check again to restart."
        error.message?.startsWith("server returned HTTP ") == true -> "The update service returned " + error.message?.substringAfter("returned ") + ". Check again later."
        error is java.net.SocketTimeoutException -> "Download timed out. Check the connection and try again to resume."
        error.message?.contains("ENOSPC") == true || error.message == "No storage for updates" -> "Free up storage on this phone, then try the update again."
        else -> "The download stopped. Check your connection and try again."
    }

    private val transferring=java.util.concurrent.atomic.AtomicBoolean()
    internal fun downloadDirect(ctx:Context,m:UpdateManifest, allowed:()->Boolean={true}) {
        if (!app.vigil.security.edition.Edition.FULL) return
        if (!transferring.compareAndSet(false,true)) {
            // A competing background worker already owns the download and will publish its progress.
            return
        }
        try { transfer(ctx,m,allowed) } finally { transferring.set(false) }
    }

    private fun transfer(ctx: Context, m: UpdateManifest, allowed:()->Boolean) {
        check(verifyManifest(m) && m.versionCode>BuildConfig.VERSION_CODE && allowed())
        state.value=UpdateState.Downloading(m,0f)
        val dir = updatesDir(ctx) ?: throw IllegalStateException("No storage for updates")
        val f = File(dir, "vigil-${m.versionCode}.apk"); val part = File(dir, "vigil-${m.versionCode}.apk.part")
        if(part.length()>=m.size) part.delete()
        val c = (java.net.URL(m.apkUrl).openObservedConnection("App update") as HttpsURLConnection).apply {
            connectTimeout = 15_000; readTimeout = 30_000; setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}")
            if (part.exists() && part.length() > 0) setRequestProperty("Range", "bytes=${part.length()}-")
        }
        PhoneUpdates.authorize(ctx,c)
        try {
            val code = c.responseCode
            if (code == 416) part.delete()
            if (code != 200 && code != 206) throw java.io.IOException("server returned HTTP $code")
            val append = code == 206
            val total = if (m.size > 0) m.size else (if (append) part.length() else 0L) + c.contentLengthLong.coerceAtLeast(0)
            var done = if (append) part.length() else 0L
            var lastUi = 0L
            c.inputStream.use { inp -> java.io.FileOutputStream(part, append).use { out ->
                val buf = ByteArray(256 * 1024)
                while (true) {
                    check(allowed())
                    val n = inp.read(buf); if (n < 0) break
                    check(done+n<=m.size)
                    out.write(buf, 0, n); done += n
                    val now = System.currentTimeMillis()
                    if (now - lastUi > 150 && total > 0) { lastUi = now; state.value = UpdateState.Downloading(m, (done.toFloat() / total).coerceIn(0f, 1f)) }
                }
            } }
            check(done==m.size && allowed())
        } finally { c.disconnect() }
        f.delete(); if (!part.renameTo(f)) throw java.io.IOException("could not save the update")
        state.value = UpdateState.Downloading(m, 1f)
        val res = try { verifyApk(ctx, f, m.sha256.lowercase()) } catch (e: Throwable) { "Verification failed: ${e.message}" }
        if (res != null) { installWhenDownloaded = false; f.delete(); state.value = UpdateState.Error(res); EventLog.add(EventKind.UPDATE, Severity.HIGH, "Downloaded update rejected", res); return }
        Prefs.pendingUpdatePath = f.absolutePath; Prefs.pendingUpdateVersion = m.versionCode; Prefs.pendingUpdateNotes = m.notes
        state.value = UpdateState.Ready(m.versionCode, m.notes, f.absolutePath)
        // Go straight to the install; no second tap needed. (A background download only asks for the install permission
        // when the person tapped Update; otherwise the card on Home shows the request.)
        val ask = installWhenDownloaded; installWhenDownloaded = false
        if (!ask) runCatching { notifyReady(ctx) }
        if (allowed()) install(ctx, f.absolutePath, askPermission = ask)
    }

    private fun downloadInner(ctx: Context, m: UpdateManifest) {
        val dm = ctx.getSystemService(DownloadManager::class.java) ?: throw IllegalStateException("DownloadManager unavailable")
        File(ctx.getExternalFilesDir("updates") ?: ctx.filesDir, "vigil-${m.versionCode}.apk").delete()
        val req = DownloadManager.Request(Uri.parse(m.apkUrl))
            .setTitle(tr("ShieldLark ${m.versionName}")).setDescription(tr("Downloading update in the background"))
            .setDestinationInExternalFilesDir(ctx, "updates", "vigil-${m.versionCode}.apk")
            .setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE)
            .setAllowedOverMetered(!Prefs.updateWifiOnly).setAllowedOverRoaming(false)
        val id = dm.enqueue(req)
        Prefs.pendingDownloadId = id; Prefs.pendingUpdateVersion = m.versionCode; Prefs.pendingUpdateNotes = m.notes
        pendingSha = m.sha256.lowercase()
        state.value = UpdateState.Downloading(m, 0f)
    }

    private fun shaPrefs() = VigilApp.instance.getSharedPreferences("vigil_update", Context.MODE_PRIVATE)

    /** Expected SHA-256 of the pending download. Persisted so a process death between download and completion cannot lose it. */
    var pendingSha: String
        get() = shaPrefs().getString("pending_sha", "") ?: ""
        set(v) { shaPrefs().edit().putString("pending_sha", v).apply() }

    /** Called by UpdateReceiver when DownloadManager finishes. */
    fun onDownloaded(ctx: Context, id: Long) {
        if (!app.vigil.security.edition.Edition.FULL) return
        if (id != Prefs.pendingDownloadId) return
        val f = File(ctx.getExternalFilesDir("updates") ?: ctx.filesDir, "vigil-${Prefs.pendingUpdateVersion}.apk")
        // Never install a download we cannot hash-check against the signed manifest.
        val sha = pendingSha.takeIf { it.isNotBlank() }
        val res = if (sha == null) "Expected SHA-256 unknown (app was restarted mid-download) — discarding" else try { verifyApk(ctx, f, sha) } catch (e: Throwable) { "Verification failed: ${e.message}" }
        if (res != null) { state.value = UpdateState.Error(res); EventLog.add(EventKind.UPDATE, Severity.HIGH, "Downloaded update rejected", res); f.delete(); return }
        Prefs.pendingUpdatePath = f.absolutePath
        state.value = UpdateState.Ready(Prefs.pendingUpdateVersion, Prefs.pendingUpdateNotes, f.absolutePath)
        if (installWhenDownloaded) { installWhenDownloaded = false; android.os.Handler(android.os.Looper.getMainLooper()).post { install(ctx, f.absolutePath) } }
        else notifyReady(ctx)
    }

    /** Returns null if OK, else a reason. Used for both downloaded and user-imported APKs. */
    fun verifyApk(ctx: Context, f: File, expectedSha: String?): String? {
        if (!f.exists() || f.length() < 100_000) return "APK file missing or truncated"
        if (expectedSha != null && sha256(f.inputStream()) != expectedSha) return "SHA-256 mismatch — file was altered in transit"
        val pm = ctx.packageManager
        val flags = PackageManager.GET_SIGNING_CERTIFICATES
        val info = (if (Build.VERSION.SDK_INT >= 33) pm.getPackageArchiveInfo(f.absolutePath, PackageManager.PackageInfoFlags.of(flags.toLong())) else @Suppress("DEPRECATION") pm.getPackageArchiveInfo(f.absolutePath, flags)) ?: return "Not a valid APK"
        if (info.packageName != ctx.packageName) return "APK package name is ${info.packageName}, expected ${ctx.packageName}"
        val newCode = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else @Suppress("DEPRECATION") info.versionCode.toLong()
        if (newCode <= BuildConfig.VERSION_CODE) return "APK is not newer than the installed version"
        val newCerts = info.signingInfo?.apkContentsSigners?.map { sha256(it.toByteArray().inputStream()) } ?: return "APK is unsigned"
        val ownInfo = if (Build.VERSION.SDK_INT >= 33) pm.getPackageInfo(ctx.packageName, PackageManager.PackageInfoFlags.of(flags.toLong())) else @Suppress("DEPRECATION") pm.getPackageInfo(ctx.packageName, flags)
        val own = ownInfo.signingInfo?.apkContentsSigners?.map { sha256(it.toByteArray().inputStream()) } ?: emptyList()
        if (own.isEmpty() || newCerts.toSet() != own.toSet()) return "APK signing certificate does not match the installed app — refusing (possible tampered build)"
        return null
    }

    fun install(ctx: Context, path: String, askPermission: Boolean = true) {
        if (!app.vigil.security.edition.Edition.FULL) return
        if(android.os.Looper.myLooper()==android.os.Looper.getMainLooper() && ctx.packageManager.canRequestPackageInstalls()){
            state.value=UpdateState.Installing
            Thread { install(ctx.applicationContext,path,askPermission) }.start()
            return
        }
        if (BuildConfig.PLAY_BUILD) { state.value = UpdateState.Error("Updates come from ${BuildConfig.STORE.ifBlank { "your app store" }}."); return }
        // Android allows an app to install updates only after the person turns on "Install unknown apps" for it (asked once).
        if (Build.VERSION.SDK_INT >= 26 && !ctx.packageManager.canRequestPackageInstalls()) {
            state.value = UpdateState.NeedsPermission(path)
            if (askPermission) requestInstallPermission(ctx)
            return
        }
        state.value = UpdateState.Installing
        try { installInner(ctx, path) } catch (e: Throwable) {
            state.value = UpdateState.Error("Install could not start: ${e.message ?: e.javaClass.simpleName}")
            EventLog.add(EventKind.UPDATE, Severity.MEDIUM, "Update install failed to start", e.message ?: "")
        }
    }

    private fun installInner(ctx: Context, path: String) {
        val f = File(path)
        if (!f.exists()) throw IllegalStateException("Update file no longer exists")
        val pi = ctx.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(ctx.packageName); setSize(f.length())
            if (Build.VERSION.SDK_INT >= 31) setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
        }
        val sessionId = pi.createSession(params)
        pi.openSession(sessionId).use { s ->
            s.openWrite("vigil.apk", 0, f.length()).use { out -> f.inputStream().use { it.copyTo(out) }; s.fsync(out) }
            val intent = Intent(ctx, InstallResultReceiver::class.java).setAction(InstallResultReceiver.ACTION)
            val pend = PendingIntent.getBroadcast(ctx, sessionId, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE)
            s.commit(pend.intentSender)
        }
        EventLog.add(EventKind.UPDATE, Severity.INFO, "Installing update", path)
    }

    fun clearPending(ctx: Context, resetState: Boolean = true) {
        Prefs.pendingUpdatePath.takeIf { it.isNotBlank() }?.let { File(it).delete() }
        Prefs.pendingUpdatePath = ""; Prefs.pendingUpdateVersion = 0; Prefs.pendingDownloadId = -1
        if (resetState) state.value = UpdateState.Idle
    }

    private fun notifyAvailable(ctx: Context, m: UpdateManifest) = notify(ctx, "ShieldLark ${m.versionName} is available", m.notes.ifBlank { "Open ShieldLark to download the update." })
    private fun notifyReady(ctx: Context) = notify(ctx, "ShieldLark update ready to install", "Tap to install. ShieldLark verified the file's hash and signing certificate.")

    private fun notify(ctx: Context, title: String, text: String) {
        if (!app.vigil.security.core.Notifier.canNotify(ctx)) return
        val pi = PendingIntent.getActivity(ctx, 77, Intent(ctx, MainActivity::class.java).putExtra("route", "updates"), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        NotificationManagerCompat.from(ctx).notify(app.vigil.security.core.NoticeIds.UPDATE, NotificationCompat.Builder(ctx, VigilApp.CH_UPDATES).setSmallIcon(R.drawable.ic_notif).setContentTitle(tr(title)).setContentText(tr(text))
            .setStyle(NotificationCompat.BigTextStyle().bigText(tr(text))).setContentIntent(pi).setAutoCancel(true).hush(ctx, title).build())
    }

    fun sha256(ins: InputStream): String { val md = MessageDigest.getInstance("SHA-256"); ins.use { val b = ByteArray(65536); var r: Int; while (it.read(b).also { r = it } > 0) md.update(b, 0, r) }; return md.digest().joinToString("") { "%02x".format(it) } }
    private fun hex(s: String) = s.trim().chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
