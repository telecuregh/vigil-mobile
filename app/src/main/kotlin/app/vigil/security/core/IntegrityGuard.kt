package app.vigil.security.core

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import app.vigil.security.BuildConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

/** What the signing certificate says about this copy of Vigil. */
enum class SignatureVerdict {
    GENUINE,
    /** Signed by someone else: a copy that was taken apart and rebuilt. */
    REPACKAGED,
    /** Not enough to tell: Android gave no certificate, or this build does not know which one to expect. Never locks anything. */
    UNKNOWN;

    companion object {
        /**
         * [actual] = SHA-256 of the certificate Android reports. Vigil's own release certificate is right for every build: only
         * the owner can sign with it. Google signs what it delivers with the Play certificate, so a Play build accepts that too.
         * The build must stop when [playCert] is missing from a Play build; if one gets out anyway, it must not lock every
         * feature on every phone, so the answer is "can't tell".
         */
        fun judge(actual: String?, playStore: Boolean, releaseCert: String, playCert: String): SignatureVerdict {
            val expected = listOfNotNull(releaseCert, playCert.takeIf { playStore }).filter { it.isNotBlank() }
            return when {
                actual.isNullOrBlank() -> UNKNOWN
                expected.any { it.equals(actual, ignoreCase = true) } -> GENUINE
                expected.isEmpty() || (playStore && playCert.isBlank()) -> UNKNOWN
                else -> REPACKAGED
            }
        }
    }
}

/**
 * Runtime integrity checks: repackaging, debugging or instrumentation tools, and root. They run on a background thread at
 * app start and again every six hours while Vigil is running. A repackaged copy has its features switched off; root and
 * instrumentation tools only show a warning.
 *
 * These checks run inside the app they check, so someone who controls the phone can defeat them. The check that cannot be
 * answered from the phone is the server's Play Integrity one.
 */
object IntegrityGuard {
    private const val REPEAT_MS = 6 * 60 * 60 * 1000L

    /** Compose state, because the checks finish after the first screen may already be showing. */
    var tampered by mutableStateOf(false); private set
    var rooted by mutableStateOf(false); private set
    var debugged by mutableStateOf(false); private set
    private var signature by mutableStateOf<SignatureVerdict?>(null)
    private val started = AtomicBoolean(false)

    /** Call from VigilApp.onCreate(). Starts the checks and returns at once. */
    fun check(ctx: Context) {
        if (!started.compareAndSet(false, true)) return
        val app = ctx.applicationContext ?: ctx
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            while (true) {
                try { run(app) } catch (t: Throwable) { CrashReporter.recordCaught("IntegrityGuard", t) }
                delay(REPEAT_MS)
            }
        }
    }

    /** One round of checks. Opens files and a socket, so never on the main thread. */
    private fun run(ctx: Context) {
        val s = signature(ctx)
        signature = s
        // A failed look-up says nothing, so it changes nothing that an earlier round found out.
        if (s == SignatureVerdict.REPACKAGED) {
            tampered = true
            app.vigil.security.license.Licensing.invalidateReceipt()
        }
        debugged = Debug.isDebuggerConnected() || Debug.waitingForDebugger() || hasFrida() || hasXposed()
        rooted = checkRoot(ctx)
    }

    /** Paid operations require a positive verdict. A transient lookup failure does not destroy the receipt. */
    fun allowsPaid(ctx: Context): Boolean {
        if (tampered) return false
        if (signature != SignatureVerdict.GENUINE) {
            val result = signature(ctx)
            signature = result
            if (result == SignatureVerdict.REPACKAGED) {
                tampered = true
                app.vigil.security.license.Licensing.invalidateReceipt()
            }
        }
        return !tampered && signature == SignatureVerdict.GENUINE
    }

    private fun signature(ctx: Context): SignatureVerdict {
        if (BuildConfig.DEBUG) return SignatureVerdict.GENUINE
        val hex = runCatching {
            val info = ctx.packageManager.getPackageInfo(ctx.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            val signers = info.signingInfo?.apkContentsSigners
            if (signers != null && signers.size > 1) return SignatureVerdict.REPACKAGED
            signers?.singleOrNull()?.let { sig ->
                MessageDigest.getInstance("SHA-256").digest(sig.toByteArray()).joinToString("") { "%02x".format(it) }
            }
        }.getOrNull()
        // PLAY_BUILD is also true for the Galaxy Store build, which Google never signs: only the store name tells them apart.
        return SignatureVerdict.judge(hex, BuildConfig.STORE == "Google Play", BuildConfig.RELEASE_CERT_SHA256, BuildConfig.PLAY_CERT_SHA256)
    }

    /** Check for Frida instrumentation framework. */
    private fun hasFrida(): Boolean {
        // Frida injects a shared library and opens a TCP port (27042 by default)
        val fridaLibs = listOf("frida", "gadget", "gmain")
        val maps = runCatching { File("/proc/self/maps").readText() }.getOrDefault("")
        if (fridaLibs.any { it in maps.lowercase() }) return true
        // Check for Frida's default port
        return try {
            java.net.Socket().use { it.connect(java.net.InetSocketAddress("127.0.0.1", 27042), 500); true }
        } catch (_: Exception) { false }
    }

    /** Check for Xposed framework hooks. */
    private fun hasXposed(): Boolean {
        return try {
            Class.forName("de.robv.android.xposed.XposedBridge"); true
        } catch (_: ClassNotFoundException) { false }
    }

    /** Check for root indicators. */
    private fun checkRoot(ctx: Context): Boolean {
        val suPaths = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/data/local/xbin/su", "/data/local/bin/su", "/system/sd/xbin/su",
            "/system/bin/failsafe/su", "/data/local/su", "/su/bin/su",
            "/system/app/Superuser.apk", "/system/app/SuperSU.apk")
        if (suPaths.any { File(it).exists() }) return true
        // Check build tags
        val tags = Build.TAGS ?: ""
        if ("test-keys" in tags) return true
        // Check for common root management apps
        val rootPkgs = listOf("com.topjohnwu.magisk", "eu.chainfire.supersu",
            "com.koushikdutta.superuser", "com.noshufou.android.su",
            "com.thirdparty.superuser", "com.yellowes.su")
        return rootPkgs.any { p -> runCatching { ctx.packageManager.getPackageInfo(p, 0) }.isSuccess }
    }

    /** Summary for the security score and AI advisor. */
    fun summary(): String = buildString {
        if (tampered) append("⚠ APK signature mismatch — app may have been repackaged. ")
        if (debugged) append("⚠ Debugger or instrumentation detected. ")
        if (rooted) append("⚠ Device appears to be rooted — app sandbox may be compromised. ")
        if (!tampered && !debugged && !rooted) append(
            if (signature == SignatureVerdict.GENUINE) "App integrity verified." else "ShieldLark could not confirm its own signature on this phone.")
    }
}
