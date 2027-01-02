package app.vigil.security.honeypot

import android.content.Context
import android.os.FileObserver
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.File
import java.security.SecureRandom

/**
 * Feature 8. An experiment, not a protection: it adds nothing to the security score.
 *   1. HoneypotProvider (exported ContentProvider): names the calling app, but only an app that asks for Vigil's own
 *      address by name ever meets it. Raises a CRITICAL event and an alert.
 *   2. Decoy files in Downloads ([DecoyFolder]): Android tells that a file was opened, not by whom, so this is a note.
 * Decoy content is random, never real.
 */
object HoneypotManager {
    private val rng = SecureRandom()
    val lastTrip = MutableStateFlow<String?>(null)
    val DECOY_NAMES = listOf("passwords_backup.txt", "crypto_wallet_seed_phrase.txt", "bank_logins.csv", "passport_scan_notes.txt")

    fun decoyCredentials(): List<Triple<String, String, String>> = listOf(
        Triple("paypal.com", "user${rng.nextInt(9000) + 1000}@mail.com", rnd(14)),
        Triple("chase.com", "jsmith${rng.nextInt(900)}", rnd(12)),
        Triple("coinbase.com", "crypto.${rnd(5).lowercase()}@gmail.com", rnd(16)),
        Triple("gmail.com", "${rnd(6).lowercase()}@gmail.com", rnd(12)),
    )

    private fun rnd(n: Int): String { val a = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#%"; return (1..n).map { a[rng.nextInt(a.length)] }.joinToString("") }

    private val WORDS = "apple river stone cloud tiger honey maple ocean candle silver forest lemon window garden rocket velvet mirror copper island feather".split(" ")
    fun decoySeed() = (1..12).map { WORDS[rng.nextInt(WORDS.size)] }.joinToString(" ")

    /** First line of each decoy. What Vigil writes always starts with it; encrypted or scrambled content never does. */
    fun decoyHeader(name: String): String = when {
        name.startsWith("passwords") -> "# Password backup (exported)"
        name.startsWith("crypto") -> "Ledger recovery phrase (DO NOT SHARE)"
        name.startsWith("bank") -> "bank,login,password,pin"
        else -> "Passport no: "
    }

    fun decoyFileContent(name: String): String = when {
        name.startsWith("passwords") -> decoyHeader(name) + "\n" + decoyCredentials().joinToString("\n") { "${it.first}\t${it.second}\t${it.third}" }
        name.startsWith("crypto") -> decoyHeader(name) + "\n${decoySeed()}\n\nPIN: ${rng.nextInt(9000) + 1000}"
        name.startsWith("bank") -> decoyHeader(name) + "\nChase,jsmith${rng.nextInt(900)},${rnd(12)},${rng.nextInt(9000) + 1000}\nHSBC,j.smith${rng.nextInt(90)},${rnd(12)},${rng.nextInt(9000) + 1000}"
        else -> decoyHeader(name) + "${rnd(2).uppercase()}${rng.nextInt(9000000) + 1000000}\nExpiry: 2031-0${rng.nextInt(9) + 1}-1${rng.nextInt(9)}\nDOB: 198${rng.nextInt(9)}-0${rng.nextInt(9) + 1}-2${rng.nextInt(8)}"
    }

    /** True when [bytes] still read as the decoy Vigil wrote for [name]: plain text that starts with its header. */
    fun decoyIntact(name: String, bytes: ByteArray): Boolean {
        if (bytes.isEmpty()) return false
        val printable = bytes.count { val b = it.toInt() and 0xFF; b == 9 || b == 10 || b == 13 || b in 32..126 }
        if (printable < bytes.size * 0.95) return false
        return String(bytes, Charsets.UTF_8).startsWith(decoyHeader(name))
    }

    fun decoyFile(ctx: Context): File {
        val f = File(ctx.filesDir, "honeypot_passwords.txt")
        if (!f.exists()) f.writeText(decoyFileContent("passwords_backup.txt"))
        return f
    }

    /** Creates the decoy files where missing and watches them. */
    fun startWatching(ctx: Context) {
        DecoyFolder.useForHoneypot(ctx, Prefs.honeypotEnabled && app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.HONEYPOT))
    }

    /**
     * A decoy file was opened or deleted. File events don't say WHO touched the file, and media scanners, backups and
     * file managers open new files on their own. So it is logged, not alarmed. A file being rewritten is the ransomware
     * pattern and goes to RansomwareGuard; the decoy provider below identifies the app and does alarm.
     */
    fun onFileTouched(f: File, event: Int) {
        val now = System.currentTimeMillis()
        if (now - lastFileLog <= 3_600_000L) return
        lastFileLog = now
        EventLog.add(EventKind.HONEYPOT, Severity.LOW, "A decoy file was touched",
            "${f.absolutePath} (${evName(event)}). Android doesn't say by which app; it is often a file manager, " +
                "backup or media scan. ShieldLark alerts you only when it can name an app reading the decoys.", "", 0.3f)
    }

    @Volatile private var lastFileLog = 0L
    private fun evName(e: Int) = when { e and FileObserver.OPEN != 0 -> "open"; e and FileObserver.ACCESS != 0 -> "read"; e and FileObserver.DELETE != 0 -> "delete"; else -> "event" }

    fun stop() = DecoyFolder.useForHoneypot(app.vigil.security.VigilApp.instance, false)

    /** System/known-safe packages that legitimately index or scan all content providers. */
    private val SAFE_PACKAGES = setOf(
        // Google system services
        "com.google.android.gms", "com.google.android.gsf", "com.google.android.providers.media.module",
        "com.google.android.documentsui", "com.google.android.apps.docs",
        // Android system
        "com.android.providers.media", "com.android.providers.media.module",
        "com.android.documentsui", "com.android.shell", "com.android.systemui",
        "com.android.providers.downloads", "com.android.providers.downloads.ui",
        "com.android.externalstorage", "com.android.mtp",
        // File managers (common ones that index providers)
        "com.google.android.apps.nbu.files", "com.mi.android.globalFileexplorer",
        "com.sec.android.app.myfiles", "com.oneplus.filemanager",
        "com.coloros.filemanager", "com.asus.filemanager",
        // Backup services
        "com.google.android.backuptransport", "com.samsung.android.scloud",
        "com.android.providers.blockednumber",
        // Security scanners (Google Play Protect etc.)
        "com.google.android.odad", "com.android.vending",
        // Vigil itself and debug variant
        "app.vigil.security", "app.vigil.security.debug",
    )

    private val limiter = TripLimiter()

    fun tripped(ctx: Context, channel: String, target: String, uid: Int, pkgs: List<String>) {
        // Skip our own process
        if (uid == android.os.Process.myUid()) return
        // Skip known-safe system apps and file managers that index all providers
        if (pkgs.any { it in SAFE_PACKAGES }) return
        // Skip system UIDs: everything below the first app UID (10000) is Android itself (system_server 1000, radio,
        // media, Bluetooth...), except the ADB shell (2000), which is someone poking at the phone over USB.
        if (uid in 0 until android.os.Process.FIRST_APPLICATION_UID && uid != 2000) return
        // Skip if the calling app is a system app (signed with platform key)
        val isSystemApp = pkgs.any { pkg ->
            runCatching {
                val ai = ctx.packageManager.getApplicationInfo(pkg, 0)
                (ai.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0
            }.getOrDefault(false)
        }
        if (isSystemApp) return
        // Any installed app can call the trap as often as it likes; recording and alerting each time would stall the phone.
        if (!limiter.allow(uid, android.os.SystemClock.elapsedRealtime())) return

        val who = when {
            pkgs.isNotEmpty() -> pkgs.joinToString(", ") { p -> runCatching { ctx.packageManager.getApplicationLabel(ctx.packageManager.getApplicationInfo(p, 0)).toString() + " ($p)" }.getOrDefault(p) }
            uid == 2000 -> "ADB shell"
            uid >= 0 -> "uid $uid"
            else -> "an unknown process (file access)"
        }
        val detail = "Channel: $channel\nTarget: $target\nAccessed by: $who"
        EventLog.add(EventKind.HONEYPOT, Severity.CRITICAL, "Honeypot tripped by $who", detail, pkgs.firstOrNull() ?: "", 1f, listOf(channel) + pkgs)
        Notifier.alert(ctx, "Honeypot tripped", "$who accessed decoy data ($channel). Something on this device is harvesting credentials.", Severity.CRITICAL, route = "honeypot")
        lastTrip.value = detail
    }
}
