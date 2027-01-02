package app.vigil.security.license

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import android.util.Base64
import app.vigil.security.BuildConfig
import app.vigil.security.core.Prefs
import app.vigil.security.core.IntegrityGuard
import kotlinx.coroutines.flow.asStateFlow
import app.vigil.security.edition.Edition
import kotlinx.coroutines.flow.MutableStateFlow
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Plans, cheapest first. Each plan includes everything in the plans below it ([rank]). */
enum class Tier(val label: String, val rank: Int) {
    FREE("Free", 0), ESSENTIALS("Personal", 1), PRIVACY("Privacy (legacy)", 2), PREMIUM("Premium", 3), FAMILY("Family", 4), ENTERPRISE("Enterprise", 5);
    /** Stable lowercase name for the wire and server (never use .name, which R8 obfuscates to a single letter). */
    val wire: String get() = when (this) { FREE -> "free"; ESSENTIALS -> "essentials"; PRIVACY -> "privacy"; PREMIUM -> "premium"; FAMILY -> "family"; ENTERPRISE -> "enterprise" }
    /** One line on who the plan is for, shown on the plans screen. */
    private fun vpn() = app.vigil.security.core.ServiceFlags.vigilVpn.value
    val pitch: String get() = when (this) {
        FREE -> "Scam screening for calls and texts, the link checker, spyware and tracker checks, Cell Guard alerts and SOS. All on your phone."
        ESSENTIALS -> "Scam Shield and Ask ShieldLark: caller ID, scam alerts, email and link protection."
        PRIVACY -> "For travelers, journalists and executives: Cell Guard Pro, ${if (vpn()) "ShieldLark VPN (20 GB a month) and tracker blocking" else "ad and tracker blocking"}, Wi-Fi, hidden-camera and skimmer checks, the vault and app lock."
        PREMIUM -> "Adds Internet Shield, Identity Shield and media provenance and comparison for one person."
        FAMILY -> "Premium for up to 5 people${if (vpn()) " (50 GB of ShieldLark VPN a month each)" else ""}, ${if (Edition.FULL) "plus the family map, parental controls, caregiver check-ins and SOS" else "plus parental controls, crash SOS and remote help"}."
        ENTERPRISE -> if (Edition.FULL) "Seat-based plans for companies, with the admin console." else "Seat-based plans for companies."
    }
}

/**
 * Signed license key. Parsing is local. Paid access also requires a current online lease.
 *
 * Key = Base32 (Crockford alphabet, no padding, grouped by 5) of:
 *   u8 version=1 | u8 tier (1=premium,2=family,3=enterprise,4=essentials,5=privacy) | u8 seats | u16 expiryDaysSinceEpoch (0 = perpetual)
 *   | 8 bytes random id | u8 nameLen | name bytes (org or buyer label) | 64-byte Ed25519 signature over everything before it
 * Signed with the LICENSE private key (tools/issue_license.py or the backend's /licenses endpoint).
 * The public key is compiled into the build (LICENSE_PUBKEY_HEX). Revocation of a specific key is handled by the
 * optional enterprise policy channel; purely offline keys simply expire.
 */
data class License(val tier: Tier, val seats: Int, val expiryDay: Int, val id: String, val name: String, val until: Long? = null) {
    val perpetual get() = expiryDay == 0 && until == null
    val expired get() = until?.let { System.currentTimeMillis() >= it } ?: (expiryDay != 0 && (System.currentTimeMillis() / 86_400_000L) > expiryDay)
    val expiryMillis get() = until ?: if (expiryDay == 0) 0L else expiryDay * 86_400_000L
}

object Licensing {
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    private val active = MutableStateFlow<License?>(null)
    val current = active.asStateFlow()
    private var receipt by androidx.compose.runtime.mutableStateOf<PhoneLease?>(null)
    val tier: Tier get() {
        val license = current.value
        return effectiveTier(license, license != null && ::context.isInitialized && IntegrityGuard.allowsPaid(context) &&
            receipt?.validFor(license, System.currentTimeMillis(), android.os.SystemClock.elapsedRealtime(), bootCount()) == true)
    }
    fun recheckBy(): Long? = receipt?.takeIf { it.id == current.value?.id }?.let { it.wall + LeasePolicy.WINDOW_MS }
    internal fun effectiveTier(license: License?, validated: Boolean): Tier =
        license?.takeIf { !it.expired && validated }?.tier ?: Tier.FREE
    private lateinit var leaseStore: android.content.SharedPreferences
    private lateinit var context: Context
    private fun bootCount(): Int = runCatching { android.provider.Settings.Global.getInt(context.contentResolver, "boot_count") }.getOrDefault(-1)
    @Synchronized fun invalidateReceipt() {
        receipt = null
        app.vigil.security.watch.WatchBridge.publishSoon()
        if (::leaseStore.isInitialized) leaseStore.edit().clear().commit()
        PhoneLease.invalidate()
    }

    @Synchronized fun confirmOnline(key: String): Boolean {
        val lic = parse(key) ?: return false
        if (lic.expired || current.value != lic || Prefs.licenseKey.trim() != key.trim() || !IntegrityGuard.allowsPaid(context)) return false
        val next = PhoneLease(lic.id, lic.tier.wire, System.currentTimeMillis(), android.os.SystemClock.elapsedRealtime(), bootCount())
        if (next.boot < 0) return false
        val sealed = runCatching { next.seal() }.getOrNull() ?: return false
        if (!leaseStore.edit().clear().putString("receipt", sealed).commit()) return false
        receipt = next
        app.vigil.security.watch.WatchBridge.publishSoon()
        runCatching { app.vigil.security.knowledge.KnowledgeHub.planMayHaveChanged() }
        return true
    }

    @Synchronized fun init(ctx: Context) {
        context = ctx.applicationContext
        leaseStore = context.getSharedPreferences("vigil_license_lease", Context.MODE_PRIVATE)
        active.value = Prefs.licenseKey.takeIf { it.isNotBlank() }?.let { parse(it) }
        // A pre-upgrade lease is unsealed. Reconnect once using the saved license rather than trust editable timestamps.
        receipt = leaseStore.getString("receipt", null)?.let { PhoneLease.open(it) }
    }

    /** Every plan-dependent feature and the cheapest plan that includes it. Free keeps what runs entirely on the phone
     *  (call and text screening, the link checker, the spyware and tracker checks, Cell Guard alerts, SOS texts), so Free
     *  costs nothing to serve. */
    enum class Feature(private val baseLabel: String, val plan: Tier = Tier.PREMIUM) {
        CELL_GUARD("Cell Guard: alerts for fake cell towers and forced 2G", Tier.FREE),
        DEEPFAKE("Voice-clone scam guard: warns when a caller ID is faked", Tier.FREE),
        CALLER_ID("Caller name lookup and spam caller database", Tier.ESSENTIALS),
        LIVE_LINKS("Live phishing lists and online link checks", Tier.ESSENTIALS),
        LINK_SCREEN_SCAN("Link scanning in every app", Tier.ESSENTIALS),
        NOTIFICATION_GUARD("Scam alerts in WhatsApp, Telegram and other chat apps", Tier.ESSENTIALS),
        OVERLAY_GUARD("Fake-screen and overlay attack guard", Tier.ESSENTIALS),
        EMAIL("Email scanner", Tier.ESSENTIALS),
        AI_CHECK("AI scam check: ShieldLark's AI reads messages however they're worded", Tier.ESSENTIALS),
        SCAM_INTEL("Scam number and website lookup", Tier.ESSENTIALS),
        CELL_GUARD_PRO("Cell Guard Pro: tower history, travel report and evidence export", Tier.PRIVACY),
        VPN_GUARD("Network guard, ad and tracker blocking, ShieldLark VPN", Tier.PRIVACY),
        THREAT_RADAR("Wi-Fi, hidden camera and card skimmer checks", Tier.PRIVACY),
        PRIVACY("Privacy dashboard", Tier.PRIVACY),
        VAULT("Secure vault", Tier.PRIVACY),
        AUTOFILL("Password autofill", Tier.PRIVACY),
        APP_LOCK("App lock", Tier.PRIVACY),
        SECURE_BROWSER("Secure browser", Tier.PRIVACY),
        DEEPFAKE_MEDIA("Fake photo and video check"),
        RECEIPT("Fake payment receipt check"),
        FILE_SCAN("File and download malware scanning"),
        RANSOMWARE("Ransomware guard"),
        IOT_SCANNER("Home Guardian and smart device checks"),
        BREACH_MONITOR("Email breach monitoring"),
        IDENTITY("Identity protection and data broker removal"),
        BEHAVIORAL("Behavior lock and intruder photos"),
        HONEYPOT("Honeypot decoys"),
        AI_ASSISTANT("Ask ShieldLark assistant", Tier.ESSENTIALS),
        BASELINE("Change Watch: tells you when a risky setting or app power changes on this phone", Tier.PRIVACY),
        WATCH("ShieldLark on your Wear OS watch: scam call warnings, SOS, ring your phone, left-behind alert"),
        FAMILY_LOCATION(if (Edition.FULL) "Family map, geofences and family SOS" else "Family group: up to 5 phones on one plan", Tier.FAMILY),
        PARENTAL("Parental controls and safe search", Tier.FAMILY),
        DRIVE_SAFETY("Drive safety and crash SOS", Tier.FAMILY),
        CAREGIVER("Caregiver check-ins", Tier.FAMILY),
        REMOTE_HELP("Remote help for family phones", Tier.FAMILY);

        /** Shown on plan lists and the paywall. While Vigil switched its VPN off, the VPN isn't mentioned. */
        val label: String get() = if (this == VPN_GUARD && !app.vigil.security.core.ServiceFlags.vigilVpn.value) "Network guard, ad and tracker blocking" else baseLabel
    }
    /** Each plan includes everything in the cheaper plans; Enterprise includes everything. */
    fun has(f: Feature): Boolean = permits(tier, f, app.vigil.security.core.IntegrityGuard.tampered)
    internal fun permits(tier: Tier, f: Feature, tampered: Boolean = false): Boolean =
        !tampered && tier.rank >= f.plan.rank
    /** True on any paid plan. */
    val paid: Boolean get() = tier != Tier.FREE

    @Synchronized fun activate(key: String): Result<License> {
        val lic = parse(key) ?: return Result.failure(IllegalArgumentException("Invalid or forged license key"))
        if (lic.expired) return Result.failure(IllegalArgumentException("This license expired"))
        if (!IntegrityGuard.allowsPaid(context)) return Result.failure(IllegalStateException("Install the official ShieldLark app to activate this plan."))
        if (current.value?.id != lic.id) invalidateReceipt()
        Prefs.licenseKey = key.trim(); active.value = lic
        return Result.success(lic)
    }

    @Synchronized fun deactivate() { invalidateReceipt(); Prefs.licenseKey = ""; active.value = null }

    internal fun verifySeat(id: String, device: String, challenge: String, phoneKey: String, receipt: String,
                            publicKey: String = BuildConfig.LICENSE_PUBKEY_HEX): Boolean = runCatching {
        if (phoneKey.isBlank() || challenge.length != 32 || receipt.isBlank()) return false
        val data = "vigil-seat-v1|$id|$device|$challenge|$phoneKey".toByteArray()
        val verifier = Ed25519Signer()
        verifier.init(false, Ed25519PublicKeyParameters(hex(publicKey), 0))
        verifier.update(data, 0, data.size)
        verifier.verifySignature(java.util.Base64.getDecoder().decode(receipt))
    }.getOrDefault(false)

    fun parse(key: String): License? = runCatching {
        val raw = base32Decode(key.uppercase().filter { it in ALPHABET })
        if (raw.size < 1 + 1 + 1 + 2 + 8 + 1 + 64) return null
        val body = raw.copyOfRange(0, raw.size - 64); val sig = raw.copyOfRange(raw.size - 64, raw.size)
        val keyHex = BuildConfig.LICENSE_PUBKEY_HEX
        if (keyHex.isBlank()) return null
        val signer = Ed25519Signer(); signer.init(false, Ed25519PublicKeyParameters(hex(keyHex), 0)); signer.update(body, 0, body.size)
        if (!signer.verifySignature(sig)) return null
        val bb = ByteBuffer.wrap(body).order(ByteOrder.BIG_ENDIAN)
        if (bb.get().toInt() != 1) return null
        val tier = when (bb.get().toInt()) { 1 -> Tier.PREMIUM; 2 -> Tier.FAMILY; 3 -> Tier.ENTERPRISE; 4 -> Tier.ESSENTIALS; 5 -> Tier.PRIVACY; else -> return null }
        val seats = bb.get().toInt() and 0xFF
        val exp = bb.short.toInt() and 0xFFFF
        val id = ByteArray(8).also { bb.get(it) }.joinToString("") { "%02x".format(it) }
        val nl = bb.get().toInt() and 0xFF
        val name = ByteArray(nl).also { bb.get(it) }.toString(Charsets.UTF_8)
        License(tier, seats, exp, id, name, if (bb.remaining() == 8) bb.long else null)
    }.getOrNull()

    fun base32Decode(s: String): ByteArray {
        var bits = 0; var value = 0; val out = ArrayList<Byte>()
        for (c in s) { val v = ALPHABET.indexOf(c); if (v < 0) continue; value = (value shl 5) or v; bits += 5; if (bits >= 8) { out.add(((value shr (bits - 8)) and 0xFF).toByte()); bits -= 8 } }
        return out.toByteArray()
    }
    private fun hex(s: String) = s.trim().chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    fun formatKey(k: String) = k.filter { it in ALPHABET }.chunked(5).joinToString("-")
}


/** Short license codes (VIGIL-XXXX-XXXX-XXXX) people can type instead of the long key. Mirrors the server's normalizeLicenseCode. */
object LicenseCode {
    private const val ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    private val withPrefix = Regex("""(?:SHIELDLARK|VIGIL)[\s-]*([A-Z0-9]{4})[\s-]*([A-Z0-9]{4})[\s-]*([A-Z0-9]{4})(?![A-Z0-9])""")
    private val bare = Regex("""^[\s-]*([A-Z0-9]{4})[\s-]*([A-Z0-9]{4})[\s-]*([A-Z0-9]{4})[\s-]*$""")
    /** "vigil abcd efgh jklm", "ABCD-EFGH-JKLM" or a line of text containing a code → "VIGIL-ABCD-EFGH-JKLM", else null. */
    fun normalize(raw: String): String? {
        val s = raw.uppercase()
        val m = withPrefix.find(s) ?: bare.find(s) ?: return null
        val body = m.groupValues[1] + m.groupValues[2] + m.groupValues[3]
        if (!body.all { it in ALPHABET }) return null
        return "VIGIL-${body.substring(0, 4)}-${body.substring(4, 8)}-${body.substring(8, 12)}"
    }
}
