package app.vigil.security.enterprise

import android.content.Context
import android.util.Base64
import app.vigil.security.BuildConfig
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

/**
 * The Android side of the phone's own brake on console commands. The rules (signed, fresh, not seen before, under the
 * hourly limits) live in [CommandBrake], which has no Android code and is unit-tested. This object gives it what it
 * needs from the phone: a small private file to remember earlier commands across restarts, and the check of the
 * server's signature against the key built into the app.
 *
 * Before this, the file held a verifier that nothing ever called, so every command from the console ran at once.
 * [EnterpriseClient] asks [claim] before carrying a command out and tells [finish] what happened.
 */
object FleetCommandVerifier {
    /** Vigil's own preferences file for the brake (never the shared Prefs). */
    private const val FILE = "command_brake"
    private const val KEY = "state"

    @Volatile private var brake: CommandBrake? = null

    /** Called once at app start. Safe to call again, quick, and never throws. */
    fun init(ctx: Context) {
        runCatching { brake(ctx); enrollment(ctx) }.onFailure { CrashReporter.recordCaught("FleetCommandVerifier.init", it) }
    }

    private fun brake(ctx: Context): CommandBrake = brake ?: synchronized(this) {
        brake ?: run {
            val sp = ctx.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE)
            // commit(), not apply(): the note "this command was started" must be on disk before a wipe or lock begins.
            CommandBrake(load = { sp.getString(KEY, null) }, save = { text -> sp.edit().putString(KEY, text).commit() }).also { brake = it }
        }
    }

    // ---- Who may control this phone --------------------------------------------------------------------------------------

    /** Its own file, written only by the functions below. */
    private const val ENROLLMENT_FILE = "enrollment"
    private const val ENROLLMENT_KEY = "kind"
    /** Moves on when the answer changes, so an open screen follows. */
    val enrollmentChanges = kotlinx.coroutines.flow.MutableStateFlow(0)

    /**
     * This phone's own record of who may control it. The first time it is asked for after an update from a version without
     * the record, it is worked out from what the phone itself knows (see [Enrollment.settle]) and stored.
     */
    @Synchronized
    fun enrollment(ctx: Context): Enrollment {
        val sp = ctx.applicationContext.getSharedPreferences(ENROLLMENT_FILE, Context.MODE_PRIVATE)
        Enrollment.parse(sp.getString(ENROLLMENT_KEY, null))?.let { return it }
        EventLog.awaitLoaded()   // on any thread: an answer worked out from a half-read log would be stored for good
        val log = EventLog.events.value.filter { it.kind == EventKind.SYSTEM }.map { it.title }
        val first = Enrollment.settle(Prefs.orgToken.isNotBlank(), Prefs.orgName, log)
        setEnrollment(ctx, first)
        if (first == Enrollment.UNCONFIRMED) runCatching {
            Notifier.alert(ctx, "Does an organization manage this phone?", "If your work or school set up ShieldLark here, confirm it in ShieldLark so they can still lock or erase this phone if it is lost. If not, there is nothing to do.", Severity.MEDIUM, route = "org")
        }
        return first
    }

    /** Written when the person enrolls, confirms, or leaves. commit(): it must be on disk before the next command is looked at. */
    @Synchronized
    fun setEnrollment(ctx: Context, kind: Enrollment) {
        ctx.applicationContext.getSharedPreferences(ENROLLMENT_FILE, Context.MODE_PRIVATE).edit().putString(ENROLLMENT_KEY, kind.name).commit()
        enrollmentChanges.value++
    }

    /**
     * Decides what to do with one command from the console and, in the same step, notes the decision (see
     * [CommandBrake.claim]): a command told to run is already marked as being carried out when this returns, so a second
     * check-in arriving at the same moment cannot run it too. [signatureB64] is the server's signature as sent (null
     * when there is none); [serverNow] is the console's clock from the same reply. [value] is what the command carries and
     * [valueSignatureB64] the signature over that ([CommandBrake.signedValue]).
     */
    fun claim(ctx: Context, id: Long, type: String, issuedAt: Long?, expiresAt: Long?, signatureB64: String?, serverNow: Long?, value: String? = null, valueSignatureB64: String? = null): CommandBrake.Verdict {
        val uid = EnterpriseClient.deviceUid(ctx)
        val signed: Boolean? = when {
            signatureB64 == null || value != null && valueSignatureB64 == null -> null
            issuedAt == null || expiresAt == null -> false
            else -> signatureOk(CommandBrake.signedText(uid, id, type, issuedAt, expiresAt), signatureB64) &&
                (value == null || signatureOk(CommandBrake.payloadText(uid, id, type, issuedAt, expiresAt, value), valueSignatureB64!!))
        }
        return brake(ctx).claim(CommandBrake.Incoming(id, type, issuedAt, expiresAt, signed, enrollment(ctx)), System.currentTimeMillis(), serverNow)
    }

    /**
     * The command that [claim] said to run is done, with this [result]. It keeps counting toward the hourly limits only
     * if the result says it did something on the phone ([CommandBrake.tookEffect]).
     */
    fun finish(ctx: Context, id: Long, type: String, result: String, issuedAt: Long? = null) {
        runCatching { brake(ctx).finish(id, type, System.currentTimeMillis(), result, CommandBrake.tookEffect(result), issuedAt) }
            .onFailure { CrashReporter.recordCaught("FleetCommandVerifier.finish", it) }
    }

    /** Remembers a refusal that was decided outside the brake (the check itself failing). */
    fun record(ctx: Context, id: Long, type: String, result: String, ran: Boolean, issuedAt: Long? = null) {
        runCatching { brake(ctx).record(id, type, System.currentTimeMillis(), result, ran, issuedAt) }
            .onFailure { CrashReporter.recordCaught("FleetCommandVerifier.record", it) }
    }

    /**
     * True when [signatureB64] is the Vigil server's Ed25519 signature over this exact text, which names this phone and the command.
     * The key is the one every Vigil app already carries for licenses ([BuildConfig.LICENSE_PUBKEY_HEX]). Any problem
     * (no key in this build, bad base64, wrong length) counts as "not signed".
     */
    internal fun signatureOk(text: String, signatureB64: String): Boolean {
        val keyHex = BuildConfig.LICENSE_PUBKEY_HEX.trim()
        if (keyHex.length != 64) return false
        return runCatching {
            val msg = text.toByteArray(Charsets.UTF_8)
            val key = keyHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            val signer = Ed25519Signer()
            signer.init(false, Ed25519PublicKeyParameters(key, 0))
            signer.update(msg, 0, msg.size)
            signer.verifySignature(Base64.decode(signatureB64, Base64.DEFAULT))
        }.getOrDefault(false)
    }
}
