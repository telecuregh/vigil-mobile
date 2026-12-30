package app.vigil.security.passkey

import java.io.ByteArrayOutputStream
import java.security.MessageDigest

/** Why a passkey request was turned down, in the terms WebAuthn gives the calling app or website. */
enum class PasskeyError { ENCODING, NOT_SUPPORTED, CONSTRAINT, INVALID_STATE, SECURITY, NOT_ALLOWED, UNKNOWN }

/** A request Vigil will not carry out. [message] is plain English: it is shown to the person and handed to the caller. */
class PasskeyException(val error: PasskeyError, message: String) : Exception(message)

internal fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

/**
 * The client data a site's server checks: what kind of request this was, its challenge, and who asked (WebAuthn
 * Level 3, section 5.8.1). Vigil writes it only for Android apps. A browser writes its own and hands Vigil the hash.
 */
object ClientData {
    const val TYPE_CREATE = "webauthn.create"
    const val TYPE_GET = "webauthn.get"

    /**
     * Serializes exactly as section 5.8.1.1 prescribes: type, challenge, origin and crossOrigin in that order, then any
     * other member. Servers that use the specification's "limited verification algorithm" compare these bytes against a
     * template, so the order and the escaping are not a matter of taste.
     *
     * [androidPackageName] is the extra member Android's own passkey service adds for app callers.
     */
    fun serialize(type: String, challenge: ByteArray, origin: String, androidPackageName: String?): ByteArray {
        val out = ByteArrayOutputStream()
        out.write("{\"type\":".toByteArray(Charsets.US_ASCII))
        out.write(ccdToString(type))
        out.write(",\"challenge\":".toByteArray(Charsets.US_ASCII))
        out.write(ccdToString(Base64Url.encode(challenge)))
        out.write(",\"origin\":".toByteArray(Charsets.US_ASCII))
        out.write(ccdToString(origin))
        // Vigil writes client data for Android apps, which are never embedded in another site's frame: always false.
        out.write(",\"crossOrigin\":false".toByteArray(Charsets.US_ASCII))
        if (androidPackageName != null) {
            out.write(",\"androidPackageName\":".toByteArray(Charsets.US_ASCII))
            out.write(ccdToString(androidPackageName))
        }
        out.write('}'.code)
        return out.toByteArray()
    }

    fun hash(clientDataJson: ByteArray): ByteArray = sha256(clientDataJson)

    /** The specification's CCDToString: a JSON string with only the escapes it lists, hex digits in lower case. */
    internal fun ccdToString(text: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write('"'.code)
        var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            i += Character.charCount(cp)
            when {
                cp == 0x22 -> { out.write('\\'.code); out.write('"'.code) }
                cp == 0x5C -> { out.write('\\'.code); out.write('\\'.code) }
                cp < 0x20 -> out.write(("\\u" + cp.toString(16).padStart(4, '0')).toByteArray(Charsets.US_ASCII))
                else -> out.write(String(Character.toChars(cp)).toByteArray(Charsets.UTF_8))
            }
        }
        out.write('"'.code)
        return out.toByteArray()
    }
}

/** The authenticator data structure of WebAuthn Level 3, section 6.1: what the passkey holder vouches for. */
object AuthenticatorData {
    const val FLAG_UP = 0x01   // the person was present
    const val FLAG_UV = 0x04   // the person was verified (biometric, screen lock or master password)
    const val FLAG_BE = 0x08   // backup eligible: the passkey can exist on more than one device
    const val FLAG_BS = 0x10   // backup state: it is backed up right now
    const val FLAG_AT = 0x40   // attested credential data follows (registration only)

    /** rpIdHash, flags and signCount: the 37 bytes every authenticator data starts with. */
    const val HEADER_BYTES = 37

    fun flags(userVerified: Boolean, backedUp: Boolean, attested: Boolean): Int {
        // Vigil's passkeys live in the vault, which can be backed up and synced, so they are always backup eligible.
        // That bit must never change for a credential once it has been registered (section 6.1.3).
        var f = FLAG_UP or FLAG_BE
        if (userVerified) f = f or FLAG_UV
        if (backedUp) f = f or FLAG_BS
        if (attested) f = f or FLAG_AT
        return f
    }

    fun build(rpId: String, flags: Int, signCount: Long, attestedCredentialData: ByteArray? = null): ByteArray {
        require(signCount in 0..0xFFFFFFFFL) { "signCount out of range" }
        require((flags and FLAG_AT != 0) == (attestedCredentialData != null)) { "AT flag must match attested data" }
        require(flags and FLAG_BS == 0 || flags and FLAG_BE != 0) { "BS without BE is not allowed" }
        val out = ByteArrayOutputStream()
        out.write(sha256(rpId.toByteArray(Charsets.UTF_8)))
        out.write(flags and 0xFF)
        for (shift in 24 downTo 0 step 8) out.write((signCount ushr shift).toInt())
        if (attestedCredentialData != null) out.write(attestedCredentialData)
        return out.toByteArray()
    }

    /** Section 6.5.1: aaguid (16) | credential id length (2, big-endian) | credential id | COSE public key. */
    fun attestedCredentialData(aaguid: ByteArray, credentialId: ByteArray, cosePublicKey: ByteArray): ByteArray {
        require(aaguid.size == 16) { "aaguid must be 16 bytes" }
        require(credentialId.size in 1..1023) { "credential id must be 1 to 1023 bytes" }
        val out = ByteArrayOutputStream()
        out.write(aaguid)
        out.write(credentialId.size ushr 8)
        out.write(credentialId.size)
        out.write(credentialId)
        out.write(cosePublicKey)
        return out.toByteArray()
    }
}

/** COSE_Key encoding of a credential public key (RFC 9052 section 7, RFC 9053 section 7.1). */
object CoseKey {
    const val ALG_ES256 = -7

    /** An EC2 key on P-256 for ES256: {1: 2, 3: -7, -1: 1, -2: x, -3: y}, with x and y as 32-byte strings. */
    fun es256(x: ByteArray, y: ByteArray): ByteArray {
        require(x.size == 32 && y.size == 32) { "P-256 coordinates are 32 bytes each" }
        return Cbor.encode(CborMap(listOf(
            CborInt(1) to CborInt(2),
            CborInt(3) to CborInt(ALG_ES256.toLong()),
            CborInt(-1) to CborInt(1),
            CborInt(-2) to CborBytes(x),
            CborInt(-3) to CborBytes(y),
        )))
    }
}

/** The attestation object returned when a passkey is created (section 6.5.4). */
object Attestation {
    /**
     * Format "none" (section 8.7): Vigil makes no claim about what kind of device it runs on. A software vault has no
     * manufacturer key to sign such a claim with, and sending none also keeps the phone model out of the registration.
     */
    fun none(authenticatorData: ByteArray): ByteArray = Cbor.encode(CborMap(listOf(
        CborText("fmt") to CborText("none"),
        CborText("attStmt") to CborMap(emptyList()),
        CborText("authData") to CborBytes(authenticatorData),
    )))
}
