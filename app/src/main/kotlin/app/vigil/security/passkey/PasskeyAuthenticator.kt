package app.vigil.security.passkey

import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.security.SecureRandom

/**
 * The two things a passkey holder does: make a new passkey for a site, and sign a site's challenge with one. Both
 * return the JSON that Android's Credential Manager passes back to the app or browser unchanged
 * (RegistrationResponseJSON and AuthenticationResponseJSON, WebAuthn Level 3 section 5.1).
 *
 * Nothing here decides whether the request should be honored. The caller has already checked who is asking, that the
 * site matches, and that the person agreed and was verified.
 */
object PasskeyAuthenticator {
    /**
     * All zeros: Vigil does not announce itself to websites. With attestation "none" this value proves nothing anyway,
     * and sites use it only to print a provider name next to the passkey.
     */
    private val AAGUID = ByteArray(16)

    /** "internal": used on this phone. "hybrid": used from a nearby computer by scanning its QR code with this phone. */
    private val TRANSPORTS = listOf("internal", "hybrid")

    private const val CREDENTIAL_ID_BYTES = 32

    /**
     * Declines, in plain words, a request Vigil cannot meet: a site that does not accept ES256 keys, or one that
     * wants a separate security key rather than a passkey kept on the phone. Checked before the person is asked
     * anything, and again when the passkey is made.
     */
    fun requireCreatable(options: CreationOptions) {
        if (CoseKey.ALG_ES256 !in options.algorithms)
            throw PasskeyException(PasskeyError.NOT_SUPPORTED, "This site asked for a kind of passkey ShieldLark can't create. ShieldLark makes ES256 passkeys only.")
        if (options.authenticatorAttachment == "cross-platform")
            throw PasskeyException(PasskeyError.NOT_SUPPORTED, "This site asked for a separate security key, not a passkey saved on the phone.")
    }

    /** A new passkey ready to be stored, and the answer for the site. Nothing is returned to the site unless it is stored first. */
    class Registration(val passkey: Passkey, val responseJson: String)

    /**
     * @param rpId the site the passkey is bound to, already validated by the caller
     * @param clientDataJson what goes back as clientDataJSON. A browser replaces it with its own copy.
     * @param backedUp whether the vault is backed up or synced right now (the BS flag)
     */
    fun register(options: CreationOptions, rpId: String, clientDataJson: ByteArray, backedUp: Boolean, now: Long, random: SecureRandom = SecureRandom()): Registration {
        requireCreatable(options)
        val credentialId = ByteArray(CREDENTIAL_ID_BYTES).also { random.nextBytes(it) }
        val keys = PasskeyKeys.generate()
        try {
            val flags = AuthenticatorData.flags(userVerified = true, backedUp = backedUp, attested = true)
            val attested = AuthenticatorData.attestedCredentialData(AAGUID, credentialId, CoseKey.es256(keys.x, keys.y))
            val authData = AuthenticatorData.build(rpId, flags, 0L, attested)
            val id = Base64Url.encode(credentialId)
            val response = buildJsonObject {
                put("id", id)
                put("rawId", id)
                put("type", "public-key")
                put("authenticatorAttachment", "platform")
                putJsonObject("response") {
                    put("clientDataJSON", Base64Url.encode(clientDataJson))
                    put("authenticatorData", Base64Url.encode(authData))
                    putJsonArray("transports") { TRANSPORTS.forEach { add(it) } }
                    put("publicKey", Base64Url.encode(keys.spki))
                    put("publicKeyAlgorithm", JsonPrimitive(CoseKey.ALG_ES256))
                    put("attestationObject", Base64Url.encode(Attestation.none(authData)))
                }
                putJsonObject("clientExtensionResults") {
                    // Only answered when asked. Every Vigil passkey is discoverable, so the answer is always true.
                    if (options.credProps) putJsonObject("credProps") { put("rk", true) }
                }
            }
            val passkey = Passkey(
                rpId = rpId,
                rpName = options.rp.name,
                userName = options.user.name,
                userDisplayName = options.user.displayName,
                userHandle = options.user.id,
                credentialId = credentialId,
                privateKey = Base64Url.encode(keys.privatePkcs8),
                signCount = 0L,
                created = now,
                lastUsed = 0L,
            )
            return Registration(passkey, response.toString())
        } finally {
            keys.wipe()
        }
    }

    /** The answer for the site and the counter value that was signed, which the caller must store. */
    class Assertion(val responseJson: String, val signCount: Long)

    /**
     * @param clientDataHash the hash the signature covers: the browser's own when a browser asked, otherwise the hash
     *   of [clientDataJson]
     */
    fun assert(passkey: Passkey, clientDataJson: ByteArray, clientDataHash: ByteArray, backedUp: Boolean): Assertion {
        require(clientDataHash.size == 32) { "clientDataHash must be a SHA-256 hash" }
        val signCount = PasskeyMatch.nextSignCount(passkey.signCount)
        val flags = AuthenticatorData.flags(userVerified = true, backedUp = backedUp, attested = false)
        val authData = AuthenticatorData.build(passkey.rpId, flags, signCount)
        val pkcs8 = Base64Url.decode(passkey.privateKey)
            ?: throw PasskeyException(PasskeyError.UNKNOWN, "This passkey is damaged and can't be used.")
        val signature = try {
            // Section 6.3.3: the signature is over authenticatorData followed directly by the client data hash.
            PasskeyKeys.sign(pkcs8, authData + clientDataHash)
        } catch (e: PasskeyException) {
            throw e
        } catch (_: Exception) {
            throw PasskeyException(PasskeyError.UNKNOWN, "This passkey is damaged and can't be used.")
        } finally {
            pkcs8.fill(0)
        }
        val id = Base64Url.encode(passkey.credentialId)
        val response = buildJsonObject {
            put("id", id)
            put("rawId", id)
            put("type", "public-key")
            put("authenticatorAttachment", "platform")
            putJsonObject("response") {
                put("clientDataJSON", Base64Url.encode(clientDataJson))
                put("authenticatorData", Base64Url.encode(authData))
                put("signature", Base64Url.encode(signature))
                put("userHandle", Base64Url.encode(passkey.userHandle))
            }
            putJsonObject("clientExtensionResults") {}
        }
        return Assertion(response.toString(), signCount)
    }
}
