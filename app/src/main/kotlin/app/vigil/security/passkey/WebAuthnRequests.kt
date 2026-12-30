package app.vigil.security.passkey

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.longOrNull

/** The site a passkey belongs to. [id] is missing when the request leaves it to the caller's own web address. */
class RelyingParty(val id: String?, val name: String)

/** The account at that site. [id] is the site's opaque user handle, never shown to the person. */
class UserAccount(val id: ByteArray, val name: String, val displayName: String)

/** A request to create a passkey (PublicKeyCredentialCreationOptionsJSON, WebAuthn Level 3 section 5.1.8). */
class CreationOptions(
    val rp: RelyingParty,
    val user: UserAccount,
    val challenge: ByteArray,
    /** COSE algorithm numbers the site accepts for "public-key" credentials, in the site's order of preference. */
    val algorithms: List<Int>,
    /** Credential ids the site already has for this account; a passkey must not be created if Vigil holds one of them. */
    val excludeCredentials: List<ByteArray>,
    /** "platform", "cross-platform" or null when the site has no preference. */
    val authenticatorAttachment: String?,
    /** "required", "preferred" or "discouraged". Vigil's passkeys are always discoverable, which satisfies all three. */
    val residentKey: String,
    /** "required", "preferred" or "discouraged". Vigil verifies the person every time, which satisfies all three. */
    val userVerification: String,
    /** True when the site asked to be told whether the new passkey is discoverable (the credProps extension). */
    val credProps: Boolean,
)

/** A request to sign in with a passkey (PublicKeyCredentialRequestOptionsJSON, section 5.1.9). */
class AssertionOptions(
    val challenge: ByteArray,
    val rpId: String?,
    /** Credential ids the site will accept. Empty means any passkey for this site (a discoverable sign-in). */
    val allowCredentials: List<ByteArray>,
    val userVerification: String,
)

/**
 * Reads the two request documents Android hands a passkey provider. Unknown members are ignored, as the
 * specification requires; a missing or malformed required member declines the whole request with a plain reason.
 */
object WebAuthnRequests {
    private const val PUBLIC_KEY = "public-key"
    private const val MAX_NAME = 256        // names are shown and stored; a hostile request must not bloat the vault
    private const val MAX_REQUEST = 256 * 1024
    private val REQUIREMENTS = setOf("required", "preferred", "discouraged")

    fun parseCreation(requestJson: String): CreationOptions {
        val root = root(requestJson)
        val rpObj = root.obj("rp") ?: bad("The request does not say which site the passkey is for.")
        val rpId = rpObj.str("id")?.takeIf { it.isNotEmpty() }
        val rp = RelyingParty(rpId, rpObj.str("name").orEmpty().take(MAX_NAME))

        val userObj = root.obj("user") ?: bad("The request does not say which account the passkey is for.")
        val userId = userObj.bytes("id") ?: bad("The account id in the request is not valid.")
        // Section 5.1.3: a user handle is 1 to 64 bytes.
        if (userId.size !in 1..64) bad("The account id in the request has the wrong length.")
        val user = UserAccount(userId, userObj.str("name").orEmpty().take(MAX_NAME), userObj.str("displayName").orEmpty().take(MAX_NAME))

        val params = root.arr("pubKeyCredParams") ?: bad("The request does not list which kinds of passkey the site accepts.")
        // Section 5.1.3: an empty list means "ES256 or RS256"; entries of a type this version does not know are skipped.
        val algorithms = if (params.isEmpty()) listOf(CoseKey.ALG_ES256, -257) else params.mapNotNull { p ->
            val o = p as? JsonObject ?: return@mapNotNull null
            if (o.str("type") != PUBLIC_KEY) return@mapNotNull null
            (o["alg"] as? JsonPrimitive)?.takeIf { !it.isString }?.longOrNull?.takeIf { it in Int.MIN_VALUE..Int.MAX_VALUE }?.toInt()
        }

        val selection = root.obj("authenticatorSelection")
        val requireResident = (selection?.get("requireResidentKey") as? JsonPrimitive)?.booleanOrNull == true
        // Section 5.4.4: an absent or unknown residentKey falls back on the older requireResidentKey flag.
        val residentKey = selection?.str("residentKey")?.takeIf { it in REQUIREMENTS } ?: if (requireResident) "required" else "discouraged"

        return CreationOptions(
            rp = rp,
            user = user,
            challenge = challenge(root),
            algorithms = algorithms,
            excludeCredentials = descriptors(root, "excludeCredentials"),
            authenticatorAttachment = selection?.str("authenticatorAttachment")?.takeIf { it == "platform" || it == "cross-platform" },
            residentKey = residentKey,
            userVerification = selection?.str("userVerification")?.takeIf { it in REQUIREMENTS } ?: "preferred",
            credProps = (root.obj("extensions")?.get("credProps") as? JsonPrimitive)?.booleanOrNull == true,
        )
    }

    fun parseAssertion(requestJson: String): AssertionOptions {
        val root = root(requestJson)
        return AssertionOptions(
            challenge = challenge(root),
            rpId = root.str("rpId")?.takeIf { it.isNotEmpty() },
            allowCredentials = descriptors(root, "allowCredentials"),
            userVerification = root.str("userVerification")?.takeIf { it in REQUIREMENTS } ?: "preferred",
        )
    }

    private fun bad(message: String): Nothing = throw PasskeyException(PasskeyError.ENCODING, message)

    private fun root(text: String): JsonObject {
        if (text.length > MAX_REQUEST) bad("The passkey request is too large.")
        val parsed = try { Json.parseToJsonElement(text) } catch (_: Exception) { null }
        return parsed as? JsonObject ?: bad("The passkey request could not be read.")
    }

    private fun challenge(root: JsonObject): ByteArray {
        val c = root.bytes("challenge") ?: bad("The request has no valid challenge.")
        if (c.isEmpty()) bad("The request has an empty challenge.")
        return c
    }

    /** Credential descriptors of type "public-key". Other types are skipped; an id that is not base64url is an error. */
    private fun descriptors(root: JsonObject, key: String): List<ByteArray> {
        val list = root.arr(key) ?: return emptyList()
        return list.mapNotNull { d ->
            val o = d as? JsonObject ?: bad("The request has a credential entry that could not be read.")
            if (o.str("type") != PUBLIC_KEY) return@mapNotNull null
            o.bytes("id") ?: bad("The request has a credential id that is not valid.")
        }
    }

    private fun JsonObject.present(key: String): JsonElement? = this[key]?.takeIf { it !is JsonNull }
    private fun JsonObject.obj(key: String): JsonObject? = present(key) as? JsonObject
    private fun JsonObject.arr(key: String): JsonArray? = present(key) as? JsonArray
    private fun JsonObject.str(key: String): String? = (present(key) as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun JsonObject.bytes(key: String): ByteArray? = str(key)?.let { Base64Url.decode(it) }
}
