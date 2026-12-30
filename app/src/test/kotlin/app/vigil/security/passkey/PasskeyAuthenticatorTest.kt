package app.vigil.security.passkey

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec

/**
 * A whole registration followed by a sign-in, checked the way a site's server checks them: it parses the attestation
 * object, takes the public key out of it, and verifies the assertion signature with that key.
 */
class PasskeyAuthenticatorTest {
    private val now = 1_780_000_000_000L
    private val creationJson = """
        {"challenge":"nhkQXfE59Jb97VyyNJkvDiXucMEvltduvcrDmGrODHY",
         "rp":{"name":"Example Shop","id":"example.com"},
         "user":{"id":"MTIzNDU2Nzg5MA","name":"alice@example.com","displayName":"Alice Doe"},
         "pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-257}],
         "authenticatorSelection":{"residentKey":"required","userVerification":"required"},
         "extensions":{"credProps":true}}
    """.trimIndent()
    private val appOrigin = "android:apk-key-hash:QKba8_RYYoc8_7s3jzpEtqzWubmQdjNqCnDONk5ROWk"

    private fun b64(s: String) = Base64Url.decode(s)!!
    private fun JsonObject.text(key: String) = this[key]!!.jsonPrimitive.content
    private fun sha256(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b)

    private fun register(json: String = creationJson, backedUp: Boolean = false): PasskeyAuthenticator.Registration {
        val options = WebAuthnRequests.parseCreation(json)
        val clientData = ClientData.serialize(ClientData.TYPE_CREATE, options.challenge, appOrigin, "com.example.shop")
        return PasskeyAuthenticator.register(options, options.rp.id!!, clientData, backedUp, now)
    }

    @Test fun registrationResponseHasEveryMemberTheSpecificationRequires() {
        val reg = register()
        val root = Json.parseToJsonElement(reg.responseJson).jsonObject
        assertEquals(setOf("id", "rawId", "type", "authenticatorAttachment", "response", "clientExtensionResults"), root.keys)
        assertEquals("public-key", root.text("type"))
        assertEquals("platform", root.text("authenticatorAttachment"))
        assertEquals(root.text("id"), root.text("rawId"))
        assertArrayEquals(reg.passkey.credentialId, b64(root.text("id")))
        assertEquals(32, reg.passkey.credentialId.size)
        assertFalse("base64url without padding", root.text("id").contains('='))

        val response = root["response"]!!.jsonObject
        assertEquals(setOf("clientDataJSON", "authenticatorData", "transports", "publicKey", "publicKeyAlgorithm", "attestationObject"), response.keys)
        assertEquals(-7, response["publicKeyAlgorithm"]!!.jsonPrimitive.int)
        assertFalse("publicKeyAlgorithm is a number, not text", response["publicKeyAlgorithm"]!!.jsonPrimitive.isString)
        assertEquals(listOf("internal", "hybrid"), (response["transports"] as JsonArray).map { (it as JsonPrimitive).content })
        assertEquals(true, root["clientExtensionResults"]!!.jsonObject["credProps"]!!.jsonObject["rk"]!!.jsonPrimitive.boolean)

        val clientData = Json.parseToJsonElement(String(b64(response.text("clientDataJSON")))).jsonObject
        assertEquals("webauthn.create", clientData.text("type"))
        assertEquals("nhkQXfE59Jb97VyyNJkvDiXucMEvltduvcrDmGrODHY", clientData.text("challenge"))
        assertEquals(appOrigin, clientData.text("origin"))
    }

    @Test fun attestationObjectCarriesTheNewCredentialInTheSpecifiedLayout() {
        val reg = register()
        val response = Json.parseToJsonElement(reg.responseJson).jsonObject["response"]!!.jsonObject
        val attestation = TestCbor.decode(b64(response.text("attestationObject")))
        val map = attestation.value as Map<*, *>
        assertEquals(listOf("fmt", "attStmt", "authData"), map.keys.toList())
        assertEquals("none", map["fmt"])
        assertEquals(emptyMap<Any?, Any?>(), map["attStmt"])

        val authData = map["authData"] as ByteArray
        assertArrayEquals("authenticatorData is the same bytes as inside the attestation object", authData, b64(response.text("authenticatorData")))
        assertArrayEquals(sha256("example.com".toByteArray()), authData.copyOfRange(0, 32))
        assertEquals("UP | UV | BE | AT", 0x4D, authData[32].toInt() and 0xFF)
        assertEquals("00000000", TestBytes.hex(authData.copyOfRange(33, 37)))
        assertEquals("the AAGUID is all zeros", "00".repeat(16), TestBytes.hex(authData.copyOfRange(37, 53)))
        assertEquals("0020", TestBytes.hex(authData.copyOfRange(53, 55)))
        assertArrayEquals(reg.passkey.credentialId, authData.copyOfRange(55, 87))

        val cose = TestCbor.decode(authData, 87)
        assertEquals("nothing follows the public key", authData.size, cose.end)
        val key = cose.value as Map<*, *>
        assertEquals(listOf(1L, 3L, -1L, -2L, -3L), key.keys.toList())
        assertEquals(2L, key[1L]); assertEquals(-7L, key[3L]); assertEquals(1L, key[-1L])
        val x = key[-2L] as ByteArray
        val y = key[-3L] as ByteArray
        assertEquals(32, x.size); assertEquals(32, y.size)

        // The convenience copy of the public key (SubjectPublicKeyInfo) is the same point as the COSE key.
        val spki = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(b64(response.text("publicKey")))) as ECPublicKey
        assertArrayEquals(x, PasskeyKeys.publicParts(spki).x)
        assertArrayEquals(y, PasskeyKeys.publicParts(spki).y)
    }

    @Test fun aSignInVerifiesWithThePublicKeyFromTheRegistration() {
        val reg = register()
        val regResponse = Json.parseToJsonElement(reg.responseJson).jsonObject["response"]!!.jsonObject
        val regAuthData = b64(regResponse.text("authenticatorData"))
        val cose = TestCbor.decode(regAuthData, 87).value as Map<*, *>
        val publicKey = FixedKey.publicKeyFromCoordinates(cose[-2L] as ByteArray, cose[-3L] as ByteArray)

        // The passkey goes through its stored form first, exactly as it does through the vault.
        val stored = PasskeyFields.parse(PasskeyFields.toFields(reg.passkey))!!
        val request = WebAuthnRequests.parseAssertion("""{"challenge":"T1xCsnxM2DNL2KdK5CLa6fMhD7OBqho6syzInk_n-Uo","rpId":"example.com","userVerification":"required"}""")
        val clientData = ClientData.serialize(ClientData.TYPE_GET, request.challenge, appOrigin, "com.example.shop")
        val assertion = PasskeyAuthenticator.assert(stored, clientData, ClientData.hash(clientData), backedUp = false)

        val root = Json.parseToJsonElement(assertion.responseJson).jsonObject
        assertEquals(setOf("id", "rawId", "type", "authenticatorAttachment", "response", "clientExtensionResults"), root.keys)
        assertEquals("public-key", root.text("type"))
        assertEquals(Base64Url.encode(reg.passkey.credentialId), root.text("id"))
        assertEquals(root.text("id"), root.text("rawId"))
        assertTrue(root["clientExtensionResults"]!!.jsonObject.isEmpty())
        val response = root["response"]!!.jsonObject
        assertEquals(setOf("clientDataJSON", "authenticatorData", "signature", "userHandle"), response.keys)
        assertEquals("1234567890", String(b64(response.text("userHandle"))))

        val authData = b64(response.text("authenticatorData"))
        assertEquals(37, authData.size)
        assertArrayEquals(sha256("example.com".toByteArray()), authData.copyOfRange(0, 32))
        assertEquals("UP | UV | BE, and no AT in an assertion", 0x0D, authData[32].toInt() and 0xFF)
        assertEquals("00000000", TestBytes.hex(authData.copyOfRange(33, 37)))
        assertEquals(0L, assertion.signCount)

        // What a server does (section 7.2): verify the signature over authData || SHA-256(clientDataJSON).
        val returnedClientData = b64(response.text("clientDataJSON"))
        val signature = b64(response.text("signature"))
        val signed = authData + sha256(returnedClientData)
        assertTrue(Signature.getInstance("SHA256withECDSA").run { initVerify(publicKey); update(signed); verify(signature) })
        assertTrue(LimitedVerification.verify(returnedClientData, "webauthn.get", request.challenge, appOrigin))
        // A different challenge, or a flipped flag, does not verify.
        assertFalse(Signature.getInstance("SHA256withECDSA").run { initVerify(publicKey); update(authData + sha256("x".toByteArray())); verify(signature) })
        val tampered = authData.copyOf().also { it[32] = 0x09 }
        assertFalse(Signature.getInstance("SHA256withECDSA").run { initVerify(publicKey); update(tampered + sha256(returnedClientData)); verify(signature) })
    }

    @Test fun aBrowserSuppliedHashIsWhatGetsSigned() {
        val reg = register()
        val regAuthData = b64(Json.parseToJsonElement(reg.responseJson).jsonObject["response"]!!.jsonObject.text("authenticatorData"))
        val cose = TestCbor.decode(regAuthData, 87).value as Map<*, *>
        val publicKey = FixedKey.publicKeyFromCoordinates(cose[-2L] as ByteArray, cose[-3L] as ByteArray)

        // The browser built its own client data and gave Vigil only the hash. Vigil's copy is a stand-in.
        val browserClientData = """{"type":"webauthn.get","challenge":"T1xCsnxM2DNL2KdK5CLa6fMhD7OBqho6syzInk_n-Uo","origin":"https://example.com","crossOrigin":false}""".toByteArray()
        val standIn = ClientData.serialize(ClientData.TYPE_GET, b64("T1xCsnxM2DNL2KdK5CLa6fMhD7OBqho6syzInk_n-Uo"), "https://example.com", null)
        val assertion = PasskeyAuthenticator.assert(reg.passkey, standIn, sha256(browserClientData), backedUp = true)
        val response = Json.parseToJsonElement(assertion.responseJson).jsonObject["response"]!!.jsonObject
        val authData = b64(response.text("authenticatorData"))
        assertEquals("UP | UV | BE | BS", 0x1D, authData[32].toInt() and 0xFF)
        assertTrue(Signature.getInstance("SHA256withECDSA").run { initVerify(publicKey); update(authData + sha256(browserClientData)); verify(b64(response.text("signature"))) })
    }

    @Test fun backupStateIsReportedOnlyWhenTheCallerSaysTheVaultIsBackedUp() {
        fun flags(reg: PasskeyAuthenticator.Registration) =
            b64(Json.parseToJsonElement(reg.responseJson).jsonObject["response"]!!.jsonObject.text("authenticatorData"))[32].toInt() and 0xFF
        assertEquals(0x4D, flags(register(backedUp = false)))
        assertEquals(0x5D, flags(register(backedUp = true)))
    }

    @Test fun theStoredPasskeyHoldsWhatTheContractSays() {
        val reg = register()
        val p = reg.passkey
        assertEquals("example.com", p.rpId)
        assertEquals("Example Shop", p.rpName)
        assertEquals("Example Shop", p.title)
        assertEquals("alice@example.com", p.userName)
        assertEquals("Alice Doe", p.userDisplayName)
        assertEquals("1234567890", String(p.userHandle))
        assertEquals(0L, p.signCount)
        assertEquals(now, p.created)
        assertEquals(0L, p.lastUsed)
        // PKCS#8 for an EC key starts with SEQUENCE, version 0, and the id-ecPublicKey algorithm identifier.
        val pkcs8 = b64(p.privateKey)
        assertEquals(0x30, pkcs8[0].toInt())
        assertTrue(TestBytes.hex(pkcs8).contains("06072a8648ce3d0201" + "06082a8648ce3d030107"))
    }

    @Test fun everyRegistrationGetsItsOwnCredentialIdAndKey() {
        val a = register().passkey
        val b = register().passkey
        assertFalse(a.credentialId.contentEquals(b.credentialId))
        assertNotEquals(a.privateKey, b.privateKey)
    }

    @Test fun credPropsIsAnsweredOnlyWhenAsked() {
        val withoutExtension = creationJson.replace(""""extensions":{"credProps":true}""", """"extensions":{}""")
        assertNotEquals(creationJson, withoutExtension)
        val root = Json.parseToJsonElement(register(withoutExtension).responseJson).jsonObject
        assertTrue(root["clientExtensionResults"]!!.jsonObject.isEmpty())
    }

    @Test fun aSiteThatDoesNotAcceptEs256IsDeclinedPlainly() {
        val rsaOnly = creationJson.replace("""{"type":"public-key","alg":-7},""", "")
        try { register(rsaOnly); fail("expected NOT_SUPPORTED") } catch (e: PasskeyException) {
            assertEquals(PasskeyError.NOT_SUPPORTED, e.error)
            assertTrue(e.message!!.contains("ES256"))
        }
    }

    @Test fun aRequestForASeparateSecurityKeyIsDeclined() {
        val roaming = creationJson.replace(""""residentKey":"required"""", """"residentKey":"required","authenticatorAttachment":"cross-platform"""")
        try { register(roaming); fail("expected NOT_SUPPORTED") } catch (e: PasskeyException) { assertEquals(PasskeyError.NOT_SUPPORTED, e.error) }
    }

    @Test fun aDamagedStoredKeyFailsWithAPlainMessageAndNoSignature() {
        val p = register().passkey
        fun withKey(key: String) = Passkey(p.rpId, p.rpName, p.userName, p.userDisplayName, p.userHandle, p.credentialId, key, p.signCount, p.created, p.lastUsed)
        val clientData = ClientData.serialize(ClientData.TYPE_GET, ByteArray(32), appOrigin, null)
        for (bad in listOf("not base64!", "AAAA", Base64Url.encode(ByteArray(64) { 5 }))) {
            try { PasskeyAuthenticator.assert(withKey(bad), clientData, ClientData.hash(clientData), false); fail("expected a failure for $bad") }
            catch (e: PasskeyException) { assertEquals(PasskeyError.UNKNOWN, e.error); assertNull(e.cause) }
        }
    }

    @Test fun aCounterThatWasAlreadyRunningKeepsCounting() {
        val p = register().passkey
        val imported = Passkey(p.rpId, p.rpName, p.userName, p.userDisplayName, p.userHandle, p.credentialId, p.privateKey, 41L, p.created, p.lastUsed)
        val clientData = ClientData.serialize(ClientData.TYPE_GET, ByteArray(32) { 1 }, appOrigin, null)
        val assertion = PasskeyAuthenticator.assert(imported, clientData, ClientData.hash(clientData), false)
        assertEquals(42L, assertion.signCount)
        val authData = b64(Json.parseToJsonElement(assertion.responseJson).jsonObject["response"]!!.jsonObject.text("authenticatorData"))
        assertEquals("0000002a", TestBytes.hex(authData.copyOfRange(33, 37)))
    }
}
