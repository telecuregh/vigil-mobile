package app.vigil.security.passkey

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

/** Client data, authenticator data, the COSE key and the attestation object, byte for byte against WebAuthn Level 3. */
class WebAuthnDataTest {
    private val challenge = TestBytes.unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    private val appOrigin = "android:apk-key-hash:QKba8_RYYoc8_7s3jzpEtqzWubmQdjNqCnDONk5ROWk"

    @Test fun clientDataForAnAppIsExactlyTheSpecifiedSerialization() {
        val json = ClientData.serialize(ClientData.TYPE_GET, challenge, appOrigin, "com.example.shop")
        assertEquals(
            "{\"type\":\"webauthn.get\",\"challenge\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\"," +
                "\"origin\":\"android:apk-key-hash:QKba8_RYYoc8_7s3jzpEtqzWubmQdjNqCnDONk5ROWk\",\"crossOrigin\":false," +
                "\"androidPackageName\":\"com.example.shop\"}",
            String(json, Charsets.UTF_8))
        // The fixed byte strings the specification spells out in section 5.8.1.1.
        val hex = TestBytes.hex(json)
        assertTrue(hex.startsWith("7b2274797065223a"))
        assertTrue(hex.contains("2c226368616c6c656e6765223a"))
        assertTrue(hex.contains("2c226f726967696e223a"))
        assertTrue(hex.contains("2c2263726f73734f726967696e223a66616c7365"))
    }

    @Test fun clientDataWithoutExtraMembersEndsRightAfterCrossOrigin() {
        val json = String(ClientData.serialize(ClientData.TYPE_CREATE, challenge, "https://example.com", null), Charsets.UTF_8)
        assertEquals("{\"type\":\"webauthn.create\",\"challenge\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"origin\":\"https://example.com\",\"crossOrigin\":false}", json)
    }

    @Test fun clientDataPassesTheLimitedVerificationAlgorithm() {
        for (pkg in listOf<String?>(null, "com.example.shop")) {
            for (type in listOf(ClientData.TYPE_CREATE, ClientData.TYPE_GET)) {
                val json = ClientData.serialize(type, challenge, appOrigin, pkg)
                assertTrue(LimitedVerification.verify(json, type, challenge, appOrigin))
                assertFalse(LimitedVerification.verify(json, type, challenge, "https://evil.example"))
                assertFalse(LimitedVerification.verify(json, type, challenge.copyOf().also { it[0] = 9 }, appOrigin))
                assertFalse(LimitedVerification.verify(json, if (type == ClientData.TYPE_GET) ClientData.TYPE_CREATE else ClientData.TYPE_GET, challenge, appOrigin))
            }
        }
    }

    @Test fun stringsAreEscapedTheWayCcdToStringSays() {
        fun ccd(s: String) = String(ClientData.ccdToString(s), Charsets.UTF_8)
        assertEquals("\"plain text!\"", ccd("plain text!"))
        assertEquals("\"a\\\"b\"", ccd("a\"b"))
        assertEquals("\"a\\\\b\"", ccd("a\\b"))
        assertEquals("\"line\\u000abreak\\u0009tab\\u0000nul\\u001f\"", ccd("line\nbreak\ttab\u0000nul\u001f"))
        // Everything from U+0020 up is written as UTF-8, never as an escape: "/" stays "/", DEL stays DEL.
        assertEquals("\"a/b\u007f\"", ccd("a/b\u007f"))
        assertEquals("22c3bce6b0b4f090859122", TestBytes.hex(ClientData.ccdToString("\u00fc\u6c34\ud800\udd51")))
    }

    @Test fun aQuoteInThePackageNameCannotBreakOutOfItsString() {
        val json = String(ClientData.serialize(ClientData.TYPE_GET, challenge, "https://example.com", "x\",\"origin\":\"https://evil.example"), Charsets.UTF_8)
        assertTrue(json.endsWith("\"androidPackageName\":\"x\\\",\\\"origin\\\":\\\"https://evil.example\"}"))
        // Still one JSON object with exactly one origin member.
        val parsed = kotlinx.serialization.json.Json.parseToJsonElement(json) as kotlinx.serialization.json.JsonObject
        assertEquals(setOf("type", "challenge", "origin", "crossOrigin", "androidPackageName"), parsed.keys)
    }

    @Test fun clientDataHashIsSha256OfTheBytes() {
        val json = ClientData.serialize(ClientData.TYPE_GET, challenge, appOrigin, null)
        assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(json), ClientData.hash(json))
    }

    @Test fun assertionAuthenticatorDataIsThirtySevenBytesInTheSpecifiedLayout() {
        val flags = AuthenticatorData.flags(userVerified = true, backedUp = false, attested = false)
        assertEquals(0x0D, flags)   // UP (0x01) | UV (0x04) | BE (0x08)
        val data = AuthenticatorData.build("example.com", flags, 0L)
        assertEquals(AuthenticatorData.HEADER_BYTES, data.size)
        // SHA-256("example.com"), computed with sha256sum.
        assertEquals("a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947", TestBytes.hex(data.copyOfRange(0, 32)))
        assertEquals(0x0D, data[32].toInt())
        assertEquals("00000000", TestBytes.hex(data.copyOfRange(33, 37)))
    }

    @Test fun flagBitsMatchTheSpecification() {
        assertEquals(0x09, AuthenticatorData.flags(userVerified = false, backedUp = false, attested = false))   // UP | BE
        assertEquals(0x1D, AuthenticatorData.flags(userVerified = true, backedUp = true, attested = false))     // UP | UV | BE | BS
        assertEquals(0x4D, AuthenticatorData.flags(userVerified = true, backedUp = false, attested = true))     // UP | UV | BE | AT
        assertEquals(0x5D, AuthenticatorData.flags(userVerified = true, backedUp = true, attested = true))      // UP | UV | BE | BS | AT
        // The reserved bits (1 and 5) and the extension bit (7) are never set.
        for (uv in listOf(false, true)) for (bs in listOf(false, true)) for (at in listOf(false, true))
            assertEquals(0, AuthenticatorData.flags(uv, bs, at) and 0xA2)
    }

    @Test fun signCountIsBigEndianAndBounded() {
        val data = AuthenticatorData.build("example.com", 0x0D, 0x01020304L)
        assertEquals("01020304", TestBytes.hex(data.copyOfRange(33, 37)))
        assertEquals("ffffffff", TestBytes.hex(AuthenticatorData.build("example.com", 0x0D, 0xFFFFFFFFL).copyOfRange(33, 37)))
        assertThrows(IllegalArgumentException::class.java) { AuthenticatorData.build("example.com", 0x0D, 0x100000000L) }
        assertThrows(IllegalArgumentException::class.java) { AuthenticatorData.build("example.com", 0x0D, -1L) }
    }

    @Test fun attestedFlagAndAttestedDataMustAgree() {
        val attested = AuthenticatorData.attestedCredentialData(ByteArray(16), ByteArray(32) { 1 }, CoseKey.es256(ByteArray(32), ByteArray(32)))
        assertThrows(IllegalArgumentException::class.java) { AuthenticatorData.build("example.com", 0x0D, 0L, attested) }
        assertThrows(IllegalArgumentException::class.java) { AuthenticatorData.build("example.com", 0x4D, 0L, null) }
        // Backup state without backup eligibility is the one combination the specification forbids.
        assertThrows(IllegalArgumentException::class.java) { AuthenticatorData.build("example.com", 0x15, 0L, null) }
    }

    @Test fun attestedCredentialDataOffsets() {
        val aaguid = ByteArray(16) { (0xA0 + it).toByte() }
        val credentialId = ByteArray(300) { (it % 251).toByte() }
        val cose = CoseKey.es256(ByteArray(32) { 2 }, ByteArray(32) { 3 })
        val attested = AuthenticatorData.attestedCredentialData(aaguid, credentialId, cose)
        val data = AuthenticatorData.build("example.com", 0x4D, 0L, attested)
        assertArrayEquals(aaguid, data.copyOfRange(37, 53))
        assertEquals("012c", TestBytes.hex(data.copyOfRange(53, 55)))    // 300, big-endian
        assertArrayEquals(credentialId, data.copyOfRange(55, 355))
        assertArrayEquals(cose, data.copyOfRange(355, data.size))
        // The COSE key is the last thing in the structure and describes its own length.
        assertEquals(data.size, TestCbor.decode(data, 355).end)
        assertThrows(IllegalArgumentException::class.java) { AuthenticatorData.attestedCredentialData(aaguid, ByteArray(0), cose) }
        assertThrows(IllegalArgumentException::class.java) { AuthenticatorData.attestedCredentialData(aaguid, ByteArray(1024), cose) }
        assertThrows(IllegalArgumentException::class.java) { AuthenticatorData.attestedCredentialData(ByteArray(15), credentialId, cose) }
    }

    @Test fun coseKeyMatchesTheExampleInSection6511() {
        val x = "65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d"
        val y = "1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c"
        assertEquals("a5" + "0102" + "0326" + "2001" + "215820" + x + "225820" + y, TestBytes.hex(CoseKey.es256(TestBytes.unhex(x), TestBytes.unhex(y))))
        assertThrows(IllegalArgumentException::class.java) { CoseKey.es256(ByteArray(31), ByteArray(32)) }
    }

    @Test fun noneAttestationObjectIsFmtAttStmtAuthData() {
        val authData = ByteArray(37) { it.toByte() }
        val encoded = Attestation.none(authData)
        // a3 | "fmt": "none" | "attStmt": {} | "authData": h'...'
        assertEquals("a3" + "63666d74" + "646e6f6e65" + "6761747453746d74" + "a0" + "686175746844617461" + "5825" + TestBytes.hex(authData), TestBytes.hex(encoded))
        val map = TestCbor.decode(encoded).value as Map<*, *>
        assertEquals("none", map["fmt"])
        assertEquals(emptyMap<Any?, Any?>(), map["attStmt"])
        assertArrayEquals(authData, map["authData"] as ByteArray)
    }
}
