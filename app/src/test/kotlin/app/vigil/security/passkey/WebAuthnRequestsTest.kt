package app.vigil.security.passkey

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class WebAuthnRequestsTest {
    /** A registration request of the shape a typical site sends (PublicKeyCredentialCreationOptionsJSON). */
    private val creation = """
        {
          "challenge": "nhkQXfE59Jb97VyyNJkvDiXucMEvltduvcrDmGrODHY",
          "rp": {"name": "Example Shop", "id": "example.com"},
          "user": {"id": "MTIzNDU2Nzg5MA", "name": "alice@example.com", "displayName": "Alice Doe"},
          "pubKeyCredParams": [{"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}],
          "timeout": 60000,
          "excludeCredentials": [
            {"id": "AQIDBA", "type": "public-key", "transports": ["internal"]},
            {"id": "BQYHCA", "type": "public-key"}
          ],
          "authenticatorSelection": {"authenticatorAttachment": "platform", "residentKey": "required", "requireResidentKey": true, "userVerification": "required"},
          "attestation": "none",
          "extensions": {"credProps": true},
          "somethingNew": {"ignored": true}
        }
    """.trimIndent()

    private fun declined(block: () -> Unit): PasskeyException {
        try { block() } catch (e: PasskeyException) { return e }
        fail("expected the request to be declined"); throw AssertionError()
    }

    @Test fun readsACompleteCreationRequest() {
        val o = WebAuthnRequests.parseCreation(creation)
        assertEquals("example.com", o.rp.id)
        assertEquals("Example Shop", o.rp.name)
        assertEquals("1234567890", String(o.user.id))
        assertEquals("alice@example.com", o.user.name)
        assertEquals("Alice Doe", o.user.displayName)
        assertEquals(32, o.challenge.size)
        assertEquals("nhkQXfE59Jb97VyyNJkvDiXucMEvltduvcrDmGrODHY", Base64Url.encode(o.challenge))
        assertEquals(listOf(-8, -7, -257), o.algorithms)
        assertEquals(2, o.excludeCredentials.size)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), o.excludeCredentials[0])
        assertArrayEquals(byteArrayOf(5, 6, 7, 8), o.excludeCredentials[1])
        assertEquals("platform", o.authenticatorAttachment)
        assertEquals("required", o.residentKey)
        assertEquals("required", o.userVerification)
        assertTrue(o.credProps)
    }

    @Test fun minimalCreationRequestGetsTheSpecifiedDefaults() {
        val o = WebAuthnRequests.parseCreation("""{"challenge":"AAAA","rp":{"name":"Site"},"user":{"id":"AQ","name":"bob","displayName":""},"pubKeyCredParams":[{"type":"public-key","alg":-7}]}""")
        assertNull(o.rp.id)
        assertEquals(emptyList<ByteArray>(), o.excludeCredentials)
        assertNull(o.authenticatorAttachment)
        assertEquals("discouraged", o.residentKey)
        assertEquals("preferred", o.userVerification)
        assertFalse(o.credProps)
    }

    @Test fun residentKeyFallsBackOnTheOlderFlag() {
        fun rk(selection: String) = WebAuthnRequests.parseCreation(
            """{"challenge":"AAAA","rp":{"name":"S","id":"s.example"},"user":{"id":"AQ","name":"u","displayName":"u"},"pubKeyCredParams":[],"authenticatorSelection":$selection}""").residentKey
        assertEquals("required", rk("""{"requireResidentKey":true}"""))
        assertEquals("discouraged", rk("""{"requireResidentKey":false}"""))
        assertEquals("preferred", rk("""{"residentKey":"preferred","requireResidentKey":true}"""))
        assertEquals("required", rk("""{"residentKey":"something-new","requireResidentKey":true}"""))
        assertEquals("discouraged", rk("""{}"""))
    }

    @Test fun anEmptyAlgorithmListMeansTheSpecifiedDefaults() {
        val o = WebAuthnRequests.parseCreation("""{"challenge":"AAAA","rp":{"name":"S"},"user":{"id":"AQ","name":"u","displayName":"u"},"pubKeyCredParams":[]}""")
        assertEquals(listOf(-7, -257), o.algorithms)
    }

    @Test fun algorithmEntriesOfAnotherTypeOrShapeAreSkipped() {
        val o = WebAuthnRequests.parseCreation(
            """{"challenge":"AAAA","rp":{"name":"S"},"user":{"id":"AQ","name":"u","displayName":"u"},
               "pubKeyCredParams":[{"type":"future-type","alg":-7},{"type":"public-key","alg":"-7"},{"type":"public-key"},7,{"type":"public-key","alg":-257}]}""")
        assertEquals(listOf(-257), o.algorithms)
    }

    @Test fun malformedCreationRequestsAreDeclinedAsEncodingErrors() {
        val base = """"rp":{"name":"S","id":"s.example"},"user":{"id":"AQ","name":"u","displayName":"u"},"pubKeyCredParams":[{"type":"public-key","alg":-7}]"""
        val cases = listOf(
            "not json at all",
            "[1,2,3]",
            """{$base}""",                                                         // no challenge
            """{"challenge":"",$base}""",                                          // empty challenge
            """{"challenge":"a+b/",$base}""",                                      // ordinary base64, not base64url
            """{"challenge":12345,$base}""",                                       // not a string
            """{"challenge":"AAAA","user":{"id":"AQ","name":"u","displayName":"u"},"pubKeyCredParams":[]}""",   // no rp
            """{"challenge":"AAAA","rp":{"name":"S"},"pubKeyCredParams":[]}""",    // no user
            """{"challenge":"AAAA","rp":{"name":"S"},"user":{"name":"u","displayName":"u"},"pubKeyCredParams":[]}""",   // no user id
            """{"challenge":"AAAA","rp":{"name":"S"},"user":{"id":"","name":"u","displayName":"u"},"pubKeyCredParams":[]}""",   // empty user id
            """{"challenge":"AAAA","rp":{"name":"S"},"user":{"id":"${Base64Url.encode(ByteArray(65))}","name":"u","displayName":"u"},"pubKeyCredParams":[]}""",   // 65-byte user id
            """{"challenge":"AAAA","rp":{"name":"S"},"user":{"id":"AQ","name":"u","displayName":"u"}}""",       // no pubKeyCredParams
            """{"challenge":"AAAA",$base,"excludeCredentials":[{"type":"public-key","id":"***"}]}""",
            """{"challenge":"AAAA",$base,"excludeCredentials":["AQID"]}""",
        )
        for (c in cases) assertEquals(c, PasskeyError.ENCODING, declined { WebAuthnRequests.parseCreation(c) }.error)
    }

    @Test fun aSixtyFourByteUserIdIsAccepted() {
        val o = WebAuthnRequests.parseCreation("""{"challenge":"AAAA","rp":{"name":"S"},"user":{"id":"${Base64Url.encode(ByteArray(64) { 7 })}","name":"u","displayName":"u"},"pubKeyCredParams":[]}""")
        assertEquals(64, o.user.id.size)
    }

    @Test fun veryLongNamesAreCutSoARequestCannotBloatTheVault() {
        val long = "n".repeat(5000)
        val o = WebAuthnRequests.parseCreation("""{"challenge":"AAAA","rp":{"name":"$long"},"user":{"id":"AQ","name":"$long","displayName":"$long"},"pubKeyCredParams":[]}""")
        assertEquals(256, o.rp.name.length)
        assertEquals(256, o.user.name.length)
        assertEquals(256, o.user.displayName.length)
    }

    @Test fun anOversizedRequestIsDeclined() {
        val huge = """{"challenge":"AAAA","pad":"${"x".repeat(300_000)}"}"""
        assertEquals(PasskeyError.ENCODING, declined { WebAuthnRequests.parseAssertion(huge) }.error)
    }

    @Test fun descriptorsOfAnotherTypeAreSkipped() {
        val o = WebAuthnRequests.parseAssertion("""{"challenge":"AAAA","rpId":"example.com","allowCredentials":[{"type":"future","id":"AQID"},{"type":"public-key","id":"BAUG"}]}""")
        assertEquals(1, o.allowCredentials.size)
        assertArrayEquals(byteArrayOf(4, 5, 6), o.allowCredentials[0])
    }

    @Test fun readsAnAssertionRequest() {
        val o = WebAuthnRequests.parseAssertion("""{"challenge":"T1xCsnxM2DNL2KdK5CLa6fMhD7OBqho6syzInk_n-Uo","timeout":1800000,"rpId":"example.com","allowCredentials":[],"userVerification":"required","hints":[]}""")
        assertEquals("example.com", o.rpId)
        assertEquals(32, o.challenge.size)
        assertTrue(o.allowCredentials.isEmpty())
        assertEquals("required", o.userVerification)
    }

    @Test fun assertionDefaultsAndPaddedChallenge() {
        val o = WebAuthnRequests.parseAssertion("""{"challenge":"AQIDBA=="}""")
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), o.challenge)
        assertNull(o.rpId)
        assertTrue(o.allowCredentials.isEmpty())
        assertEquals("preferred", o.userVerification)
        assertEquals("preferred", WebAuthnRequests.parseAssertion("""{"challenge":"AQID","userVerification":"whatever"}""").userVerification)
        assertNull(WebAuthnRequests.parseAssertion("""{"challenge":"AQID","rpId":""}""").rpId)
        assertNull(WebAuthnRequests.parseAssertion("""{"challenge":"AQID","rpId":null,"allowCredentials":null}""").rpId)
    }

    @Test fun malformedAssertionRequestsAreDeclined() {
        for (c in listOf("{", "{}", """{"challenge":"a b"}""", """{"challenge":"AQID","allowCredentials":[{"type":"public-key"}]}""", """{"challenge":"AQID","allowCredentials":[{"type":"public-key","id":"+/+/"}]}"""))
            assertEquals(c, PasskeyError.ENCODING, declined { WebAuthnRequests.parseAssertion(c) }.error)
    }

    @Test fun base64UrlIsStrict() {
        assertArrayEquals(byteArrayOf(-5, -1), Base64Url.decode("-_8"))
        assertArrayEquals(byteArrayOf(-5, -1), Base64Url.decode("-_8="))
        assertArrayEquals(ByteArray(0), Base64Url.decode(""))
        assertNull(Base64Url.decode("+/8"))        // ordinary base64 alphabet
        assertNull(Base64Url.decode("-_8 "))       // whitespace
        assertNull(Base64Url.decode("A"))          // impossible length
        assertNull(Base64Url.decode("AA==="))      // too much padding
        assertNull(Base64Url.decode("A=A"))        // padding in the middle
        assertEquals("-_8", Base64Url.encode(byteArrayOf(-5, -1)))
        assertEquals("", Base64Url.encode(ByteArray(0)))
        val all = ByteArray(256) { it.toByte() }
        assertArrayEquals(all, Base64Url.decode(Base64Url.encode(all)))
        assertFalse(Base64Url.encode(all).contains('='))
    }
}
