package app.vigil.security.enterprise

import org.junit.Assert.*
import org.junit.Test
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

class DeviceProofTest {
    private val pair = KeyPairGenerator.getInstance("EC").run { initialize(ECGenParameterSpec("secp256r1")); generateKeyPair() }
    private val uid = "ab".repeat(16)
    private fun sign(t: ByteArray) = DeviceProof.Signed(pair.public.encoded, Signature.getInstance("SHA256withECDSA").run { initSign(pair.private); update(t); sign() })

    @Test fun theSignedTextIsTheOneInTheContract() =
        assertEquals("vigil-device-v1\nPOST\n/api/device/enroll\n$uid\n1798480000000", DeviceProof.text("POST", "/api/device/enroll", uid, 1798480000000))

    @Test fun whatIsSentCanBeCheckedAsTheServerDoes() {
        val h = DeviceProof.headers("POST", "/api/device/activate", uid, 1798480000000, ::sign)
        assertEquals(setOf("X-Device-Key", "X-Device-Proof"), h.keys)
        // The shapes server/src/deviceKey.ts accepts.
        val m = Regex("^(\\d{10,16})\\.([A-Za-z0-9+/]{8,200}={0,2})$").matchEntire(h["X-Device-Proof"]!!)!!
        assertTrue(h["X-Device-Key"]!!.length <= 400 && Regex("^[A-Za-z0-9+/]+={0,2}$").matches(h["X-Device-Key"]!!))
        assertEquals("1798480000000", m.groupValues[1])
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(h["X-Device-Key"])))
        fun ok(text: String) = Signature.getInstance("SHA256withECDSA").run { initVerify(key); update(text.toByteArray()); verify(Base64.getDecoder().decode(m.groupValues[2])) }
        assertTrue(ok("vigil-device-v1\nPOST\n/api/device/activate\n$uid\n1798480000000"))
        assertFalse("another route", ok("vigil-device-v1\nPOST\n/api/device/enroll\n$uid\n1798480000000"))
    }
    @Test fun withoutAKeyTheRequestGoesWithoutProof() {
        assertTrue(DeviceProof.headers("POST", "/x", uid, 1, { null }).isEmpty())
        assertTrue(DeviceProof.headers("POST", "/x", uid, 1, { throw IllegalStateException("keystore") }).isEmpty())
    }
    @Test fun onlyARefusalForTheClockIsAskedAgain() {
        assertEquals(1798480000000, DeviceProof.retryAt(409, "1798480000000"))
        for ((c, t) in listOf(409 to null, 409 to "", 409 to "soon", 409 to "-5", 409 to "99999999999999999999", 200 to "1798480000000", 403 to "1798480000000", 500 to "1798480000000")) assertNull("$c $t", DeviceProof.retryAt(c, t))
    }
    /** Every request that can return a token or joins a family is proved, and no other. */
    @Test fun theRightRequestsAreProved() {
        val s = java.io.File("src/main/kotlin/app/vigil/security/enterprise/EnterpriseClient.kt").readText()
        for (route in listOf("/api/device/enroll", "/api/device/activate", "/api/device/trial", "/api/family/join", "/api/family/join-with-enroll")) {
            val uses = Regex(Regex.escape("\"$route\"")).findAll(s).toList(); assertTrue(route, uses.isNotEmpty())
            for (u in uses) assertTrue(route, "proveAs = " in s.substring(u.range.first, minOf(s.length, u.range.first + 600)).substringBefore("Prefs.orgToken = "))
        }
        // activate is asked from three places: a new license, the check at each start, and after a refused token.
        assertEquals(7, Regex("proveAs = (?:deviceUid|Prefs)").findAll(s).count())
    }
}
