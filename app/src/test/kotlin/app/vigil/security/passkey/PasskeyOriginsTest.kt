package app.vigil.security.passkey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

class PasskeyOriginsTest {
    @Test fun appOriginIsTheBase64UrlCertificateHash() {
        // SHA-256 and base64url of the text "test-signing-certificate", both computed with OpenSSL.
        val hash = MessageDigest.getInstance("SHA-256").digest("test-signing-certificate".toByteArray())
        assertEquals("40a6daf3f45862873cffbb378f3a44b6acd6b9b99076336a0a70ce364e513969", TestBytes.hex(hash))
        assertEquals("android:apk-key-hash:QKba8_RYYoc8_7s3jzpEtqzWubmQdjNqCnDONk5ROWk", PasskeyOrigins.appOrigin(hash))
        assertThrows(IllegalArgumentException::class.java) { PasskeyOrigins.appOrigin(ByteArray(20)) }
    }

    @Test fun relyingPartyIdsArePlainLowerCaseHostNames() {
        for (ok in listOf("example.com", "login.example.com", "a.b.c.d.example.co.uk", "xn--bcher-kva.example", "my-site.example", "localhost", "1password.com", "example.com1"))
            assertTrue(ok, PasskeyOrigins.isValidRpId(ok))
        for (bad in listOf(
            "", "Example.com", "EXAMPLE.COM", "https://example.com", "example.com/", "example.com:443", "example.com.", ".example.com", "exa mple.com",
            "example..com", "-example.com", "example-.com", "user@example.com", "example.com?x=1", "example.com#a", "192.168.1.1", "127.0.0.1", "10.0.0.1",
            "[::1]", "b\u00fccher.example", "example.com\n", "*.example.com", "a".repeat(64) + ".com", ("a".repeat(60) + ".").repeat(5) + "com",
        )) assertFalse(bad, PasskeyOrigins.isValidRpId(bad))
        assertTrue(PasskeyOrigins.isValidRpId("a".repeat(63) + ".com"))
    }

    @Test fun hostOfAWebOrigin() {
        assertEquals("example.com", PasskeyOrigins.hostOfWebOrigin("https://example.com"))
        assertEquals("login.example.com", PasskeyOrigins.hostOfWebOrigin("https://login.example.com:8443"))
        assertEquals("example.com", PasskeyOrigins.hostOfWebOrigin("https://example.com/"))
        assertEquals("example.com", PasskeyOrigins.hostOfWebOrigin("HTTPS://EXAMPLE.COM"))
        assertEquals("localhost", PasskeyOrigins.hostOfWebOrigin("http://localhost:3000"))
        for (bad in listOf(
            "", "example.com", "http://example.com", "ftp://example.com", "https://", "https://example.com/path", "https://example.com?q=1", "https://example.com#f",
            "https://user@example.com", "android:apk-key-hash:QKba8_RYYoc8_7s3jzpEtqzWubmQdjNqCnDONk5ROWk", "https://exa mple.com", "javascript:alert(1)", "file:///etc/hosts",
        )) assertNull(bad, PasskeyOrigins.hostOfWebOrigin(bad))
    }
}
