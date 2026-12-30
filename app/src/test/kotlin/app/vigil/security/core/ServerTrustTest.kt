package app.vigil.security.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ServerTrustTest {
    @Test fun anotherHostIsAnotherServer() {
        assertTrue(ServerTrust.same("https://a.example/", "https://A.example"))
        assertTrue(ServerTrust.same("", ""))
        assertFalse(ServerTrust.same("https://a.example", "https://b.example"))
        assertFalse(ServerTrust.same("https://a.example", ""))
        assertFalse(ServerTrust.same("not a server", "not a server"))
        assertFalse(ServerTrust.same("https://a.example@b.example", "https://a.example"))
    }
}
