package app.vigil.security.core

import app.vigil.security.core.SignatureVerdict.GENUINE
import app.vigil.security.core.SignatureVerdict.REPACKAGED
import app.vigil.security.core.SignatureVerdict.UNKNOWN
import org.junit.Assert.assertEquals
import org.junit.Test

class SignatureVerdictTest {
    private val release = "a".repeat(64)
    private val play = "b".repeat(64)
    private val other = "c".repeat(64)

    @Test fun `direct download`() {
        assertEquals(GENUINE, SignatureVerdict.judge(release.uppercase(), false, release, ""))
        assertEquals(REPACKAGED, SignatureVerdict.judge(other, false, release, ""))
        // Google's certificate has no business on a direct download.
        assertEquals(REPACKAGED, SignatureVerdict.judge(play, false, release, play))
    }

    @Test fun `play build accepts Google's certificate and the owner's own`() {
        assertEquals(GENUINE, SignatureVerdict.judge(play, true, release, play))
        assertEquals(GENUINE, SignatureVerdict.judge(release, true, release, play))
        assertEquals(REPACKAGED, SignatureVerdict.judge(other, true, release, play))
    }

    @Test fun `a play build without the certificate, or a phone that gives none, never locks`() {
        assertEquals(UNKNOWN, SignatureVerdict.judge(play, true, release, ""))
        assertEquals(UNKNOWN, SignatureVerdict.judge(null, true, release, play))
        assertEquals(UNKNOWN, SignatureVerdict.judge(null, false, release, ""))
    }
}
