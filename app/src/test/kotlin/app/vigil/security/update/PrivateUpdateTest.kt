package app.vigil.security.update

import app.vigil.security.BuildConfig
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.Assert.*
import org.junit.Test

/** Signs with a key made up here, so replacing Vigil's own signing keys never breaks this test. */
class PrivateUpdateTest {
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    private val key = Ed25519PrivateKeyParameters(ByteArray(32) { (it + 1).toByte() }, 0)
    private val publicHex = hex(key.generatePublicKey().encoded)
    private val unsigned = UpdateManifest(versionCode = 119, versionName = "2.1.82", apkUrl = PhoneUpdates.apk,
        sha256 = "ab".repeat(32), size = 781919526, notes = "Private ShieldLark update", minSdk = 29, mandatory = false, signature = "")
    private val release = unsigned.copy(signature = Ed25519Signer().run {
        init(true, key)
        val text = unsigned.canonical().toByteArray(); update(text, 0, text.size)
        hex(generateSignature())
    })

    @Test fun acceptsSignedReleaseAndRejectsChanges() {
        assertTrue(UpdateManager.verifyManifest(release, publicHex))
        assertFalse(UpdateManager.verifyManifest(release.copy(versionCode = 999), publicHex))
        assertFalse(UpdateManager.verifyManifest(release.copy(apkUrl = "https://example.invalid"), publicHex))
        assertFalse(UpdateManager.verifyManifest(release.copy(sha256 = "0".repeat(64)), publicHex))
        assertFalse(UpdateManager.verifyManifest(release.copy(signature = ""), publicHex))
    }

    @Test fun theAppTrustsOnlyItsOwnKey() {
        assertTrue(BuildConfig.UPDATE_PUBKEY_HEX.matches(Regex("[0-9a-f]{64}")))
        assertFalse("signed by a stranger", UpdateManager.verifyManifest(release))
    }

    /** The exact text tools/sign-phone-update.py signs. If this changes, phones refuse every update. */
    @Test fun signedTextMatchesTheSigningTool() {
        assertEquals("119\n2.1.82\n${PhoneUpdates.apk}\n${"ab".repeat(32)}\n781919526\nPrivate ShieldLark update\n29\nfalse", unsigned.canonical())
    }
}
