package app.vigil.security.knowledge

import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

/**
 * The signature check the app really uses: Ed25519 from BouncyCastle, the same library and call that already verify
 * license keys, caller ID statements and app updates. Android's own Ed25519 only exists from Android 13, and Vigil
 * supports Android 10, so the bundled library is used on every phone. Any error counts as "not signed".
 */
object BouncyCastleEd25519 : SignatureCheck {
    override fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean = runCatching {
        if (publicKey.size != 32 || signature.size != 64) return false
        val signer = Ed25519Signer()
        signer.init(false, Ed25519PublicKeyParameters(publicKey, 0))
        signer.update(message, 0, message.size)
        signer.verifySignature(signature)
    }.getOrDefault(false)
}
