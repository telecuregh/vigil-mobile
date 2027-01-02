package app.vigil.security.license

import org.junit.Assert.*
import org.junit.Test

class PhoneLeaseTest {
    private val paid = License(Tier.PREMIUM,1,0,"key","test")
    private val receipt = PhoneLease(paid.id,paid.tier.wire,1000,500,1)
    @Test fun requiresMatchingLicensePlanAndTime() {
        assertEquals(receipt,PhoneLease.decode(receipt.encode()))
        assertTrue(receipt.validFor(paid,1100,600,1))
        assertFalse(receipt.validFor(paid.copy(tier=Tier.FAMILY),1100,600,1))
        assertFalse(receipt.validFor(paid.copy(id="new"),1100,600,1))
        assertFalse(receipt.validFor(paid,999,600,1))
        assertFalse(receipt.validFor(paid,1100,400,1))
        assertFalse(receipt.validFor(paid,1000+LeasePolicy.WINDOW_MS,600,1))
        assertNull(PhoneLease.decode("unknown".toByteArray()))
    }

    @Test fun authorizationsAreBoundToOneRequestAndPhone() {
        val privateKey = org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters(java.security.SecureRandom())
        val verifierKey = privateKey.generatePublicKey().encoded.joinToString("") { "%02x".format(it) }
        val challenge = "1".repeat(32)
        val request = "vigil-seat-v1|id|phone|$challenge|public".toByteArray()
        val signer = org.bouncycastle.crypto.signers.Ed25519Signer()
        signer.init(true, privateKey)
        signer.update(request, 0, request.size)
        val receipt = java.util.Base64.getEncoder().encodeToString(signer.generateSignature())
        fun valid(id: String = "id", phone: String = "phone", nonce: String = challenge,
                  key: String = "public", proof: String = receipt) =
            Licensing.verifySeat(id, phone, nonce, key, proof, verifierKey)
        assertTrue(valid())
        assertFalse(valid(phone = "other"))
        assertFalse(valid(nonce = "2".repeat(32)))
        assertFalse(valid(key = "other"))
        assertFalse(valid(id = "other"))
        assertFalse(valid(proof = "invalid"))
    }
}
