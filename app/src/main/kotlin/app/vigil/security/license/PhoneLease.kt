package app.vigil.security.license

import app.vigil.security.core.KeystoreCrypto
import java.util.Base64

/** Only a successful activation may issue a new receipt. The OS supplies a fresh IV on every seal. */
internal data class PhoneLease(val id: String, val tier: String, val wall: Long, val elapsed: Long, val boot: Int) {
    fun validFor(license: License, now: Long, uptime: Long, currentBoot: Int): Boolean =
        tier == license.tier.wire && LeasePolicy.valid(license.id, id, wall, elapsed, boot, now, uptime, currentBoot)

    fun encode() = "1|$id|$tier|$wall|$elapsed|$boot".toByteArray()
    fun seal(): String = Base64.getEncoder().encodeToString(KeystoreCrypto.seal(ALIAS, encode()))

    companion object {
        private const val ALIAS = "vigil_paid_receipt_v1"
        fun invalidate() { KeystoreCrypto.delete(ALIAS) }
        fun decode(bytes: ByteArray): PhoneLease? = runCatching {
            val p = bytes.decodeToString().split('|')
            require(p.size == 6 && p[0] == "1")
            PhoneLease(p[1],p[2],p[3].toLong(),p[4].toLong(),p[5].toInt())
        }.getOrNull()
        fun open(value: String): PhoneLease? = runCatching {
            require(value.length in 40..512 && KeystoreCrypto.exists(ALIAS))
            decode(KeystoreCrypto.open(ALIAS, Base64.getDecoder().decode(value)))
        }.getOrNull()
    }
}
