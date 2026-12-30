package app.vigil.security.email.memory

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** One email as Vigil remembers it: who, when, the subject and the first part of the text. No attachments. */
data class MailItem(
    val id: String, val account: String, val from: String, val address: String, val to: String, val subject: String, val body: String,
    val at: Long, val unread: Boolean = false,
    /** Newsletters, ads and automatic mail. */
    val bulk: Boolean = false,
    val sent: Boolean = false,
    /** Vigil's own scam check of it: 0 nothing, 1 worth checking, 2 looks like a scam. */
    val risk: Int = 0,
    val attached: Boolean? = null,
    /** Only a Sent folder or provider label, never an inferred From address. */
    val providerSent: Boolean = false,
    val review: String = "",
)

/** Turns an email into sealed bytes and back (AES-256-GCM, tied to its id so rows can't be swapped). Pure Java, unit-tested. */
class MailCodec(key: ByteArray) {
    private val key = SecretKeySpec(key, "AES")
    private val random = SecureRandom()

    fun seal(m: MailItem): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { d ->
            d.writeByte(3)
            for (s in listOf(m.account, m.from, m.address, m.to, m.subject, m.body)) s.toByteArray().let { d.writeInt(it.size); d.write(it) }
            d.writeBoolean(m.bulk); d.writeBoolean(m.sent); d.writeByte(m.risk)
            d.writeBoolean(m.providerSent)
            d.writeUTF(m.review.take(300))
            m.attached?.let { d.writeBoolean(it) }
        }
        val iv = ByteArray(12).also(random::nextBytes)
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv)); updateAAD(m.id.toByteArray()) }
        return iv + c.doFinal(out.toByteArray())
    }

    /** [at] and [unread] are kept beside the sealed part, because they are sorted by and changed on their own. */
    fun open(id: String, at: Long, unread: Boolean, blob: ByteArray): MailItem {
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob, 0, 12)); updateAAD(id.toByteArray()) }
        DataInputStream(ByteArrayInputStream(c.doFinal(blob, 12, blob.size - 12))).use { d ->
            val version = d.readUnsignedByte()
            check(version in 1..3)
            fun s() = ByteArray(d.readInt()).also(d::readFully).toString(Charsets.UTF_8)
            val item = MailItem(id, s(), s(), s(), s(), s(), s(), at, unread, d.readBoolean(), d.readBoolean(), d.readByte().toInt())
            val providerSent = version >= 2 && d.readBoolean()
            val review = if (version >= 3) d.readUTF() else ""
            return item.copy(attached = if (d.available() > 0) d.readBoolean() else null, providerSent = providerSent, review = review)
        }
    }
}
