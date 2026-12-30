package app.vigil.security.vault

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Encryption of everything that is uploaded for vault sync.
 *
 * Keys. The 32-byte sync key never encrypts anything itself. HKDF-SHA256 (RFC 5869) derives one key per purpose from
 * it: one for the item document, one for attachments, one for naming attachments on the server.
 *
 * Blob format (big-endian):
 *   "VSB1" | u8 kind | u64 revision | nonce[12] | AES-256-GCM(padded plaintext) with a 128-bit tag
 * Additional authenticated data:
 *   "vigil-vault-sync/blob/v1" | 0x00 | kind | group id[32] | u64 revision | slot[32]
 * where slot is 32 zero bytes for the document and the attachment's server name for an attachment.
 *
 * What the associated data buys:
 *  - A blob only opens for the group it was written for, so the server cannot hand one group's copy to another.
 *  - A document only opens as the revision it was written as, so an old copy cannot be passed off under a newer
 *    revision number. (Serving an old copy under its own old number is caught by the caller, which remembers the
 *    highest revision it has seen.)
 *  - An attachment only opens in the slot it was written for, so the server cannot swap two files.
 *
 * Nonces are 96 random bits, fresh for every blob. NIST SP 800-38D allows that for up to 2^32 encryptions under one
 * key; a group writes a few thousand blobs a year, and "Change the sync code" starts a new key.
 *
 * The plaintext is framed as u32 length | data | zero padding up to the next multiple of [PAD_BLOCK], so the server
 * sees sizes only in 1 KiB steps and cannot tell, for example, how many characters a password grew by.
 */
object VaultSyncCrypto {
    const val KIND_DOC = 1
    const val KIND_ATTACHMENT = 2
    const val PAD_BLOCK = 1024
    private const val HEADER_LEN = 4 + 1 + 8 + 12
    private const val TAG_LEN = 16
    /** Bytes a blob is larger than its framed plaintext. */
    const val OVERHEAD = HEADER_LEN + TAG_LEN
    private val MAGIC = byteArrayOf('V'.code.toByte(), 'S'.code.toByte(), 'B'.code.toByte(), '1'.code.toByte())
    private val AAD_LABEL = "vigil-vault-sync/blob/v1".toByteArray(Charsets.US_ASCII)
    private val KDF_SALT = "vigil-vault-sync/kdf/v1".toByteArray(Charsets.US_ASCII)
    private val rng = SecureRandom()

    /** A blob that must not be used: damaged, written for another group, slot or revision, or made with another key. */
    class BadBlob(val reason: Reason) : Exception(reason.name) {
        enum class Reason { TOO_SHORT, NOT_A_SYNC_BLOB, WRONG_KIND, WRONG_REVISION, NOT_AUTHENTIC, BAD_FRAME }
    }

    fun randomBytes(n: Int) = ByteArray(n).also { rng.nextBytes(it) }

    fun newKeys() = VaultSyncKeys(randomBytes(VaultSyncKeys.SIZE), randomBytes(VaultSyncKeys.SIZE), randomBytes(VaultSyncKeys.SIZE))

    // ---- HKDF (RFC 5869) with HMAC-SHA256 -----------------------------------------------------------------------------

    private fun hmac(key: ByteArray, vararg parts: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        for (p in parts) mac.update(p)
        return mac.doFinal()
    }

    fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..255 * 32) { "Bad HKDF length" }
        val prk = hmac(if (salt.isEmpty()) ByteArray(32) else salt, ikm)
        val out = ByteArray(length)
        var block = ByteArray(0)
        var done = 0
        var counter = 1
        try {
            while (done < length) {
                val next = hmac(prk, block, info, byteArrayOf(counter.toByte()))
                block.fill(0)
                block = next
                val n = minOf(block.size, length - done)
                System.arraycopy(block, 0, out, done, n)
                done += n; counter++
            }
        } finally { prk.fill(0); block.fill(0) }
        return out
    }

    private fun subKey(syncKey: ByteArray, purpose: String) = hkdf(syncKey, KDF_SALT, purpose.toByteArray(Charsets.US_ASCII), 32)

    fun sha256(vararg parts: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").run { for (p in parts) update(p); digest() }
    fun hex(bytes: ByteArray): String = buildString(bytes.size * 2) { for (b in bytes) { append(HEX[(b.toInt() shr 4) and 15]); append(HEX[b.toInt() and 15]) } }
    private const val HEX = "0123456789abcdef"
    fun sha256Hex(bytes: ByteArray) = hex(sha256(bytes))

    // ---- Blobs --------------------------------------------------------------------------------------------------------------

    private fun aad(kind: Int, groupId: ByteArray, revision: Long, slot: ByteArray): ByteArray =
        ByteBuffer.allocate(AAD_LABEL.size + 1 + 1 + 32 + 8 + 32).put(AAD_LABEL).put(0).put(kind.toByte()).put(groupId).putLong(revision).put(slot).array()

    private fun frame(plain: ByteArray): ByteArray {
        val padded = ((4 + plain.size + PAD_BLOCK - 1) / PAD_BLOCK) * PAD_BLOCK
        return ByteBuffer.allocate(padded).putInt(plain.size).put(plain).array()
    }

    private fun unframe(framed: ByteArray): ByteArray {
        if (framed.size < 4) throw BadBlob(BadBlob.Reason.BAD_FRAME)
        val n = ByteBuffer.wrap(framed).int
        if (n < 0 || n > framed.size - 4) throw BadBlob(BadBlob.Reason.BAD_FRAME)
        return framed.copyOfRange(4, 4 + n)
    }

    private fun seal(key: ByteArray, kind: Int, groupId: ByteArray, revision: Long, slot: ByteArray, plain: ByteArray): ByteArray {
        val nonce = randomBytes(12)
        val framed = frame(plain)
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_LEN * 8, nonce))
            cipher.updateAAD(aad(kind, groupId, revision, slot))
            // One output array for header and ciphertext: a 10 MB attachment should not be copied more often than needed.
            val out = ByteArray(HEADER_LEN + framed.size + TAG_LEN)
            ByteBuffer.wrap(out).put(MAGIC).put(kind.toByte()).putLong(revision).put(nonce)
            cipher.doFinal(framed, 0, framed.size, out, HEADER_LEN)
            return out
        } finally { framed.fill(0) }
    }

    private fun open(key: ByteArray, kind: Int, groupId: ByteArray, revision: Long, slot: ByteArray, blob: ByteArray): ByteArray {
        if (blob.size < HEADER_LEN + TAG_LEN) throw BadBlob(BadBlob.Reason.TOO_SHORT)
        val bb = ByteBuffer.wrap(blob)
        val magic = ByteArray(4).also { bb.get(it) }
        if (!magic.contentEquals(MAGIC)) throw BadBlob(BadBlob.Reason.NOT_A_SYNC_BLOB)
        if (bb.get().toInt() != kind) throw BadBlob(BadBlob.Reason.WRONG_KIND)
        if (bb.long != revision) throw BadBlob(BadBlob.Reason.WRONG_REVISION)
        val nonce = ByteArray(12).also { bb.get(it) }
        val framed = try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_LEN * 8, nonce))
            cipher.updateAAD(aad(kind, groupId, revision, slot))
            cipher.doFinal(blob, HEADER_LEN, blob.size - HEADER_LEN)
        } catch (e: java.security.GeneralSecurityException) {
            throw BadBlob(BadBlob.Reason.NOT_AUTHENTIC)
        }
        try { return unframe(framed) } finally { framed.fill(0) }
    }

    /** The revision a blob says it is, without decrypting it (not trustworthy until the blob opens), or -1 if it is not a blob. */
    fun peekRevision(blob: ByteArray): Long {
        if (blob.size < HEADER_LEN + TAG_LEN || !blob.copyOfRange(0, 4).contentEquals(MAGIC)) return -1
        return ByteBuffer.wrap(blob, 5, 8).long
    }

    private val NO_SLOT = ByteArray(32)

    /** Encrypts the item document as [revision] of the group's copy. */
    fun sealDoc(keys: VaultSyncKeys, revision: Long, plain: ByteArray): ByteArray {
        val key = subKey(keys.syncKey, "doc")
        try { return seal(key, KIND_DOC, keys.groupId, revision, NO_SLOT, plain) } finally { key.fill(0) }
    }

    /** Opens the item document, but only if it was written by a holder of the sync key, for this group, as exactly [revision]. */
    fun openDoc(keys: VaultSyncKeys, revision: Long, blob: ByteArray): ByteArray {
        val key = subKey(keys.syncKey, "doc")
        try { return open(key, KIND_DOC, keys.groupId, revision, NO_SLOT, blob) } finally { key.fill(0) }
    }

    /**
     * The name an attachment has on the server: HMAC-SHA256 of its local id under a key derived from the sync key,
     * as 64 hex characters. The local id contains the file's name, which the server must not learn.
     */
    fun attachmentSlot(keys: VaultSyncKeys, attachmentId: String): String {
        val key = subKey(keys.syncKey, "attachment-name")
        try { return hex(hmac(key, attachmentId.toByteArray(Charsets.UTF_8))) } finally { key.fill(0) }
    }

    private fun slotBytes(slot: String): ByteArray {
        require(slot.length == 64) { "Bad attachment slot" }
        return ByteArray(32) { i -> ((Character.digit(slot[2 * i], 16) shl 4) or Character.digit(slot[2 * i + 1], 16)).toByte() }
    }

    fun sealAttachment(keys: VaultSyncKeys, slot: String, plain: ByteArray): ByteArray {
        val key = subKey(keys.syncKey, "attachment")
        try { return seal(key, KIND_ATTACHMENT, keys.groupId, 0, slotBytes(slot), plain) } finally { key.fill(0) }
    }

    fun openAttachment(keys: VaultSyncKeys, slot: String, blob: ByteArray): ByteArray {
        val key = subKey(keys.syncKey, "attachment")
        try { return open(key, KIND_ATTACHMENT, keys.groupId, 0, slotBytes(slot), blob) } finally { key.fill(0) }
    }

    /** The size an attachment of [plainBytes] bytes has once sealed, so the phone can check the server's limit without encrypting. */
    fun sealedSize(plainBytes: Long): Long = ((4 + plainBytes + PAD_BLOCK - 1) / PAD_BLOCK) * PAD_BLOCK + OVERHEAD

    // ---- Encodings ------------------------------------------------------------------------------------------------------------

    /** Base64url without padding (RFC 4648 section 5), for the two request headers that carry the group id and access secret. */
    fun base64Url(bytes: ByteArray): String = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    fun base64UrlDecode(text: String): ByteArray = java.util.Base64.getUrlDecoder().decode(text)
}
