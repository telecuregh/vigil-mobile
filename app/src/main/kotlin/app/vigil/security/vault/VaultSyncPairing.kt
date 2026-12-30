package app.vigil.security.vault

import org.bouncycastle.math.ec.rfc7748.X25519
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Adding a phone to a sync group without ever showing a secret on a screen.
 *
 * The new phone makes a one-time X25519 key pair and shows the PUBLIC key as a QR code (and as a code that can be
 * typed). A phone that already syncs scans it, makes its own one-time key pair, and seals the group's three keys to
 * the new phone with the shared secret. That sealed "ticket" waits on Vigil's server for a few minutes and is handed
 * out once. The new phone opens it with its private key, which never left it.
 *
 * Because anyone who sees the QR code could also seal a ticket (the public key is all it takes), the new phone does
 * not trust a ticket until the person types the 6-digit code that the scanning phone shows. Both phones derive that
 * code from the shared secret, so a ticket made by anyone else gives a different code.
 *
 * Six digits alone are few enough to forge a match in seconds, for someone who has seen them and controls the server.
 * So the digits come last. The new phone takes one ticket and no other, and answers with a receipt that only the holder of
 * that ticket's secret can make. The scanning phone shows its digits only after it has seen the receipt for its own
 * ticket. By the time there are digits to see, the new phone's choice is made; and if it was given a false ticket, the
 * receipt is wrong, the scanning phone shows no digits and says to stop.
 *
 * What each party gets:
 *  - Someone who photographs the QR code: a public key. It decrypts nothing, now or later.
 *  - The server: the ticket's ciphertext, which it cannot open, under an id that is a hash of the public key, and the
 *    receipt, a value that says nothing about the keys.
 *  - Someone who photographs the 6-digit code: a number that comes too late to be of use, even with the server's help.
 *  - Someone whose own code the owner scans and approves: the keys. Nothing here can prevent that, which is why the
 *    screen asks for the master password and warns first.
 *
 * The ticket also says how new the synced copy is, so the server cannot pass off an old one on a phone with no history.
 *
 * This is the direction Signal uses for linked devices (the new device shows its key, the trusted one scans it),
 * with the typed confirmation code that 1Password uses when linking a device. X25519 is RFC 7748, from BouncyCastle,
 * because Android only ships it in the platform from API 33.
 */
object VaultSyncPairing {
    /** 2: the receipt step, and the revision inside the ticket. Both phones need it, so a code from version 1 is refused by name. */
    const val VERSION = 2
    /** Upper case on purpose: a QR code stores upper-case letters, digits, ':' and '-' more compactly than mixed case. */
    const val QR_PREFIX = "VIGIL-VAULT-SYNC:"
    const val CODE_LENGTH = 56
    const val CONFIRM_DIGITS = 6
    /** A ticket is version | sender public key | nonce | sealed (keys | revision). */
    const val TICKET_BYTES = 1 + 32 + 12 + 3 * VaultSyncKeys.SIZE + 8 + 16
    const val RECEIPT_BYTES = 32
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"   // Crockford base32: no I, L, O or U
    private val CHECK_LABEL = "vigil-vault-sync/pair-check/v1".toByteArray(Charsets.US_ASCII)
    private val ID_LABEL = "vigil-vault-sync/pair-id/v1".toByteArray(Charsets.US_ASCII)
    private val KDF_SALT = "vigil-vault-sync/pair/v2".toByteArray(Charsets.US_ASCII)
    private val AAD_LABEL = "vigil-vault-sync/ticket/v2".toByteArray(Charsets.US_ASCII)
    private val rng = SecureRandom()

    /** The new phone's side of one pairing attempt. Make a fresh one for every attempt and [wipe] it afterwards. */
    class Joiner internal constructor(private val privateKey: ByteArray, val publicKey: ByteArray) {
        val code: String = encode(publicKey)
        val qrText: String = "$QR_PREFIX$VERSION:$code"
        val ticketId: String = ticketId(publicKey)
        internal fun secret() = privateKey
        fun wipe() { privateKey.fill(0) }
    }

    fun newJoiner(): Joiner {
        val private = ByteArray(X25519.SCALAR_SIZE)
        X25519.generatePrivateKey(rng, private)
        val public = ByteArray(X25519.POINT_SIZE)
        X25519.generatePublicKey(private, 0, public, 0)
        return Joiner(private, public)
    }

    // ---- The code on the screen ---------------------------------------------------------------------------------------

    private fun check(publicKey: ByteArray, version: Int = VERSION): ByteArray =
        VaultSyncCrypto.sha256(CHECK_LABEL, byteArrayOf(version.toByte()), publicKey).copyOfRange(0, 2)

    /** version | public key | 2 check bytes, as 56 base32 characters. */
    fun encode(publicKey: ByteArray): String {
        require(publicKey.size == 32) { "Bad public key" }
        val raw = byteArrayOf(VERSION.toByte()) + publicKey + check(publicKey)
        val out = StringBuilder(CODE_LENGTH)
        var buffer = 0; var bits = 0
        for (b in raw) {
            buffer = (buffer shl 8) or (b.toInt() and 0xff); bits += 8
            while (bits >= 5) { out.append(ALPHABET[(buffer shr (bits - 5)) and 31]); bits -= 5 }
        }
        return out.toString()
    }

    /** The code in groups of four, for reading aloud and typing: "ABCD-EFGH-...". */
    fun grouped(code: String): String = code.chunked(4).joinToString("-")

    enum class CodeError { EMPTY, NOT_A_SYNC_CODE, NEWER_VERSION, OLDER_VERSION, WRONG_LENGTH, BAD_CHARACTER, TYPO }

    class Parsed(val publicKey: ByteArray?, val error: CodeError?)

    /**
     * Reads what was scanned or typed. Typing is forgiving: lower case, spaces and dashes are fine, and the letters
     * O, I and L are read as the digits they are usually mistaken for. The two check bytes catch other slips.
     */
    fun parse(text: String): Parsed {
        var body = text.trim()
        if (body.isEmpty()) return Parsed(null, CodeError.EMPTY)
        if (body.length >= QR_PREFIX.length && body.substring(0, QR_PREFIX.length).equals(QR_PREFIX, ignoreCase = true)) {
            val rest = body.substring(QR_PREFIX.length)
            val colon = rest.indexOf(':')
            if (colon <= 0) return Parsed(null, CodeError.NOT_A_SYNC_CODE)
            val version = rest.substring(0, colon).toIntOrNull() ?: return Parsed(null, CodeError.NOT_A_SYNC_CODE)
            if (version != VERSION) return Parsed(null, if (version in 1 until VERSION) CodeError.OLDER_VERSION else CodeError.NEWER_VERSION)
            body = rest.substring(colon + 1)
        } else if (body.contains(':') || body.contains('/')) {
            // Some other QR code: a web link, a Wi-Fi code, an authenticator code.
            return Parsed(null, CodeError.NOT_A_SYNC_CODE)
        }
        val chars = StringBuilder(CODE_LENGTH)
        for (c in body) {
            if (c == '-' || c.isWhitespace()) continue
            val u = when (val up = c.uppercaseChar()) { 'O' -> '0'; 'I', 'L' -> '1'; else -> up }
            if (ALPHABET.indexOf(u) < 0) return Parsed(null, CodeError.BAD_CHARACTER)
            chars.append(u)
        }
        if (chars.length != CODE_LENGTH) return Parsed(null, CodeError.WRONG_LENGTH)
        val raw = ByteArray(35)
        var buffer = 0; var bits = 0; var n = 0
        for (c in chars) {
            buffer = ((buffer shl 5) or ALPHABET.indexOf(c)) and 0xffff; bits += 5
            if (bits >= 8) { raw[n++] = (buffer shr (bits - 8)).toByte(); bits -= 8 }
        }
        val version = raw[0].toInt() and 0xff
        val publicKey = raw.copyOfRange(1, 33)
        if (!MessageDigest.isEqual(check(publicKey, version), raw.copyOfRange(33, 35))) return Parsed(null, CodeError.TYPO)
        // The check bytes cover the version, so a wrong version here is a real one and not a slip of the finger.
        if (version != VERSION) return Parsed(null, if (version in 1 until VERSION) CodeError.OLDER_VERSION else CodeError.NEWER_VERSION)
        return Parsed(publicKey, null)
    }

    /** Where the ticket for this public key waits on the server. A hash, so the server never holds the key itself. */
    fun ticketId(publicKey: ByteArray): String = VaultSyncCrypto.hex(VaultSyncCrypto.sha256(ID_LABEL, publicKey))

    // ---- The ticket -----------------------------------------------------------------------------------------------------

    class BadTicket(message: String) : Exception(message)

    /**
     * What the phone that already syncs produces after scanning: the ticket to upload, and the code to show once the new
     * phone's receipt has been checked with [receiptMatches], never before.
     */
    class Offer(val ticketId: String, val body: ByteArray, val confirmCode: String, internal val receipt: ByteArray)

    /**
     * What the new phone gets from a ticket. The keys must not be used until the person has typed [confirmCode].
     * [receipt] is sent back first; [revision] is how new the synced copy is, at least.
     */
    class Opened(val keys: VaultSyncKeys, val confirmCode: String, val receipt: ByteArray, val revision: Long)

    fun receiptMatches(offer: Offer, receipt: ByteArray): Boolean = receipt.size == RECEIPT_BYTES && MessageDigest.isEqual(offer.receipt, receipt)

    private class Session(val key: ByteArray, val confirmCode: String, val receipt: ByteArray)

    /** Both sides derive the same ticket key, confirmation code and receipt from the X25519 shared secret and both public keys. */
    private fun session(privateKey: ByteArray, theirPublic: ByteArray, senderPublic: ByteArray, joinerPublic: ByteArray): Session {
        val shared = ByteArray(X25519.POINT_SIZE)
        try {
            // False means the other "public key" was one of the few values that force a known shared secret. Refuse it.
            if (!X25519.calculateAgreement(privateKey, 0, theirPublic, 0, shared, 0)) throw BadTicket("Unusable public key")
            val okm = VaultSyncCrypto.hkdf(shared, KDF_SALT, senderPublic + joinerPublic, 40 + RECEIPT_BYTES)
            try {
                val number = ByteBuffer.wrap(okm, 32, 8).long.toULong() % 1_000_000uL
                return Session(okm.copyOfRange(0, 32), number.toString().padStart(CONFIRM_DIGITS, '0'), okm.copyOfRange(40, 40 + RECEIPT_BYTES))
            } finally { okm.fill(0) }
        } finally { shared.fill(0) }
    }

    private fun aad(senderPublic: ByteArray, joinerPublic: ByteArray) = AAD_LABEL + senderPublic + joinerPublic

    /** Seals the group's keys to the phone whose public key was scanned. Runs on the phone that already syncs. */
    fun makeOffer(joinerPublicKey: ByteArray, keys: VaultSyncKeys, revision: Long = 0): Offer {
        require(joinerPublicKey.size == 32) { "Bad public key" }
        val private = ByteArray(X25519.SCALAR_SIZE)
        X25519.generatePrivateKey(rng, private)
        val public = ByteArray(X25519.POINT_SIZE)
        X25519.generatePublicKey(private, 0, public, 0)
        val session = try { session(private, joinerPublicKey, public, joinerPublicKey) } finally { private.fill(0) }
        val secret = keys.pack()
        val packed = secret + ByteBuffer.allocate(8).putLong(revision).array()
        secret.fill(0)
        try {
            val nonce = VaultSyncCrypto.randomBytes(12)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(session.key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(aad(public, joinerPublicKey))
            val body = byteArrayOf(VERSION.toByte()) + public + nonce + cipher.doFinal(packed)
            return Offer(ticketId(joinerPublicKey), body, session.confirmCode, session.receipt)
        } finally { packed.fill(0); session.key.fill(0) }
    }

    /** Opens a ticket on the new phone. Throws [BadTicket] when it was not sealed to this phone's key or is damaged. */
    fun openOffer(joiner: Joiner, body: ByteArray): Opened {
        if (body.size != TICKET_BYTES) throw BadTicket("Wrong size")
        if (body[0].toInt() != VERSION) throw BadTicket("Unknown version")
        val senderPublic = body.copyOfRange(1, 33)
        val nonce = body.copyOfRange(33, 45)
        val session = session(joiner.secret(), senderPublic, senderPublic, joiner.publicKey)
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(session.key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(aad(senderPublic, joiner.publicKey))
            val packed = try { cipher.doFinal(body, 45, body.size - 45) } catch (e: java.security.GeneralSecurityException) { throw BadTicket("Not sealed for this phone") }
            val secret = packed.copyOf(3 * VaultSyncKeys.SIZE)
            try { return Opened(VaultSyncKeys.unpack(secret), session.confirmCode, session.receipt, ByteBuffer.wrap(packed, 3 * VaultSyncKeys.SIZE, 8).long.coerceAtLeast(0)) } finally { packed.fill(0); secret.fill(0) }
        } finally { session.key.fill(0) }
    }

    /** Compares the code the person typed with the one this phone derived. Spaces are ignored. */
    fun confirmMatches(expected: String, typed: String): Boolean {
        val digits = typed.filter { it.isDigit() }
        return digits.length == CONFIRM_DIGITS && MessageDigest.isEqual(expected.toByteArray(Charsets.US_ASCII), digits.toByteArray(Charsets.US_ASCII))
    }

    /** "123 456" */
    fun spaced(confirmCode: String): String = confirmCode.chunked(3).joinToString(" ")
}
