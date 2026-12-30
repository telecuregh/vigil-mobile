package app.vigil.security.vpnguard

import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.math.ec.rfc7748.X25519
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * WireGuard protocol engine (initiator role), implemented from the protocol specification
 * (https://www.wireguard.com/protocol/) so it interoperates with stock WireGuard peers:
 *
 *   - Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s handshake (real BLAKE2s, HMAC-BLAKE2s KDF, keyed BLAKE2s MACs)
 *   - Curve25519 via BouncyCastle's RFC 7748 implementation
 *   - ChaCha20-Poly1305 and XChaCha20-Poly1305 (cookie replies) via BouncyCastle
 *   - transport messages with 16-byte padding, replay window, current + previous session keys
 *
 * This class performs no I/O: the VPN service feeds it datagrams and sends whatever it returns.
 * All public methods are thread safe.
 */
class WireGuardTunnel(
    localPrivateKey: ByteArray,
    private val peerPublicKey: ByteArray,
    private val presharedKey: ByteArray? = null
) {
    init {
        require(localPrivateKey.size == 32) { "Private key must be 32 bytes" }
        require(peerPublicKey.size == 32) { "Peer public key must be 32 bytes" }
        require(presharedKey == null || presharedKey.size == 32) { "Preshared key must be 32 bytes" }
    }

    companion object {
        const val MSG_HANDSHAKE_INIT = 1
        const val MSG_HANDSHAKE_RESP = 2
        const val MSG_COOKIE_REPLY = 3
        const val MSG_TRANSPORT = 4

        const val REKEY_AFTER_TIME_MS = 120_000L
        const val REJECT_AFTER_TIME_MS = 180_000L
        const val REKEY_TIMEOUT_MS = 5_000L

        private const val REPLAY_WINDOW = 2048
        private const val COOKIE_LIFETIME_MS = 120_000L

        private val CONSTRUCTION = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".toByteArray(Charsets.US_ASCII)
        private val IDENTIFIER = "WireGuard v1 zx2c4 Jason@zx2c4.com".toByteArray(Charsets.US_ASCII)
        private val LABEL_MAC1 = "mac1----".toByteArray(Charsets.US_ASCII)
        private val LABEL_COOKIE = "cookie--".toByteArray(Charsets.US_ASCII)

        /** Curve25519 public key for a private key (RFC 7748 clamping is applied internally). */
        fun publicKeyFor(privateKey: ByteArray): ByteArray {
            val out = ByteArray(32)
            X25519.scalarMultBase(privateKey, 0, out, 0)
            return out
        }

        /** The WireGuard message type (1..4) of a datagram, or -1 if it is not a WireGuard message. */
        fun messageType(data: ByteArray, len: Int = data.size): Int {
            if (len < 4) return -1
            if (data[1].toInt() != 0 || data[2].toInt() != 0 || data[3].toInt() != 0) return -1
            return data[0].toInt() and 0xFF
        }

        /** Length of the IP packet at the start of [p] (transport payloads are zero padded), or -1 if it is not IPv4/IPv6. */
        fun ipPacketLength(p: ByteArray): Int {
            if (p.isEmpty()) return 0
            return when ((p[0].toInt() shr 4) and 0xF) {
                4 -> if (p.size >= 20) (((p[2].toInt() and 0xFF) shl 8) or (p[3].toInt() and 0xFF)).coerceIn(20, p.size) else -1
                6 -> if (p.size >= 40) (40 + (((p[4].toInt() and 0xFF) shl 8) or (p[5].toInt() and 0xFF))).coerceIn(40, p.size) else -1
                else -> -1
            }
        }
    }

    // -- Statistics (plain IP packet bytes) --
    val bytesSent = AtomicLong(0)
    val bytesReceived = AtomicLong(0)
    val packetsSent = AtomicLong(0)
    val packetsReceived = AtomicLong(0)

    private val random = SecureRandom()
    private val staticPriv: ByteArray = localPrivateKey.copyOf()
    private val staticPub: ByteArray = publicKeyFor(staticPriv)

    private val initialChainingKey: ByteArray = Crypto.hash(CONSTRUCTION)
    private val initialHash: ByteArray =
        Crypto.hash(Crypto.hash(Crypto.hash(CONSTRUCTION) + IDENTIFIER) + peerPublicKey)
    private val mac1Key: ByteArray = Crypto.hash(LABEL_MAC1 + peerPublicKey)
    private val ownMac1Key: ByteArray = Crypto.hash(LABEL_MAC1 + staticPub)
    private val cookieKey: ByteArray = Crypto.hash(LABEL_COOKIE + peerPublicKey)

    private class Pending(val index: Int, val ephPriv: ByteArray, val ck: ByteArray, val h: ByteArray)

    private class Session(
        val localIndex: Int,
        val remoteIndex: Int,
        val sendKey: ByteArray,
        val recvKey: ByteArray,
        val createdMs: Long
    ) {
        val sendCounter = AtomicLong(0)
        private var highest = -1L
        private val seen = BooleanArray(REPLAY_WINDOW)

        /** Call only after the packet authenticated. False for replayed or too-old counters. */
        @Synchronized
        fun acceptCounter(counter: Long): Boolean {
            if (counter < 0) return false
            if (counter > highest) {
                val gap = counter - highest
                if (gap >= REPLAY_WINDOW) {
                    java.util.Arrays.fill(seen, false)
                } else {
                    var c = highest + 1
                    while (c <= counter) { seen[(c % REPLAY_WINDOW).toInt()] = false; c++ }
                }
                highest = counter
                seen[(counter % REPLAY_WINDOW).toInt()] = true
                return true
            }
            if (highest - counter >= REPLAY_WINDOW) return false
            val idx = (counter % REPLAY_WINDOW).toInt()
            if (seen[idx]) return false
            seen[idx] = true
            return true
        }
    }

    private val lock = ReentrantLock()
    private val handshakeDone = lock.newCondition()
    @Volatile private var pending: Pending? = null
    @Volatile private var current: Session? = null
    @Volatile private var previous: Session? = null
    @Volatile private var lastMac1: ByteArray? = null
    @Volatile private var cookie: ByteArray? = null
    @Volatile private var cookieAtMs: Long = 0
    private var lastTimestampMs = 0L

    private val handshakeCounter = AtomicInteger(0)
    @Volatile var lastHandshakeMs: Long = 0; private set
    @Volatile var lastSentMs: Long = 0; private set
    @Volatile var lastReceivedMs: Long = 0; private set
    @Volatile var lastHandshakeRttMs: Int = -1; private set
    @Volatile private var initiationSentAtMs: Long = 0

    /** Number of handshakes completed so far. */
    fun handshakesCompleted(): Int = handshakeCounter.get()

    fun hasSession(): Boolean = current != null

    /** Age of the newest session in ms, or Long.MAX_VALUE if there is none. */
    fun sessionAgeMs(): Long {
        val s = current ?: return Long.MAX_VALUE
        return System.currentTimeMillis() - s.createdMs
    }

    /** True if there is no session or it is old enough that a new handshake should be started. */
    fun needsHandshake(): Boolean = sessionAgeMs() >= REKEY_AFTER_TIME_MS

    /** True when the newest session is too old to send with. */
    fun isExpired(): Boolean = sessionAgeMs() >= REJECT_AFTER_TIME_MS

    /** Waits until more than [seen] handshakes have completed. Returns false on timeout. */
    fun awaitHandshake(seen: Int, timeoutMs: Long): Boolean {
        var nanos = TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        lock.lock()
        try {
            while (handshakeCounter.get() <= seen) {
                if (nanos <= 0) return false
                nanos = try { handshakeDone.awaitNanos(nanos) } catch (_: InterruptedException) { return false }
            }
            return true
        } finally {
            lock.unlock()
        }
    }

    // -- Message 1: initiation --

    /** Builds a 148-byte handshake initiation and records the pending handshake state. */
    fun createInitiation(): ByteArray {
        val ephPriv = ByteArray(32).also { random.nextBytes(it) }
        val ephPub = publicKeyFor(ephPriv)
        val index = random.nextInt()

        var ck = Crypto.kdf1(initialChainingKey, ephPub)
        var h = Crypto.hash(initialHash + ephPub)

        val (ck1, k1) = Crypto.kdf2(ck, dh(ephPriv, peerPublicKey))
        ck = ck1
        val encStatic = Crypto.aeadEncrypt(k1, 0, staticPub, h)
        h = Crypto.hash(h + encStatic)

        val (ck2, k2) = Crypto.kdf2(ck, dh(staticPriv, peerPublicKey))
        ck = ck2
        val encTimestamp = Crypto.aeadEncrypt(k2, 0, tai64n(), h)
        h = Crypto.hash(h + encTimestamp)

        val msg = ByteBuffer.allocate(148).order(ByteOrder.LITTLE_ENDIAN)
        msg.put(MSG_HANDSHAKE_INIT.toByte())
        msg.put(ByteArray(3))
        msg.putInt(index)
        msg.put(ephPub)
        msg.put(encStatic)
        msg.put(encTimestamp)
        val arr = msg.array()

        val mac1 = Crypto.mac16(mac1Key, arr, 0, 116)
        System.arraycopy(mac1, 0, arr, 116, 16)
        val cookieNow = cookie
        if (cookieNow != null && System.currentTimeMillis() - cookieAtMs < COOKIE_LIFETIME_MS) {
            val mac2 = Crypto.mac16(cookieNow, arr, 0, 132)
            System.arraycopy(mac2, 0, arr, 132, 16)
        }
        lastMac1 = mac1
        pending = Pending(index, ephPriv, ck, h)
        initiationSentAtMs = System.currentTimeMillis()
        return arr
    }

    // -- Message 2: response --

    /** Processes a handshake response. Returns true if it was valid and a new session is now active. */
    fun consumeResponse(data: ByteArray, len: Int = data.size): Boolean {
        if (len != 92 || messageType(data, len) != MSG_HANDSHAKE_RESP) return false
        val p = pending ?: return false
        try {
            val buf = ByteBuffer.wrap(data, 0, len).order(ByteOrder.LITTLE_ENDIAN)
            buf.position(4)
            val senderIndex = buf.getInt()
            val receiverIndex = buf.getInt()
            if (receiverIndex != p.index) return false
            val ephPub = ByteArray(32).also { buf.get(it) }
            val encNothing = ByteArray(16).also { buf.get(it) }

            val expectedMac1 = Crypto.mac16(ownMac1Key, data, 0, 60)
            if (!java.security.MessageDigest.isEqual(expectedMac1, data.copyOfRange(60, 76))) return false

            var ck = Crypto.kdf1(p.ck, ephPub)
            var h = Crypto.hash(p.h + ephPub)
            ck = Crypto.kdf1(ck, dh(p.ephPriv, ephPub))
            ck = Crypto.kdf1(ck, dh(staticPriv, ephPub))
            val q = presharedKey ?: ByteArray(32)
            val (ck3, tau, k) = Crypto.kdf3(ck, q)
            ck = ck3
            h = Crypto.hash(h + tau)
            Crypto.aeadDecrypt(k, 0, encNothing, h) ?: return false  // empty plaintext; the tag must verify

            val (sendKey, recvKey) = Crypto.kdf2(ck, ByteArray(0))
            val now = System.currentTimeMillis()
            val session = Session(p.index, senderIndex, sendKey, recvKey, now)
            lock.lock()
            try {
                previous = current
                current = session
                pending = null
                lastHandshakeMs = now
                lastReceivedMs = now
                if (initiationSentAtMs > 0) lastHandshakeRttMs = (now - initiationSentAtMs).toInt().coerceAtLeast(0)
                handshakeCounter.incrementAndGet()
                handshakeDone.signalAll()
            } finally {
                lock.unlock()
            }
            p.ephPriv.fill(0)
            return true
        } catch (_: Exception) {
            return false
        }
    }

    // -- Message 3: cookie reply --

    /** Processes a cookie reply (a peer under load asks for mac2). The next initiation will carry it. */
    fun consumeCookieReply(data: ByteArray, len: Int = data.size): Boolean {
        if (len != 64 || messageType(data, len) != MSG_COOKIE_REPLY) return false
        val sentMac1 = lastMac1 ?: return false
        val p = pending ?: return false
        try {
            val buf = ByteBuffer.wrap(data, 0, len).order(ByteOrder.LITTLE_ENDIAN)
            buf.position(4)
            val receiverIndex = buf.getInt()
            if (receiverIndex != p.index) return false
            val nonce = ByteArray(24).also { buf.get(it) }
            val enc = ByteArray(32).also { buf.get(it) }
            val subKey = Crypto.hchacha20(cookieKey, nonce.copyOfRange(0, 16))
            val xNonce = ByteArray(12)
            System.arraycopy(nonce, 16, xNonce, 4, 8)
            val plain = Crypto.aeadDecryptRawNonce(subKey, xNonce, enc, sentMac1) ?: return false
            if (plain.size != 16) return false
            cookie = plain
            cookieAtMs = System.currentTimeMillis()
            return true
        } catch (_: Exception) {
            return false
        }
    }

    // -- Transport --

    /**
     * Encrypts one IP packet (or an empty keepalive when [len] is 0) into a WireGuard transport message.
     * Returns null if there is no usable session.
     */
    fun encryptTransport(plaintext: ByteArray, len: Int = plaintext.size): ByteArray? {
        val s = current ?: return null
        if (System.currentTimeMillis() - s.createdMs >= REJECT_AFTER_TIME_MS) return null
        val counter = s.sendCounter.getAndIncrement()
        val padded = if (len == 0) 0 else (len + 15) and 15.inv()
        val body = ByteArray(padded)
        System.arraycopy(plaintext, 0, body, 0, len)
        val enc = Crypto.aeadEncrypt(s.sendKey, counter, body, ByteArray(0))

        val out = ByteBuffer.allocate(16 + enc.size).order(ByteOrder.LITTLE_ENDIAN)
        out.put(MSG_TRANSPORT.toByte())
        out.put(ByteArray(3))
        out.putInt(s.remoteIndex)
        out.putLong(counter)
        out.put(enc)

        if (len > 0) {
            packetsSent.incrementAndGet()
            bytesSent.addAndGet(len.toLong())
        }
        lastSentMs = System.currentTimeMillis()
        return out.array()
    }

    /** A decrypted transport message: an IP packet, or empty for a keepalive. */
    class Decrypted(val packet: ByteArray) {
        val isKeepalive: Boolean get() = packet.isEmpty()
    }

    /** Decrypts a transport message; null if invalid, replayed, or addressed to an unknown session. */
    fun decryptTransport(data: ByteArray, len: Int = data.size): Decrypted? {
        if (len < 32 || messageType(data, len) != MSG_TRANSPORT) return null
        val buf = ByteBuffer.wrap(data, 0, len).order(ByteOrder.LITTLE_ENDIAN)
        buf.position(4)
        val receiverIndex = buf.getInt()
        val counter = buf.getLong()
        val cur = current
        val prev = previous
        val s = when {
            cur != null && cur.localIndex == receiverIndex -> cur
            prev != null && prev.localIndex == receiverIndex -> prev
            else -> return null
        }
        if (System.currentTimeMillis() - s.createdMs >= REJECT_AFTER_TIME_MS + 60_000L) return null
        val plain = Crypto.aeadDecrypt(s.recvKey, counter, data.copyOfRange(16, len), ByteArray(0)) ?: return null
        if (!s.acceptCounter(counter)) return null
        lastReceivedMs = System.currentTimeMillis()
        if (plain.isEmpty()) return Decrypted(plain)
        val ipLen = ipPacketLength(plain)
        if (ipLen <= 0) return null
        val packet = if (ipLen == plain.size) plain else plain.copyOf(ipLen)
        packetsReceived.incrementAndGet()
        bytesReceived.addAndGet(packet.size.toLong())
        return Decrypted(packet)
    }

    fun destroy() {
        lock.lock()
        try {
            current?.sendKey?.fill(0); current?.recvKey?.fill(0)
            previous?.sendKey?.fill(0); previous?.recvKey?.fill(0)
            pending?.ephPriv?.fill(0)
            current = null; previous = null; pending = null
        } finally {
            lock.unlock()
        }
        staticPriv.fill(0)
    }

    // -- helpers --

    private fun dh(priv: ByteArray, pub: ByteArray): ByteArray {
        val out = ByteArray(32)
        if (!X25519.calculateAgreement(priv, 0, pub, 0, out, 0)) throw IllegalStateException("Low-order Curve25519 point")
        return out
    }

    private fun tai64n(): ByteArray {
        var now = System.currentTimeMillis()
        synchronized(this) {
            if (now <= lastTimestampMs) now = lastTimestampMs + 1   // initiation timestamps must strictly increase
            lastTimestampMs = now
        }
        val secs = now / 1000 + 0x400000000000000aL
        val nanos = ((now % 1000) * 1_000_000L).toInt()
        return ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN).putLong(secs).putInt(nanos).array()
    }

    // ======================================================================
    //  Cryptographic primitives
    // ======================================================================
    internal object Crypto {
        fun hash(data: ByteArray): ByteArray = Blake2s(32).also { it.update(data) }.digest()

        /** Keyed BLAKE2s with 16-byte output (WireGuard MAC). */
        fun mac16(key: ByteArray, data: ByteArray, off: Int, len: Int): ByteArray =
            Blake2s(16, key).also { it.update(data, off, len) }.digest()

        fun hmac(key: ByteArray, data: ByteArray): ByteArray {
            val block = 64
            val k = ByteArray(block)
            if (key.size > block) System.arraycopy(hash(key), 0, k, 0, 32) else System.arraycopy(key, 0, k, 0, key.size)
            val ipad = ByteArray(block) { (k[it].toInt() xor 0x36).toByte() }
            val opad = ByteArray(block) { (k[it].toInt() xor 0x5c).toByte() }
            val inner = hash(ipad + data)
            return hash(opad + inner)
        }

        fun kdf1(key: ByteArray, input: ByteArray): ByteArray {
            val t0 = hmac(key, input)
            return hmac(t0, byteArrayOf(1))
        }

        fun kdf2(key: ByteArray, input: ByteArray): Pair<ByteArray, ByteArray> {
            val t0 = hmac(key, input)
            val t1 = hmac(t0, byteArrayOf(1))
            val t2 = hmac(t0, t1 + byteArrayOf(2))
            return Pair(t1, t2)
        }

        fun kdf3(key: ByteArray, input: ByteArray): Triple<ByteArray, ByteArray, ByteArray> {
            val t0 = hmac(key, input)
            val t1 = hmac(t0, byteArrayOf(1))
            val t2 = hmac(t0, t1 + byteArrayOf(2))
            val t3 = hmac(t0, t2 + byteArrayOf(3))
            return Triple(t1, t2, t3)
        }

        private fun nonce(counter: Long): ByteArray =
            ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN).putInt(0).putLong(counter).array()

        fun aeadEncrypt(key: ByteArray, counter: Long, plaintext: ByteArray, aad: ByteArray): ByteArray {
            val c = ChaCha20Poly1305()
            c.init(true, AEADParameters(KeyParameter(key), 128, nonce(counter), aad))
            val out = ByteArray(c.getOutputSize(plaintext.size))
            var n = c.processBytes(plaintext, 0, plaintext.size, out, 0)
            n += c.doFinal(out, n)
            return if (n == out.size) out else out.copyOf(n)
        }

        fun aeadDecrypt(key: ByteArray, counter: Long, ciphertext: ByteArray, aad: ByteArray): ByteArray? =
            aeadDecryptRawNonce(key, nonce(counter), ciphertext, aad)

        fun aeadDecryptRawNonce(key: ByteArray, nonce12: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray? {
            if (ciphertext.size < 16) return null
            return try {
                val c = ChaCha20Poly1305()
                c.init(false, AEADParameters(KeyParameter(key), 128, nonce12, aad))
                val out = ByteArray(c.getOutputSize(ciphertext.size))
                var n = c.processBytes(ciphertext, 0, ciphertext.size, out, 0)
                n += c.doFinal(out, n)
                if (n == out.size) out else out.copyOf(n)
            } catch (_: Exception) {
                null
            }
        }

        /** HChaCha20: derives the XChaCha20 sub-key used by cookie replies. */
        fun hchacha20(key: ByteArray, nonce16: ByteArray): ByteArray {
            val x = IntArray(16)
            x[0] = 0x61707865; x[1] = 0x3320646e; x[2] = 0x79622d32; x[3] = 0x6b206574
            val kb = ByteBuffer.wrap(key).order(ByteOrder.LITTLE_ENDIAN)
            for (i in 0 until 8) x[4 + i] = kb.getInt(i * 4)
            val nb = ByteBuffer.wrap(nonce16).order(ByteOrder.LITTLE_ENDIAN)
            for (i in 0 until 4) x[12 + i] = nb.getInt(i * 4)
            fun qr(a: Int, b: Int, c: Int, d: Int) {
                x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] xor x[a], 16)
                x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] xor x[c], 12)
                x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] xor x[a], 8)
                x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] xor x[c], 7)
            }
            repeat(10) {
                qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
                qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
            }
            val out = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN)
            for (i in 0 until 4) out.putInt(x[i])
            for (i in 12 until 16) out.putInt(x[i])
            return out.array()
        }
    }

    /** BLAKE2s (RFC 7693) with optional key and 1..32 byte digest. */
    internal class Blake2s(private val outLen: Int, key: ByteArray = ByteArray(0)) {
        private val h = IVS.copyOf()
        private val buf = ByteArray(64)
        private var bufLen = 0
        private var t = 0L

        init {
            require(outLen in 1..32 && key.size <= 32)
            h[0] = h[0] xor (0x01010000 xor (key.size shl 8) xor outLen)
            if (key.isNotEmpty()) {
                System.arraycopy(key, 0, buf, 0, key.size)
                bufLen = 64
            }
        }

        fun update(data: ByteArray, off: Int = 0, len: Int = data.size - off) {
            var o = off
            var remaining = len
            while (remaining > 0) {
                if (bufLen == 64) {     // buffer full and more data follows: compress it (not the last block)
                    t += 64
                    compress(false)
                    bufLen = 0
                }
                val n = minOf(64 - bufLen, remaining)
                System.arraycopy(data, o, buf, bufLen, n)
                bufLen += n; o += n; remaining -= n
            }
        }

        fun digest(): ByteArray {
            t += bufLen
            java.util.Arrays.fill(buf, bufLen, 64, 0)
            compress(true)
            val out = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN)
            for (i in 0 until 8) out.putInt(h[i])
            return out.array().copyOf(outLen)
        }

        private fun compress(last: Boolean) {
            val m = IntArray(16)
            val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)
            for (i in 0 until 16) m[i] = bb.getInt(i * 4)
            val v = IntArray(16)
            for (i in 0 until 8) { v[i] = h[i]; v[i + 8] = IVS[i] }
            v[12] = v[12] xor (t and 0xFFFFFFFFL).toInt()
            v[13] = v[13] xor (t ushr 32).toInt()
            if (last) v[14] = v[14].inv()
            for (r in 0 until 10) {
                val s = SIGMA[r]
                g(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
                g(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
                g(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
                g(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
                g(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
                g(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
                g(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
                g(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
            }
            for (i in 0 until 8) h[i] = h[i] xor v[i] xor v[i + 8]
        }

        private fun g(v: IntArray, a: Int, b: Int, c: Int, d: Int, x: Int, y: Int) {
            v[a] = v[a] + v[b] + x
            v[d] = Integer.rotateRight(v[d] xor v[a], 16)
            v[c] = v[c] + v[d]
            v[b] = Integer.rotateRight(v[b] xor v[c], 12)
            v[a] = v[a] + v[b] + y
            v[d] = Integer.rotateRight(v[d] xor v[a], 8)
            v[c] = v[c] + v[d]
            v[b] = Integer.rotateRight(v[b] xor v[c], 7)
        }

        companion object {
            private val IVS = intArrayOf(
                0x6A09E667, 0xBB67AE85.toInt(), 0x3C6EF372, 0xA54FF53A.toInt(),
                0x510E527F, 0x9B05688C.toInt(), 0x1F83D9AB, 0x5BE0CD19
            )
            private val SIGMA = arrayOf(
                intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
                intArrayOf(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
                intArrayOf(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
                intArrayOf(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
                intArrayOf(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
                intArrayOf(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
                intArrayOf(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
                intArrayOf(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
                intArrayOf(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
                intArrayOf(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0)
            )
        }
    }
}
