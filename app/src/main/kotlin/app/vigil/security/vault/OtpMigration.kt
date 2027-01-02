package app.vigil.security.vault

import app.vigil.security.vault.TotpManager.Algorithm
import app.vigil.security.vault.TotpManager.TotpEntry

/**
 * Reads the QR code Google Authenticator shows under "Transfer accounts > Export accounts":
 *
 *     otpauth-migration://offline?data=<Base64 of a protocol-buffer message>
 *
 * Google has not published the message, but the layout is well known and the open-source readers agree on it
 * (Aegis `google_auth.proto`, dim13/otpauth `migration.proto`, otptool `migration.proto`):
 *
 *     message MigrationPayload {
 *       message OtpParameters {
 *         bytes  secret    = 1;
 *         string name      = 2;
 *         string issuer    = 3;
 *         Algorithm  algorithm = 4;   // 0 unspecified, 1 SHA1, 2 SHA256, 3 SHA512, 4 MD5
 *         DigitCount digits    = 5;   // 0 unspecified, 1 six, 2 eight
 *         OtpType    type      = 6;   // 0 unspecified, 1 HOTP (counter), 2 TOTP (time)
 *         int64  counter   = 7;
 *       }
 *       repeated OtpParameters otp_parameters = 1;
 *       int32 version     = 2;
 *       int32 batch_size  = 3;   // how many QR codes the export was split into
 *       int32 batch_index = 4;   // which one this is, counted from 0
 *       int32 batch_id    = 5;   // the same on every QR code of one export
 *     }
 *
 * The wire format is the documented one (protobuf.dev, "Encoding"): each field is a varint tag
 * `(field_number << 3) | wire_type` followed by a varint (type 0), 8 bytes (1), a length and that many bytes (2)
 * or 4 bytes (5). The small reader below handles exactly that and skips fields it does not know, so a newer
 * export with extra fields still opens. No protobuf library is needed for seven fields.
 *
 * Pure Kotlin, unit-tested off the phone. Nothing here touches the network or a file.
 */
object OtpMigration {
    const val SCHEME = "otpauth-migration://"

    /** A QR code holds under 3 KB. This bound only stops absurd input early. */
    const val MAX_BYTES = 64 * 1024
    const val MAX_ACCOUNTS = 500

    const val TYPE_HOTP = 1
    const val TYPE_TOTP = 2

    enum class Status { OK, COUNTER_BASED, UNSUPPORTED_TYPE, UNSUPPORTED_ALGORITHM, UNSUPPORTED_DIGITS, NO_SECRET }

    /** One account of an export. [algorithm], [digits] and [type] are the raw numbers from the message. */
    class Account(
        val secret: ByteArray,
        rawName: String,
        rawIssuer: String,
        val algorithm: Int,
        val digits: Int,
        val type: Int,
        val counter: Long,
    ) {
        val issuer: String
        val name: String

        init {
            val i = OtpUri.clean(rawIssuer)
            val n = OtpUri.clean(rawName)
            when {
                // Google Authenticator keeps the whole label ("Example:alice@example.com") as the name.
                i.isNotEmpty() && n.startsWith("$i:", ignoreCase = true) -> { issuer = i; name = n.substring(i.length + 1).trim() }
                i.isEmpty() && ':' in n -> { issuer = n.substringBefore(':').trim(); name = n.substringAfter(':').trim() }
                else -> { issuer = i; name = n }
            }
        }

        val status: Status
            get() = when {
                secret.isEmpty() -> Status.NO_SECRET
                type == TYPE_HOTP -> Status.COUNTER_BASED
                type != 0 && type != TYPE_TOTP -> Status.UNSUPPORTED_TYPE
                algorithm !in 0..3 -> Status.UNSUPPORTED_ALGORITHM
                digits !in 0..2 -> Status.UNSUPPORTED_DIGITS
                else -> Status.OK
            }

        /** Tells two accounts apart inside one import. A digest, so no second readable copy of the secret is made. */
        val key: String by lazy {
            val md = java.security.MessageDigest.getInstance("SHA-256")
            md.update(secret)
            md.update("|$issuer|$name|$type".toByteArray(Charsets.UTF_8))
            val hex = "0123456789abcdef"
            buildString { for (b in md.digest()) { append(hex[(b.toInt() shr 4) and 0xF]); append(hex[b.toInt() and 0xF]) } }
        }

        /** What the person sees for this account. */
        val title: String get() = issuer.ifEmpty { name }.ifEmpty { "Account without a name" }

        /** Why this account can not be imported, or null when it can. */
        val refusal: String?
            get() = when (status) {
                Status.OK -> null
                Status.COUNTER_BASED -> "Counter-based code. ShieldLark supports time-based codes only."
                Status.UNSUPPORTED_TYPE -> "This kind of code is not supported."
                Status.UNSUPPORTED_ALGORITHM -> if (algorithm == 4) "Uses MD5, which ShieldLark does not support." else "Uses a method ShieldLark does not support."
                Status.UNSUPPORTED_DIGITS -> "Uses a code length ShieldLark does not support."
                Status.NO_SECRET -> "The export has no secret key for this account."
            }

        /** The time-based code for this account, or null when [status] is not OK. An export carries no period: it is always 30 seconds. */
        fun toEntry(): TotpEntry? {
            if (status != Status.OK) return null
            val steam = issuer.equals("Steam", ignoreCase = true)   // the same rule OtpUri applies when the stored link is read back
            return TotpEntry(
                id = java.util.UUID.randomUUID().toString(),
                secret = secret.copyOf(),
                algorithm = when (algorithm) { 2 -> Algorithm.SHA256; 3 -> Algorithm.SHA512; else -> Algorithm.SHA1 },
                digits = if (steam) TotpManager.STEAM_CODE_LENGTH else if (digits == 2) 8 else 6,
                period = 30,
                issuer = issuer,
                account = name,
                steamGuard = steam,
            )
        }
    }

    class Payload(val accounts: List<Account>, val version: Int, val batchSize: Int, val batchIndex: Int, val batchId: Int) {
        /** How many QR codes the export has; 1 when it fits in one. */
        val partCount: Int get() = batchSize.coerceAtLeast(1)
        /** Which QR code this is, from 0. */
        val partIndex: Int get() = batchIndex.coerceIn(0, partCount - 1)
    }

    enum class Problem { NOT_MIGRATION, NO_DATA, DAMAGED }

    sealed class Decoded {
        class Ok(val payload: Payload) : Decoded()
        data class Bad(val problem: Problem) : Decoded()
    }

    fun isMigration(text: String): Boolean = text.trim().startsWith(SCHEME, ignoreCase = true)

    fun decode(text: String): Decoded {
        val t = text.trim()
        if (!t.startsWith(SCHEME, ignoreCase = true)) return Decoded.Bad(Problem.NOT_MIGRATION)
        val rest = t.substring(SCHEME.length)
        val q = rest.indexOf('?')
        val host = (if (q >= 0) rest.substring(0, q) else rest).trim('/').lowercase()
        // "offline" is the only form the app produces; anything else is not something we know how to read.
        if (host != "offline") return Decoded.Bad(Problem.DAMAGED)
        val raw = (if (q >= 0) OtpUri.rawQueryValue(rest.substring(q + 1).substringBefore('#'), "data") else null)
        if (raw.isNullOrBlank()) return Decoded.Bad(Problem.NO_DATA)
        if (raw.length > MAX_BYTES * 2) return Decoded.Bad(Problem.DAMAGED)

        // The app writes standard Base64 and escapes + / = as %2B %2F %3D. A '+' that arrives as a space (some
        // readers decode it that way) is put back, and the URL-safe alphabet is accepted too.
        val b64 = OtpUri.percentDecode(raw).replace(' ', '+').replace('-', '+').replace('_', '/')
            .filterNot { it.isWhitespace() }.trimEnd('=')
        val bytes = try { java.util.Base64.getDecoder().decode(b64) } catch (_: IllegalArgumentException) { return Decoded.Bad(Problem.DAMAGED) }
        if (bytes.isEmpty()) return Decoded.Bad(Problem.NO_DATA)
        if (bytes.size > MAX_BYTES) return Decoded.Bad(Problem.DAMAGED)
        return try { Decoded.Ok(parsePayload(bytes)) } catch (_: Malformed) { Decoded.Bad(Problem.DAMAGED) }
    }

    /** Thrown for bytes that are not a well-formed message. Carries no data from the message. */
    class Malformed : Exception("malformed message")

    @Throws(Malformed::class)
    fun parsePayload(bytes: ByteArray): Payload {
        val r = ProtoReader(bytes, 0, bytes.size)
        val accounts = ArrayList<Account>()
        var version = 0
        var batchSize = 0
        var batchIndex = 0
        var batchId = 0
        while (!r.atEnd) {
            val tag = r.tag()
            val field = tag ushr 3
            val wire = tag and 7
            when {
                field == 1 && wire == WIRE_LEN -> {
                    if (accounts.size >= MAX_ACCOUNTS) throw Malformed()
                    accounts += parseAccount(r.sub())
                }
                // int32 fields: a negative value arrives sign-extended to 64 bits, so the low 32 bits are the value.
                field == 2 && wire == WIRE_VARINT -> version = r.varint().toInt()
                field == 3 && wire == WIRE_VARINT -> batchSize = r.varint().toInt()
                field == 4 && wire == WIRE_VARINT -> batchIndex = r.varint().toInt()
                field == 5 && wire == WIRE_VARINT -> batchId = r.varint().toInt()
                else -> r.skip(wire, field)
            }
        }
        return Payload(accounts, version, batchSize, batchIndex, batchId)
    }

    private fun parseAccount(r: ProtoReader): Account {
        var secret = ByteArray(0)
        var name = ""
        var issuer = ""
        var algorithm = 0
        var digits = 0
        var type = 0
        var counter = 0L
        while (!r.atEnd) {
            val tag = r.tag()
            val field = tag ushr 3
            val wire = tag and 7
            when {
                field == 1 && wire == WIRE_LEN -> secret = r.bytes()
                field == 2 && wire == WIRE_LEN -> name = String(r.bytes(), Charsets.UTF_8)
                field == 3 && wire == WIRE_LEN -> issuer = String(r.bytes(), Charsets.UTF_8)
                field == 4 && wire == WIRE_VARINT -> algorithm = r.varint().toInt()
                field == 5 && wire == WIRE_VARINT -> digits = r.varint().toInt()
                field == 6 && wire == WIRE_VARINT -> type = r.varint().toInt()
                field == 7 && wire == WIRE_VARINT -> counter = r.varint()
                else -> r.skip(wire, field)
            }
        }
        return Account(secret, name, issuer, algorithm, digits, type, counter)
    }

    private const val WIRE_VARINT = 0
    private const val WIRE_I64 = 1
    private const val WIRE_LEN = 2
    private const val WIRE_SGROUP = 3
    private const val WIRE_EGROUP = 4
    private const val WIRE_I32 = 5

    /** A cursor over one message. Every read checks the bounds, so damaged input ends in [Malformed], never a crash. */
    internal class ProtoReader(private val buf: ByteArray, private var pos: Int, private val end: Int) {
        val atEnd: Boolean get() = pos >= end

        /** Base-128 varint, least significant group first, at most 10 bytes. */
        fun varint(): Long {
            var result = 0L
            var shift = 0
            while (true) {
                if (pos >= end) throw Malformed()
                val b = buf[pos++].toInt()
                result = result or ((b and 0x7F).toLong() shl shift)
                if (b and 0x80 == 0) return result
                shift += 7
                if (shift >= 70) throw Malformed()
            }
        }

        fun tag(): Int {
            val t = varint()
            // Field numbers run from 1 to 2^29 - 1.
            if (t < 8 || t > 0xFFFFFFFFL) throw Malformed()
            return t.toInt()
        }

        private fun length(): Int {
            val n = varint()
            if (n < 0 || n > (end - pos).toLong()) throw Malformed()
            return n.toInt()
        }

        fun bytes(): ByteArray {
            val n = length()
            val out = buf.copyOfRange(pos, pos + n)
            pos += n
            return out
        }

        /** A reader limited to the embedded message that starts here. */
        fun sub(): ProtoReader {
            val n = length()
            val r = ProtoReader(buf, pos, pos + n)
            pos += n
            return r
        }

        private fun advance(n: Int) {
            if (n > end - pos) throw Malformed()
            pos += n
        }

        fun skip(wire: Int, field: Int, depth: Int = 0) {
            when (wire) {
                WIRE_VARINT -> varint()
                WIRE_I64 -> advance(8)
                WIRE_LEN -> advance(length())
                WIRE_I32 -> advance(4)
                WIRE_SGROUP -> {
                    // A (long deprecated) group runs to the end-group tag with the same field number.
                    if (depth >= 16) throw Malformed()
                    while (true) {
                        val t = tag()
                        if (t and 7 == WIRE_EGROUP) { if (t ushr 3 != field) throw Malformed(); return }
                        skip(t and 7, t ushr 3, depth + 1)
                    }
                }
                else -> throw Malformed()
            }
        }
    }

    /**
     * What has been scanned so far in one import. Google Authenticator splits a large export over several QR codes;
     * each scan adds its accounts here and records which part it was, so the screen can say what is still missing.
     * The person can import at any point: the parts are independent lists, not pieces of one secret.
     */
    class Session(
        val accounts: List<Account> = emptyList(),
        private val seen: Map<Int, Set<Int>> = emptyMap(),
        private val sizes: Map<Int, Int> = emptyMap(),
    ) {
        /** [session] is the state after the scan, [added] the accounts that were new, [repeat] true when this exact QR code was scanned before. */
        class Step(val session: Session, val added: Int, val repeat: Boolean)

        fun plus(p: Payload): Step {
            val before = seen[p.batchId].orEmpty()
            val repeat = p.partIndex in before
            val known = accounts.mapTo(HashSet()) { it.key }
            val fresh = ArrayList<Account>()
            for (a in p.accounts) if (known.add(a.key)) fresh += a
            val next = Session(accounts + fresh, seen + (p.batchId to (before + p.partIndex)), sizes + (p.batchId to p.partCount))
            return Step(next, fresh.size, repeat)
        }

        val partsTotal: Int get() = sizes.values.sum()
        val partsScanned: Int get() = seen.entries.sumOf { (id, parts) -> parts.count { it < (sizes[id] ?: 1) } }
        val partsMissing: Int get() = (partsTotal - partsScanned).coerceAtLeast(0)

        /**
         * Overwrites the secret keys held by this import. Call it when the import is over (finished or abandoned);
         * the logins that were created keep their own copies in the vault.
         */
        fun wipe() { accounts.forEach { it.secret.fill(0) } }

        /** One line about a split export, or null when the export fit in a single QR code. */
        fun progress(): String? = when {
            partsTotal <= 1 -> null
            partsMissing == 0 -> "All $partsTotal QR codes of this export are scanned."
            else -> "$partsScanned of $partsTotal QR codes scanned. Google Authenticator split this export. " +
                "Tap Next there and scan the next QR code here to see the rest of your accounts."
        }
    }
}
