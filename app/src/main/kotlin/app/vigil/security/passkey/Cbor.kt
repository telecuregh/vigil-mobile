package app.vigil.security.passkey

import java.io.ByteArrayOutputStream

/** The CBOR data items a passkey provider has to write (RFC 8949): integers, byte and text strings, arrays, maps, booleans. */
sealed interface CborValue

/** A whole number. Non-negative values are major type 0, negative values major type 1. */
data class CborInt(val value: Long) : CborValue

class CborBytes(val value: ByteArray) : CborValue

data class CborText(val value: String) : CborValue

data class CborArray(val items: List<CborValue>) : CborValue

/** Entries may be given in any order; [Cbor.encode] writes them in the canonical order. */
data class CborMap(val entries: List<Pair<CborValue, CborValue>>) : CborValue

data class CborBool(val value: Boolean) : CborValue

/**
 * A minimal CBOR encoder. It always writes the "CTAP2 canonical CBOR encoding form" that WebAuthn requires for the
 * credential public key: shortest-form integers and lengths, definite lengths only, and map keys sorted by major type,
 * then by length, then byte by byte. There is no decoder: Vigil never has to read CBOR, only produce it.
 */
object Cbor {
    fun encode(value: CborValue): ByteArray = ByteArrayOutputStream().also { write(value, it) }.toByteArray()

    private fun write(value: CborValue, out: ByteArrayOutputStream) {
        when (value) {
            is CborInt -> if (value.value >= 0) head(0, value.value, out) else head(1, -1 - value.value, out)
            is CborBytes -> { head(2, value.value.size.toLong(), out); out.write(value.value) }
            is CborText -> { val utf8 = value.value.toByteArray(Charsets.UTF_8); head(3, utf8.size.toLong(), out); out.write(utf8) }
            is CborArray -> { head(4, value.items.size.toLong(), out); value.items.forEach { write(it, out) } }
            is CborMap -> {
                val encoded = value.entries.map { (k, v) -> encode(k) to v }.sortedWith { a, b -> compareKeys(a.first, b.first) }
                for (i in 1 until encoded.size) require(!encoded[i - 1].first.contentEquals(encoded[i].first)) { "Duplicate CBOR map key" }
                head(5, encoded.size.toLong(), out)
                encoded.forEach { (k, v) -> out.write(k); write(v, out) }
            }
            is CborBool -> out.write(if (value.value) 0xF5 else 0xF4)
        }
    }

    /** CTAP2 canonical key order: lower major type first, then the shorter encoding, then lower bytes. */
    private fun compareKeys(a: ByteArray, b: ByteArray): Int {
        val majorA = (a[0].toInt() and 0xFF) ushr 5
        val majorB = (b[0].toInt() and 0xFF) ushr 5
        if (majorA != majorB) return majorA.compareTo(majorB)
        if (a.size != b.size) return a.size.compareTo(b.size)
        for (i in a.indices) {
            val x = a[i].toInt() and 0xFF
            val y = b[i].toInt() and 0xFF
            if (x != y) return x.compareTo(y)
        }
        return 0
    }

    /** Initial byte plus the argument in the shortest form that holds it. [n] is never negative here. */
    private fun head(major: Int, n: Long, out: ByteArrayOutputStream) {
        val m = major shl 5
        when {
            n < 24 -> out.write(m or n.toInt())
            n < 0x100 -> { out.write(m or 24); out.write(n.toInt()) }
            n < 0x10000 -> { out.write(m or 25); out.write((n ushr 8).toInt()); out.write(n.toInt()) }
            n < 0x100000000L -> { out.write(m or 26); for (shift in 24 downTo 0 step 8) out.write((n ushr shift).toInt()) }
            else -> { out.write(m or 27); for (shift in 56 downTo 0 step 8) out.write((n ushr shift).toInt()) }
        }
    }
}
