package app.vigil.security.passkey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** The encoder against the worked examples in RFC 8949, Appendix A, and the CTAP2 canonical rules. */
class CborTest {
    private fun enc(v: CborValue) = TestBytes.hex(Cbor.encode(v))
    private fun text(s: String) = CborText(s)
    private fun int(n: Long) = CborInt(n)

    @Test fun unsignedIntegersUseTheShortestForm() {
        assertEquals("00", enc(int(0)))
        assertEquals("01", enc(int(1)))
        assertEquals("0a", enc(int(10)))
        assertEquals("17", enc(int(23)))
        assertEquals("1818", enc(int(24)))
        assertEquals("1819", enc(int(25)))
        assertEquals("1864", enc(int(100)))
        assertEquals("1903e8", enc(int(1000)))
        assertEquals("1a000f4240", enc(int(1_000_000)))
        assertEquals("1b000000e8d4a51000", enc(int(1_000_000_000_000)))
        assertEquals("18ff", enc(int(255)))
        assertEquals("190100", enc(int(256)))
        assertEquals("19ffff", enc(int(65_535)))
        assertEquals("1a00010000", enc(int(65_536)))
        assertEquals("1affffffff", enc(int(4_294_967_295)))
        assertEquals("1b0000000100000000", enc(int(4_294_967_296)))
        assertEquals("1b7fffffffffffffff", enc(int(Long.MAX_VALUE)))
    }

    @Test fun negativeIntegers() {
        assertEquals("20", enc(int(-1)))
        assertEquals("29", enc(int(-10)))
        assertEquals("3863", enc(int(-100)))
        assertEquals("3903e7", enc(int(-1000)))
        assertEquals("26", enc(int(-7)))          // ES256, as it appears in every credential public key
        assertEquals("390100", enc(int(-257)))    // RS256
        assertEquals("3b7fffffffffffffff", enc(int(Long.MIN_VALUE)))
    }

    @Test fun byteAndTextStrings() {
        assertEquals("40", enc(CborBytes(ByteArray(0))))
        assertEquals("4401020304", enc(CborBytes(byteArrayOf(1, 2, 3, 4))))
        assertEquals("60", enc(text("")))
        assertEquals("6161", enc(text("a")))
        assertEquals("6449455446", enc(text("IETF")))
        assertEquals("62225c", enc(text("\"\\")))
        assertEquals("62c3bc", enc(text("\u00fc")))
        assertEquals("63e6b0b4", enc(text("\u6c34")))
        assertEquals("64f0908591", enc(text("\ud800\udd51")))
        // A 32-byte string, the size of a P-256 coordinate: one length byte after 0x58.
        assertEquals("5820" + "ab".repeat(32), enc(CborBytes(ByteArray(32) { 0xAB.toByte() })))
    }

    @Test fun arrays() {
        assertEquals("80", enc(CborArray(emptyList())))
        assertEquals("83010203", enc(CborArray(listOf(int(1), int(2), int(3)))))
        assertEquals("8301820203820405", enc(CborArray(listOf(int(1), CborArray(listOf(int(2), int(3))), CborArray(listOf(int(4), int(5)))))))
        assertEquals("98190102030405060708090a0b0c0d0e0f101112131415161718181819", enc(CborArray((1L..25L).map { int(it) })))
        assertEquals("826161a161626163", enc(CborArray(listOf(text("a"), CborMap(listOf(text("b") to text("c")))))))
    }

    @Test fun mapsAndSimpleValues() {
        assertEquals("a0", enc(CborMap(emptyList())))
        assertEquals("a201020304", enc(CborMap(listOf(int(1) to int(2), int(3) to int(4)))))
        assertEquals("a26161016162820203", enc(CborMap(listOf(text("a") to int(1), text("b") to CborArray(listOf(int(2), int(3)))))))
        assertEquals("a56161614161626142616361436164614461656145",
            enc(CborMap(listOf("a" to "A", "b" to "B", "c" to "C", "d" to "D", "e" to "E").map { (k, v) -> text(k) to text(v) })))
        assertEquals("f4", enc(CborBool(false)))
        assertEquals("f5", enc(CborBool(true)))
    }

    @Test fun mapKeysAreWrittenInCanonicalOrderWhateverOrderTheyAreGivenIn() {
        // Same map as above, given backwards.
        assertEquals("a56161614161626142616361436164614461656145",
            enc(CborMap(listOf("e" to "E", "d" to "D", "c" to "C", "b" to "B", "a" to "A").map { (k, v) -> text(k) to text(v) })))
        // Shorter keys first, then byte order: "fmt" (3), "attStmt" (7), "authData" (8).
        assertEquals("a363666d74006761747453746d74016861757468446174610" + "2",
            enc(CborMap(listOf(text("authData") to int(2), text("attStmt") to int(1), text("fmt") to int(0)))))
        // CTAP2 puts the major type before the length: 24 (two bytes, unsigned) sorts ahead of -1 (one byte, negative).
        assertEquals("a3" + "0100" + "181800" + "2000", enc(CborMap(listOf(int(-1) to int(0), int(24) to int(0), int(1) to int(0)))))
        // Unsigned keys ascending, then negative keys by magnitude: the order of a COSE key.
        assertEquals("a5" + "0100" + "0300" + "2000" + "2100" + "2200",
            enc(CborMap(listOf(int(-3) to int(0), int(-1) to int(0), int(3) to int(0), int(-2) to int(0), int(1) to int(0)))))
    }

    @Test fun duplicateMapKeysAreRefused() {
        assertThrows(IllegalArgumentException::class.java) { Cbor.encode(CborMap(listOf(int(1) to int(2), int(1) to int(3)))) }
    }

    @Test fun theTestDecoderReadsBackWhatTheEncoderWrote() {
        val encoded = Cbor.encode(CborMap(listOf(text("n") to int(-7), text("b") to CborBytes(byteArrayOf(9, 8)), text("l") to CborArray(listOf(CborBool(true), int(300))))))
        val item = TestCbor.decode(encoded)
        assertEquals(encoded.size, item.end)
        val map = item.value as Map<*, *>
        assertEquals(listOf("b", "l", "n"), map.keys.toList())
        assertEquals(-7L, map["n"])
        assertEquals("0908", TestBytes.hex(map["b"] as ByteArray))
        assertEquals(listOf(true, 300L), map["l"])
    }
}
