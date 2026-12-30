package app.vigil.security.vault

import app.vigil.security.vault.TotpManager.Algorithm
import app.vigil.security.vault.TotpManager.TotpEntry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Code generation against the published test values: RFC 6238 Appendix B and RFC 4226 Appendix D. */
class TotpManagerTest {
    // RFC 6238 Appendix A: the seed is the ASCII digits "1234567890" repeated to 20, 32 and 64 bytes.
    private val seed20 = "12345678901234567890".toByteArray(Charsets.US_ASCII)
    private val seed32 = "12345678901234567890123456789012".toByteArray(Charsets.US_ASCII)
    private val seed64 = "1234567890123456789012345678901234567890123456789012345678901234".toByteArray(Charsets.US_ASCII)

    private fun entry(secret: ByteArray, alg: Algorithm, digits: Int = 8, period: Int = 30) =
        TotpEntry(id = "t", secret = secret, algorithm = alg, digits = digits, period = period)

    // Time (seconds), SHA-1, SHA-256, SHA-512: the table in RFC 6238 Appendix B (8 digits, 30 second step, T0 = 0).
    private val rfc6238 = listOf(
        listOf("59", "94287082", "46119246", "90693936"),
        listOf("1111111109", "07081804", "68084774", "25091201"),
        listOf("1111111111", "14050471", "67062674", "99943326"),
        listOf("1234567890", "89005924", "91819424", "93441116"),
        listOf("2000000000", "69279037", "90698825", "38618901"),
        listOf("20000000000", "65353130", "77737706", "47863826"),
    )

    @Test fun rfc6238_sha1_vectors() {
        for (row in rfc6238) assertEquals("t=${row[0]}", row[1], TotpManager.generateCode(entry(seed20, Algorithm.SHA1), row[0].toLong() * 1000L))
    }

    @Test fun rfc6238_sha256_vectors() {
        for (row in rfc6238) assertEquals("t=${row[0]}", row[2], TotpManager.generateCode(entry(seed32, Algorithm.SHA256), row[0].toLong() * 1000L))
    }

    @Test fun rfc6238_sha512_vectors() {
        for (row in rfc6238) assertEquals("t=${row[0]}", row[3], TotpManager.generateCode(entry(seed64, Algorithm.SHA512), row[0].toLong() * 1000L))
    }

    @Test fun rfc4226_appendix_d_values() {
        val expected = listOf("755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489")
        val e = entry(seed20, Algorithm.SHA1, digits = 6)
        expected.forEachIndexed { count, code -> assertEquals("count=$count", code, TotpManager.codeForCounter(e, count.toLong())) }
    }

    @Test fun the_code_is_the_same_anywhere_inside_one_period_and_changes_at_the_boundary() {
        val e = entry(seed20, Algorithm.SHA1)
        // 1111111109 and 1111111111 are in neighboring steps (the step changes at ...110).
        assertEquals("07081804", TotpManager.generateCode(e, 1111111080_000L))
        assertEquals("07081804", TotpManager.generateCode(e, 1111111109_999L))
        assertEquals("14050471", TotpManager.generateCode(e, 1111111110_000L))
    }

    @Test fun six_digit_code_is_the_last_six_of_the_eight_digit_one() {
        // Truncation is "mod 10^digits", so fewer digits are a suffix. 07081804 -> 081804 keeps its leading zero.
        assertEquals("081804", TotpManager.generateCode(entry(seed20, Algorithm.SHA1, digits = 6), 1111111109_000L))
        assertEquals("7081804", TotpManager.generateCode(entry(seed20, Algorithm.SHA1, digits = 7), 1111111109_000L))
    }

    @Test fun a_sixty_second_period_uses_half_the_counter() {
        val e60 = entry(seed20, Algorithm.SHA1, period = 60)
        // 118 s with a 60 s step is counter 1, the same counter as 59 s with a 30 s step.
        assertEquals("94287082", TotpManager.generateCode(e60, 118_000L))
    }

    @Test fun empty_secret_or_zero_period_gives_a_placeholder_not_a_crash() {
        assertEquals("------", TotpManager.generateCode(entry(ByteArray(0), Algorithm.SHA1), 59_000L))
        assertEquals("------", TotpManager.generateCode(entry(seed20, Algorithm.SHA1, period = 0), 59_000L))
    }

    @Test fun steam_codes_are_five_characters_from_the_steam_alphabet() {
        val e = TotpEntry(id = "s", secret = seed20, digits = 5, steamGuard = true)
        val code = TotpManager.generateCode(e, 1234567890_000L)
        assertEquals(5, code.length)
        assertTrue(code.all { it in "23456789BCDFGHJKMNPQRTVWXY" })
        // Stable inside one 30 second step (1234567890 and 1234567899 share a step).
        assertEquals(code, TotpManager.generateCode(e, 1234567899_000L))
    }

    @Test fun time_remaining_counts_down_to_the_period_boundary() {
        assertEquals(30, TotpManager.timeRemaining(30, 0L))
        assertEquals(1, TotpManager.timeRemaining(30, 29_999L))
        assertEquals(30, TotpManager.timeRemaining(30, 30_000L))
        assertEquals(15, TotpManager.timeRemaining(60, 45_000L))
        // A period of zero can not divide by zero.
        assertEquals(1, TotpManager.timeRemaining(0, 12_345L))
    }

    // RFC 4648 section 10.
    private val rfc4648 = listOf("" to "", "f" to "MY======", "fo" to "MZXQ====", "foo" to "MZXW6===", "foob" to "MZXW6YQ=", "fooba" to "MZXW6YTB", "foobar" to "MZXW6YTBOI======")

    @Test fun base32_encode_matches_rfc4648() {
        for ((plain, encoded) in rfc4648) assertEquals(encoded, TotpManager.base32Encode(plain.toByteArray()))
    }

    @Test fun base32_strict_decode_matches_rfc4648_with_or_without_padding() {
        for ((plain, encoded) in rfc4648.drop(1)) {
            assertArrayEquals(plain.toByteArray(), TotpManager.base32DecodeOrNull(encoded))
            assertArrayEquals(plain.toByteArray(), TotpManager.base32DecodeOrNull(encoded.trimEnd('=')))
        }
    }

    @Test fun base32_strict_decode_accepts_how_sites_print_keys() {
        // The Key URI Format page: JBSWY3DPEHPK3PXP is "Hello!" followed by DE AD BE EF.
        val expected = "Hello!".toByteArray() + byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte())
        assertArrayEquals(expected, TotpManager.base32DecodeOrNull("JBSWY3DPEHPK3PXP"))
        assertArrayEquals(expected, TotpManager.base32DecodeOrNull("jbsw y3dp ehpk 3pxp"))
        assertArrayEquals(expected, TotpManager.base32DecodeOrNull("JBSW-Y3DP-EHPK-3PXP"))
        assertArrayEquals(expected, TotpManager.base32DecodeOrNull(" JBSWY3DPEHPK3PXP\n"))
    }

    @Test fun base32_strict_decode_refuses_characters_outside_the_alphabet() {
        // 0, 1, 8 and 9 are not Base32. Skipping them would silently make a different key.
        assertNull(TotpManager.base32DecodeOrNull("JBSWY3DPEHPK3PX0"))
        assertNull(TotpManager.base32DecodeOrNull("JBSWY3DPEHPK3PX1"))
        assertNull(TotpManager.base32DecodeOrNull("JBSWY3DPEHPK3PX8"))
        assertNull(TotpManager.base32DecodeOrNull("JBSWY3DP!HPK3PXP"))
        assertNull(TotpManager.base32DecodeOrNull("JBSW=Y3DP"))
        assertNull(TotpManager.base32DecodeOrNull(""))
        assertNull(TotpManager.base32DecodeOrNull("   "))
        assertNull(TotpManager.base32DecodeOrNull("A"))
    }

    @Test fun parse_any_accepts_a_bare_key_and_a_link() {
        val bare = TotpManager.parseAny("jbsw y3dp ehpk 3pxp")
        assertNotNull(bare)
        assertEquals(10, bare!!.secret.size)
        assertEquals(6, bare.digits); assertEquals(30, bare.period); assertEquals(Algorithm.SHA1, bare.algorithm)
        val link = TotpManager.parseAny("  OTPAUTH://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example ")
        assertNotNull(link)
        assertEquals("Example", link!!.issuer); assertEquals("alice@google.com", link.account)
    }

    @Test fun parse_any_refuses_what_is_not_a_key() {
        assertNull(TotpManager.parseAny(""))
        assertNull(TotpManager.parseAny("hello"))                    // too short to be a setup key
        assertNull(TotpManager.parseAny("ABCDEFG"))                  // 7 characters
        assertNull(TotpManager.parseAny("my password 123"))          // 1 is not Base32
        assertNull(TotpManager.parseAny("https://example.com/"))
        assertNull(TotpManager.parseAny("otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&counter=0"))
        assertNull(TotpManager.parseAny("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PX0"))
    }

    @Test fun a_real_shaped_link_generates_the_rfc_codes() {
        // The RFC 6238 seed as a setup link: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ is Base32 of "12345678901234567890".
        val e = TotpManager.parseUri("otpauth://totp/RFC:test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8")!!
        assertEquals("94287082", TotpManager.generateCode(e, 59_000L))
        assertEquals("89005924", TotpManager.generateCode(e, 1234567890_000L))
    }
}
