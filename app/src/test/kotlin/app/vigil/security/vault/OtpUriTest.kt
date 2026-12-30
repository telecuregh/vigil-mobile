package app.vigil.security.vault

import app.vigil.security.vault.OtpUri.Parsed
import app.vigil.security.vault.OtpUri.Problem
import app.vigil.security.vault.TotpManager.Algorithm
import app.vigil.security.vault.TotpManager.TotpEntry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** `otpauth://` links as the Key URI Format describes them and as sites really write them. */
class OtpUriTest {
    private val hello = "Hello!".toByteArray() + byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte())

    private fun ok(uri: String): TotpEntry {
        val p = OtpUri.parse(uri)
        assertTrue("expected a usable code for $uri but got $p", p is Parsed.Ok)
        return (p as Parsed.Ok).entry
    }

    private fun bad(uri: String): Parsed.Bad {
        val p = OtpUri.parse(uri)
        assertTrue("expected a refusal for $uri", p is Parsed.Bad)
        return p as Parsed.Bad
    }

    // ── The examples printed in the Key URI Format ────────────────────────────

    @Test fun case01_spec_example_with_issuer_in_label_and_parameter() {
        val e = ok("otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
        assertEquals("Example", e.issuer); assertEquals("alice@google.com", e.account)
        assertArrayEquals(hello, e.secret)
        assertEquals(Algorithm.SHA1, e.algorithm); assertEquals(6, e.digits); assertEquals(30, e.period); assertFalse(e.steamGuard)
    }

    @Test fun case02_spec_example_with_every_parameter() {
        val e = ok("otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30")
        assertEquals("ACME Co", e.issuer); assertEquals("john.doe@email.com", e.account)
        assertEquals(20, e.secret.size)
    }

    @Test fun case03_label_with_escaped_colon_and_space_after_it() {
        // "Big%20Corporation%3A%20alice%40bigco.com" is one of the label examples in the format.
        val e = ok("otpauth://totp/Big%20Corporation%3A%20alice%40bigco.com?secret=JBSWY3DPEHPK3PXP&issuer=Big%20Corporation")
        assertEquals("Big Corporation", e.issuer); assertEquals("alice@bigco.com", e.account)
    }

    @Test fun case04_label_with_escaped_space_in_account() {
        val e = ok("otpauth://totp/Provider1:Alice%20Smith?secret=JBSWY3DPEHPK3PXP")
        assertEquals("Provider1", e.issuer); assertEquals("Alice Smith", e.account)
    }

    // ── Issuer and account ──────────────────────────────────────────────────

    @Test fun case05_issuer_only_in_label() {
        val e = ok("otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP")
        assertEquals("GitHub", e.issuer); assertEquals("octocat", e.account)
    }

    @Test fun case06_issuer_only_in_parameter() {
        val e = ok("otpauth://totp/alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
        assertEquals("Example", e.issuer); assertEquals("alice@example.com", e.account)
    }

    @Test fun case07_no_issuer_anywhere() {
        val e = ok("otpauth://totp/alice@example.com?secret=JBSWY3DPEHPK3PXP")
        assertEquals("", e.issuer); assertEquals("alice@example.com", e.account)
    }

    @Test fun case08_issuer_parameter_wins_and_the_differing_label_stays_visible() {
        val e = ok("otpauth://totp/Work:alice?secret=JBSWY3DPEHPK3PXP&issuer=Slack")
        assertEquals("Slack", e.issuer); assertEquals("Work:alice", e.account)
    }

    @Test fun case09_label_prefix_and_parameter_differ_only_in_case() {
        val e = ok("otpauth://totp/github:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub")
        assertEquals("GitHub", e.issuer); assertEquals("octocat", e.account)
    }

    @Test fun case10_a_plus_in_the_label_is_a_plus_sign() {
        // Plus addressing is common in account names; it must not turn into a space.
        val e = ok("otpauth://totp/Example:alice+work@gmail.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
        assertEquals("alice+work@gmail.com", e.account)
    }

    @Test fun case11_a_plus_in_a_parameter_is_a_space() {
        // What android.net.Uri.getQueryParameter does, and what form-encoding sites rely on.
        val e = ok("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&issuer=ACME+Co")
        assertEquals("ACME Co", e.issuer)
    }

    @Test fun case12_unescaped_spaces_and_at_sign_in_label() {
        val e = ok("otpauth://totp/ACME Co:john doe@example.com?secret=JBSWY3DPEHPK3PXP")
        assertEquals("ACME Co", e.issuer); assertEquals("john doe@example.com", e.account)
    }

    @Test fun case13_non_ascii_names_are_utf8() {
        val e = ok("otpauth://totp/M%C3%BCller%20GmbH:j%C3%BCrgen?secret=JBSWY3DPEHPK3PXP&issuer=M%C3%BCller%20GmbH")
        assertEquals("Müller GmbH", e.issuer); assertEquals("jürgen", e.account)
    }

    @Test fun case14_empty_label_uses_the_issuer_parameter() {
        val e = ok("otpauth://totp/?secret=JBSWY3DPEHPK3PXP&issuer=Example")
        assertEquals("Example", e.issuer); assertEquals("", e.account)
    }

    @Test fun case15_missing_slash_before_the_query() {
        val e = ok("otpauth://totp?secret=JBSWY3DPEHPK3PXP&issuer=Example")
        assertEquals("Example", e.issuer); assertEquals("", e.account)
    }

    @Test fun case16_extra_colons_stay_in_the_account() {
        val e = ok("otpauth://totp/Example:team:alice?secret=JBSWY3DPEHPK3PXP")
        assertEquals("Example", e.issuer); assertEquals("team:alice", e.account)
    }

    // ── Spelling variants ───────────────────────────────────────────────────

    @Test fun case17_upper_case_scheme_type_and_parameter_names() {
        val e = ok("OTPAUTH://TOTP/EXAMPLE:ALICE?SECRET=JBSWY3DPEHPK3PXP&ISSUER=EXAMPLE&DIGITS=8&PERIOD=60&ALGORITHM=SHA256")
        assertEquals("EXAMPLE", e.issuer); assertEquals(8, e.digits); assertEquals(60, e.period); assertEquals(Algorithm.SHA256, e.algorithm)
    }

    @Test fun case18_surrounding_whitespace_and_newline() {
        val e = ok("  otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP\n")
        assertEquals("alice", e.account)
    }

    @Test fun case19_secret_in_lower_case_with_spaces_dashes_and_padding() {
        assertArrayEquals(hello, ok("otpauth://totp/x?secret=jbswy3dpehpk3pxp").secret)
        assertArrayEquals(hello, ok("otpauth://totp/x?secret=JBSW%20Y3DP%20EHPK%203PXP").secret)
        assertArrayEquals(hello, ok("otpauth://totp/x?secret=JBSW+Y3DP+EHPK+3PXP").secret)
        assertArrayEquals(hello, ok("otpauth://totp/x?secret=JBSW-Y3DP-EHPK-3PXP").secret)
        assertArrayEquals("fo".toByteArray(), ok("otpauth://totp/x?secret=MZXQ%3D%3D%3D%3D").secret)
        assertArrayEquals("fo".toByteArray(), ok("otpauth://totp/x?secret=MZXQ====").secret)
    }

    @Test fun case20_html_escaped_ampersands() {
        val e = ok("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&amp;issuer=Example&amp;digits=8")
        assertEquals("Example", e.issuer); assertEquals(8, e.digits)
        assertArrayEquals(hello, e.secret)
    }

    @Test fun case21_unknown_parameters_and_a_fragment_are_ignored() {
        val e = ok("otpauth://totp/Example:alice?image=https%3A%2F%2Fexample.com%2Flogo.png&secret=JBSWY3DPEHPK3PXP&lock=true&color=red#section")
        assertEquals("Example", e.issuer); assertArrayEquals(hello, e.secret)
    }

    @Test fun case22_first_value_of_a_repeated_parameter_wins() {
        val e = ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&secret=MZXW6YTB&digits=8&digits=6")
        assertArrayEquals(hello, e.secret); assertEquals(8, e.digits)
    }

    @Test fun case23_empty_optional_parameters_mean_the_default() {
        val e = ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=&digits=&period=")
        assertEquals(Algorithm.SHA1, e.algorithm); assertEquals(6, e.digits); assertEquals(30, e.period)
    }

    @Test fun case24_algorithm_spellings() {
        assertEquals(Algorithm.SHA1, ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=sha1").algorithm)
        assertEquals(Algorithm.SHA1, ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-1").algorithm)
        assertEquals(Algorithm.SHA256, ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-256").algorithm)
        assertEquals(Algorithm.SHA256, ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=HmacSHA256").algorithm)
        assertEquals(Algorithm.SHA512, ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=HMAC-SHA512").algorithm)
        assertEquals(Algorithm.SHA512, ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=sha512").algorithm)
    }

    @Test fun case25_seven_digits_and_short_period() {
        // The shape some services use: 7 digits, 10 second step.
        val e = ok("otpauth://totp/Service:alice?secret=JBSWY3DPEHPK3PXP&digits=7&period=10")
        assertEquals(7, e.digits); assertEquals(10, e.period)
    }

    @Test fun case26_steam_by_encoder_by_issuer_and_by_type() {
        for (uri in listOf(
            "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&encoder=steam",
            "otpauth://totp/Steam:alice?secret=JBSWY3DPEHPK3PXP&issuer=Steam",
            "otpauth://steam/alice?secret=JBSWY3DPEHPK3PXP&digits=5",
        )) {
            val e = ok(uri)
            assertTrue(uri, e.steamGuard); assertEquals(5, e.digits)
        }
    }

    @Test fun case27_long_keys_decode_fully() {
        // 52 characters = 32 bytes (a SHA-256 sized key), 103 characters = 64 bytes.
        val k32 = TotpManager.base32Encode(ByteArray(32) { it.toByte() }).trimEnd('=')
        val k64 = TotpManager.base32Encode(ByteArray(64) { (it * 3).toByte() }).trimEnd('=')
        assertEquals(52, k32.length); assertEquals(103, k64.length)
        assertArrayEquals(ByteArray(32) { it.toByte() }, ok("otpauth://totp/x?secret=$k32&algorithm=SHA256").secret)
        assertArrayEquals(ByteArray(64) { (it * 3).toByte() }, ok("otpauth://totp/x?secret=$k64&algorithm=SHA512").secret)
    }

    @Test fun case28_a_broken_percent_escape_is_kept_as_text() {
        val e = ok("otpauth://totp/100%25%20Sure:alice%zz%4?secret=JBSWY3DPEHPK3PXP")
        assertEquals("100% Sure", e.issuer); assertEquals("alice%zz%4", e.account)
    }

    @Test fun case29_control_characters_are_dropped_and_long_names_are_cut() {
        val e = ok("otpauth://totp/Exa%00mple%0A:ali%09ce?secret=JBSWY3DPEHPK3PXP")
        assertEquals("Example", e.issuer); assertEquals("alice", e.account)
        val long = ok("otpauth://totp/" + "a".repeat(400) + "?secret=JBSWY3DPEHPK3PXP")
        assertEquals(OtpUri.MAX_NAME, long.account.length)
    }

    @Test fun case29b_a_long_issuer_does_not_push_the_account_out() {
        // The limit is per name. A label of two long names once lost its account to a limit on the whole label.
        val issuer = "I".repeat(OtpUri.MAX_NAME)
        val account = "a".repeat(OtpUri.MAX_NAME - 12) + "@example.com"
        val e = ok("otpauth://totp/$issuer:$account?secret=JBSWY3DPEHPK3PXP&issuer=$issuer")
        assertEquals(issuer, e.issuer); assertEquals(account, e.account)
        val built = ok(OtpUri.build(e))
        assertEquals(issuer, built.issuer); assertEquals(account, built.account)
        // Longer than the limit: each is cut on its own.
        val over = ok("otpauth://totp/" + "I".repeat(300) + ":" + "a".repeat(300) + "?secret=JBSWY3DPEHPK3PXP")
        assertEquals(OtpUri.MAX_NAME, over.issuer.length); assertEquals(OtpUri.MAX_NAME, over.account.length)
    }

    // ── Refusals ────────────────────────────────────────────────────────────

    @Test fun case30_counter_based_is_refused_as_such_even_when_complete() {
        assertEquals(Problem.COUNTER_BASED, bad("otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example&counter=0").problem)
        assertEquals(Problem.COUNTER_BASED, bad("OTPAUTH://HOTP/x?secret=JBSWY3DPEHPK3PXP").problem)
        assertEquals(Problem.COUNTER_BASED, bad("otpauth://hotp/x").problem)
    }

    @Test fun case31_other_types_are_refused_with_their_name() {
        val b = bad("otpauth://yaotp/user?secret=JBSWY3DPEHPK3PXP&pin=1234")
        assertEquals(Problem.UNSUPPORTED_TYPE, b.problem); assertEquals("yaotp", b.detail)
        assertEquals(Problem.UNSUPPORTED_TYPE, bad("otpauth://?secret=JBSWY3DPEHPK3PXP").problem)
        assertEquals(Problem.UNSUPPORTED_TYPE, bad("otpauth://").problem)
    }

    @Test fun case32_missing_secret() {
        assertEquals(Problem.NO_SECRET, bad("otpauth://totp/Example:alice?issuer=Example").problem)
        assertEquals(Problem.NO_SECRET, bad("otpauth://totp/Example:alice?secret=&issuer=Example").problem)
        assertEquals(Problem.NO_SECRET, bad("otpauth://totp/Example:alice").problem)
        assertEquals(Problem.NO_SECRET, bad("otpauth://totp/Example:alice?secret=%20%20").problem)
    }

    @Test fun case33_secret_that_is_not_base32() {
        assertEquals(Problem.BAD_SECRET, bad("otpauth://totp/x?secret=JBSWY3DPEHPK3PX0").problem)   // zero
        assertEquals(Problem.BAD_SECRET, bad("otpauth://totp/x?secret=JBSWY3DPEHPK3PX1").problem)   // one
        assertEquals(Problem.BAD_SECRET, bad("otpauth://totp/x?secret=48656c6c6f21deadbeef").problem) // hex, has 0 1 8 9
        assertEquals(Problem.BAD_SECRET, bad("otpauth://totp/x?secret=SGVsbG8h3q2%2B7w%3D%3D").problem) // Base64
        assertEquals(Problem.BAD_SECRET, bad("otpauth://totp/x?secret=A").problem)                  // under one byte
        assertEquals(Problem.BAD_SECRET, bad("otpauth://totp/x?secret=====").problem)
    }

    @Test fun case34_unknown_hash_is_refused_not_replaced_by_sha1() {
        val b = bad("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5")
        assertEquals(Problem.UNSUPPORTED_ALGORITHM, b.problem); assertEquals("MD5", b.detail)
        assertEquals(Problem.UNSUPPORTED_ALGORITHM, bad("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA224").problem)
        assertEquals(Problem.UNSUPPORTED_ALGORITHM, bad("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA3-256").problem)
    }

    @Test fun case35_digit_counts_outside_six_to_eight_are_refused_not_clamped() {
        for (d in listOf("0", "4", "5", "9", "10", "-6", "six", "6.0", "99999999999")) {
            assertEquals("digits=$d", Problem.BAD_DIGITS, bad("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=$d").problem)
        }
    }

    @Test fun case36_bad_periods_are_refused_not_replaced_by_thirty() {
        for (p in listOf("0", "-30", "abc", "30s", "86401", "99999999999")) {
            assertEquals("period=$p", Problem.BAD_PERIOD, bad("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=$p").problem)
        }
        assertEquals(86_400, ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=86400").period)
        assertEquals(1, ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=1").period)
    }

    @Test fun case37_things_that_are_not_otpauth_links() {
        for (text in listOf(
            "", "   ", "JBSWY3DPEHPK3PXP", "https://example.com/?secret=JBSWY3DPEHPK3PXP", "otpauth:/totp/x?secret=JBSWY3DPEHPK3PXP",
            "otpauth-migration://offline?data=CjEK", "WIFI:T:WPA;S:home;P:pass;;", "totp/Example:alice?secret=JBSWY3DPEHPK3PXP",
            "xotpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
        )) assertEquals(text, Problem.NOT_OTPAUTH, bad(text).problem)
    }

    @Test fun case38_refusal_detail_never_carries_raw_text() {
        val b = bad("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=%3Cscript%3Ealert(1)%3C%2Fscript%3E-and-much-more-text")
        assertEquals(Problem.UNSUPPORTED_ALGORITHM, b.problem)
        assertTrue(b.detail.length <= 16)
        assertTrue(b.detail.all { it.isLetterOrDigit() || it in "-_." })
    }

    // ── Writing a link ──────────────────────────────────────────────────────

    private fun roundTrip(e: TotpEntry) {
        val back = ok(OtpUri.build(e))
        assertArrayEquals(e.secret, back.secret)
        assertEquals(e.issuer.trim(), back.issuer); assertEquals(e.account.trim(), back.account)
        assertEquals(e.algorithm, back.algorithm); assertEquals(e.digits, back.digits); assertEquals(e.period, back.period)
        assertEquals(e.steamGuard, back.steamGuard)
    }

    @Test fun build_writes_the_format_example() {
        val e = TotpEntry(id = "x", secret = hello, issuer = "Example", account = "alice@google.com")
        assertEquals("otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30", OtpUri.build(e))
    }

    @Test fun build_escapes_spaces_as_percent_20_and_never_as_plus() {
        val uri = OtpUri.build(TotpEntry(id = "x", secret = hello, issuer = "ACME Co", account = "john doe+tag@example.com"))
        assertEquals("otpauth://totp/ACME%20Co:john%20doe%2Btag@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30", uri)
    }

    @Test fun build_and_parse_round_trip() {
        val secrets = listOf(hello, ByteArray(20) { (it * 7).toByte() }, ByteArray(32) { (255 - it).toByte() }, ByteArray(64) { it.toByte() }, byteArrayOf(1))
        val names = listOf(
            "Example" to "alice@example.com", "" to "alice@example.com", "Example" to "", "" to "", "ACME Co" to "John Doe",
            "Müller & Söhne" to "jürgen+test@müller.de", "A:B" to "alice", "A:B" to "x:y", "" to "x:y", "Issuer" to "x:y",
            "100%" to "50%25", "日本語" to "ユーザー", "a/b?c#d" to "e&f=g", "  padded  " to "  name  ", "Work" to "Slack:alice",
        )
        for (s in secrets) for ((issuer, account) in names) {
            roundTrip(TotpEntry(id = "x", secret = s, issuer = issuer, account = account))
        }
        roundTrip(TotpEntry(id = "x", secret = hello, algorithm = Algorithm.SHA256, digits = 8, period = 60, issuer = "Bank", account = "me"))
        roundTrip(TotpEntry(id = "x", secret = hello, algorithm = Algorithm.SHA512, digits = 7, period = 10, issuer = "Svc", account = "me"))
        roundTrip(TotpEntry(id = "x", secret = hello, digits = 5, issuer = "Steam", account = "gamer", steamGuard = true))
        roundTrip(TotpEntry(id = "x", secret = hello, digits = 5, issuer = "", account = "gamer", steamGuard = true))
    }

    @Test fun a_stored_link_generates_the_same_codes_as_the_scanned_one() {
        val scanned = ok("otpauth://totp/Bank%3A%20me?secret=gezd gnbv gy3t qojq gezd gnbv gy3t qojq&issuer=Bank&algorithm=sha-1&digits=8&period=30")
        val stored = ok(OtpUri.build(scanned))
        for (t in listOf(59_000L, 1111111109_000L, 2000000000_000L)) {
            assertEquals(TotpManager.generateCode(scanned, t), TotpManager.generateCode(stored, t))
        }
        assertEquals("94287082", TotpManager.generateCode(stored, 59_000L))   // RFC 6238 Appendix B
    }

    @Test fun percent_decode_and_encode() {
        assertEquals("a b", OtpUri.percentDecode("a%20b"))
        assertEquals("a+b", OtpUri.percentDecode("a+b"))
        assertEquals("a b", OtpUri.percentDecode("a+b", plusIsSpace = true))
        assertEquals("a+b", OtpUri.percentDecode("a%2Bb", plusIsSpace = true))
        assertEquals("%", OtpUri.percentDecode("%"))
        assertEquals("%4", OtpUri.percentDecode("%4"))
        assertEquals("%zz", OtpUri.percentDecode("%zz"))
        assertEquals("é", OtpUri.percentDecode("%C3%A9"))
        assertEquals("é", OtpUri.percentDecode("%c3%a9"))
        assertEquals("\uFFFD", OtpUri.percentDecode("%FF"))          // not UTF-8: replaced, never thrown
        assertEquals("😀", OtpUri.percentDecode("%F0%9F%98%80"))
        assertEquals("%F0%9F%98%80", OtpUri.percentEncode("😀"))
        assertEquals("a%20b%2Bc%3Ad%2Fe%3Ff%23g%26h%3Di%25", OtpUri.percentEncode("a b+c:d/e?f#g&h=i%"))
        assertEquals("AZaz09-._~@", OtpUri.percentEncode("AZaz09-._~@"))
    }
}
