package app.vigil.security.vault

import app.vigil.security.vault.OtpMigration.Decoded
import app.vigil.security.vault.OtpMigration.Problem
import app.vigil.security.vault.OtpMigration.Status
import app.vigil.security.vault.TotpManager.Algorithm
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.Base64

/**
 * The Google Authenticator export reader, fed with messages written here field by field from the published
 * layout (see [OtpMigration]). The writer below is deliberately separate from the reader under test, and it is
 * itself checked against a sample export printed in the dim13/otpauth README.
 */
class OtpMigrationTest {
    // ── A minimal protocol-buffer writer (tag = field << 3 | wire type) ───────────────────────────────

    private class Msg {
        val out = ByteArrayOutputStream()
        fun varint(v: Long): Msg {
            var x = v
            while (true) {
                val b = (x and 0x7F).toInt()
                x = x ushr 7
                if (x == 0L) { out.write(b); return this }
                out.write(b or 0x80)
            }
        }
        fun tag(field: Int, wire: Int) = varint((field.toLong() shl 3) or wire.toLong())
        fun int(field: Int, v: Long) = tag(field, 0).varint(v)
        fun bytes(field: Int, b: ByteArray): Msg { tag(field, 2).varint(b.size.toLong()); out.write(b); return this }
        fun str(field: Int, s: String) = bytes(field, s.toByteArray(Charsets.UTF_8))
        fun raw(vararg b: Int): Msg { b.forEach { out.write(it) }; return this }
        fun done(): ByteArray = out.toByteArray()
    }

    /** OtpParameters. A null number leaves the field out, as proto3 does for a zero value. */
    private fun account(secret: ByteArray, name: String, issuer: String, algorithm: Int? = 1, digits: Int? = 1, type: Int? = 2, counter: Long? = null): ByteArray {
        val m = Msg()
        if (secret.isNotEmpty()) m.bytes(1, secret)
        if (name.isNotEmpty()) m.str(2, name)
        if (issuer.isNotEmpty()) m.str(3, issuer)
        algorithm?.let { m.int(4, it.toLong()) }
        digits?.let { m.int(5, it.toLong()) }
        type?.let { m.int(6, it.toLong()) }
        counter?.let { m.int(7, it) }
        return m.done()
    }

    /** MigrationPayload. */
    private fun payload(accounts: List<ByteArray>, version: Int? = 1, batchSize: Int? = 1, batchIndex: Int? = null, batchId: Int? = null): ByteArray {
        val m = Msg()
        accounts.forEach { m.bytes(1, it) }
        version?.let { m.int(2, it.toLong()) }
        batchSize?.let { m.int(3, it.toLong()) }
        batchIndex?.let { m.int(4, it.toLong()) }
        batchId?.let { m.int(5, it.toLong()) }   // a negative int32 is sign-extended to 64 bits: ten bytes on the wire
        return m.done()
    }

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
    private fun link(bytes: ByteArray): String =
        "otpauth-migration://offline?data=" + b64(bytes).replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")

    private fun ok(text: String): OtpMigration.Payload {
        val d = OtpMigration.decode(text)
        assertTrue("expected a readable export but got $d", d is Decoded.Ok)
        return (d as Decoded.Ok).payload
    }

    private fun bad(text: String): Problem {
        val d = OtpMigration.decode(text)
        assertTrue("expected a refusal", d is Decoded.Bad)
        return (d as Decoded.Bad).problem
    }

    private val hello = "Hello!".toByteArray() + byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte())
    private val seed20 = "12345678901234567890".toByteArray()

    // ── A published sample ──────────────────────────────────────────────────

    private val publishedSample = "otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZTAC"

    @Test fun the_published_sample_decodes_to_the_published_account() {
        // dim13/otpauth README: this link is otpauth://totp/Example:alice@google.com?issuer=Example&secret=JBSWY3DPEHPK3PXP
        val p = ok(publishedSample)
        assertEquals(1, p.accounts.size)
        val a = p.accounts[0]
        assertArrayEquals(hello, a.secret)
        assertEquals("Example", a.issuer); assertEquals("alice@google.com", a.name)
        assertEquals(OtpMigration.TYPE_TOTP, a.type); assertEquals(0, a.algorithm); assertEquals(0, a.digits)
        assertEquals(Status.OK, a.status); assertNull(a.refusal)
        val e = a.toEntry()!!
        assertEquals(Algorithm.SHA1, e.algorithm); assertEquals(6, e.digits); assertEquals(30, e.period)
        assertEquals("otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30", OtpUri.build(e))
        assertEquals(1, p.partCount); assertEquals(0, p.partIndex)
    }

    @Test fun the_test_writer_reproduces_the_published_sample_byte_for_byte() {
        val bytes = payload(listOf(account(hello, "Example:alice@google.com", "Example", algorithm = null, digits = null, type = 2)), version = null, batchSize = null)
        assertEquals(publishedSample.substringAfter("data="), b64(bytes))
    }

    // ── Whole exports ───────────────────────────────────────────────────────

    @Test fun several_accounts_with_every_supported_setting() {
        val p = ok(link(payload(listOf(
            account(seed20, "alice@example.com", "Example", algorithm = 1, digits = 1, type = 2),
            account(ByteArray(32) { it.toByte() }, "bob", "Bank", algorithm = 2, digits = 2, type = 2),
            account(ByteArray(64) { (it * 2).toByte() }, "carol", "Corp", algorithm = 3, digits = 1, type = 2),
            account(hello, "dave", "", algorithm = 0, digits = 0, type = 0),
        ), version = 2, batchSize = 1, batchIndex = 0, batchId = 12345)))
        assertEquals(4, p.accounts.size); assertEquals(2, p.version); assertEquals(12345, p.batchId)
        val (a, b, c, d) = p.accounts.map { it.toEntry()!! }
        assertEquals(Algorithm.SHA1, a.algorithm); assertEquals(6, a.digits); assertEquals("Example", a.issuer); assertEquals("alice@example.com", a.account)
        assertEquals(Algorithm.SHA256, b.algorithm); assertEquals(8, b.digits); assertEquals(32, b.secret.size)
        assertEquals(Algorithm.SHA512, c.algorithm); assertEquals(6, c.digits); assertEquals(64, c.secret.size)
        assertEquals(Algorithm.SHA1, d.algorithm); assertEquals(6, d.digits); assertEquals("", d.issuer); assertEquals("dave", d.account)
        // An imported account generates the RFC 6238 value for its seed (6 digits = last six of 94287082).
        assertEquals("287082", TotpManager.generateCode(a, 59_000L))
        assertTrue(p.accounts.all { it.toEntry()!!.period == 30 })
    }

    @Test fun counter_based_md5_and_other_unsupported_accounts_are_listed_but_not_importable() {
        val p = ok(link(payload(listOf(
            account(hello, "hotp-user", "Old Token", type = 1, counter = 42),
            account(hello, "md5-user", "Legacy", algorithm = 4),
            account(hello, "weird-digits", "X", digits = 3),
            account(hello, "weird-type", "X", type = 9),
            account(ByteArray(0), "no-secret", "X"),
            account(hello, "fine", "Good"),
        ))))
        assertEquals(listOf(Status.COUNTER_BASED, Status.UNSUPPORTED_ALGORITHM, Status.UNSUPPORTED_DIGITS, Status.UNSUPPORTED_TYPE, Status.NO_SECRET, Status.OK), p.accounts.map { it.status })
        assertEquals(42L, p.accounts[0].counter)
        assertTrue(p.accounts.dropLast(1).all { it.toEntry() == null && it.refusal != null })
        assertTrue(p.accounts[0].refusal!!.contains("Counter-based"))
        assertTrue(p.accounts[1].refusal!!.contains("MD5"))
        assertNotNull(p.accounts.last().toEntry())
    }

    @Test fun names_are_split_the_way_the_export_writes_them() {
        val p = ok(link(payload(listOf(
            account(hello, "Example:alice@example.com", "Example"),       // whole label kept as the name
            account(hello, "example: alice@example.com", "Example"),      // prefix differs in case, space after the colon
            account(hello, "GitHub:octocat", ""),                         // issuer only inside the name
            account(hello, "plain-name", ""),
            account(hello, "Other:alice", "Example"),                     // prefix is not the issuer: kept
            account(hello, "", "OnlyIssuer"),
            account(hello, "", ""),
        ))))
        assertEquals(listOf("Example", "Example", "GitHub", "", "Example", "OnlyIssuer", ""), p.accounts.map { it.issuer })
        assertEquals(listOf("alice@example.com", "alice@example.com", "octocat", "plain-name", "Other:alice", "", ""), p.accounts.map { it.name })
        assertEquals(listOf("Example", "Example", "GitHub", "plain-name", "Example", "OnlyIssuer", "Account without a name"), p.accounts.map { it.title })
    }

    @Test fun an_account_named_steam_becomes_a_steam_code_as_the_stored_link_would() {
        val e = ok(link(payload(listOf(account(hello, "gamer", "Steam"))))).accounts[0].toEntry()!!
        assertTrue(e.steamGuard); assertEquals(5, e.digits)
        val back = (OtpUri.parse(OtpUri.build(e)) as OtpUri.Parsed.Ok).entry
        assertTrue(back.steamGuard); assertEquals(5, back.digits)
    }

    @Test fun to_entry_copies_the_secret() {
        val a = ok(link(payload(listOf(account(hello, "n", "i"))))).accounts[0]
        val e = a.toEntry()!!
        e.secret.fill(0)
        assertArrayEquals(hello, a.secret)
    }

    // ── Split exports ───────────────────────────────────────────────────────

    @Test fun batch_fields_including_a_negative_batch_id() {
        val p = ok(link(payload(listOf(account(hello, "n", "i")), version = 1, batchSize = 3, batchIndex = 2, batchId = -1_234_567_890)))
        assertEquals(3, p.batchSize); assertEquals(2, p.batchIndex); assertEquals(-1_234_567_890, p.batchId)
        assertEquals(3, p.partCount); assertEquals(2, p.partIndex)
    }

    @Test fun nonsense_batch_numbers_are_kept_in_range() {
        val p = ok(link(payload(listOf(account(hello, "n", "i")), batchSize = 0, batchIndex = 7)))
        assertEquals(1, p.partCount); assertEquals(0, p.partIndex)
        val q = ok(link(payload(listOf(account(hello, "n", "i")), batchSize = 2, batchIndex = -5)))
        assertEquals(2, q.partCount); assertEquals(0, q.partIndex)
    }

    private fun part(index: Int, of: Int, id: Int, vararg names: String) =
        ok(link(payload(names.map { account(it.toByteArray() + seed20, it, "Site") }, batchSize = of, batchIndex = index, batchId = id)))

    @Test fun a_three_part_export_scanned_out_of_order_with_one_repeat() {
        var s = OtpMigration.Session()
        assertNull(s.progress())

        var step = s.plus(part(0, 3, 77, "a", "b"))
        s = step.session
        assertEquals(2, step.added); assertFalse(step.repeat)
        assertEquals(1, s.partsScanned); assertEquals(3, s.partsTotal); assertEquals(2, s.partsMissing)
        assertTrue(s.progress()!!.startsWith("1 of 3 QR codes scanned."))

        step = s.plus(part(2, 3, 77, "e"))
        s = step.session
        assertEquals(1, step.added); assertFalse(step.repeat); assertEquals(1, s.partsMissing)
        assertTrue(s.progress()!!.startsWith("2 of 3 QR codes scanned."))

        step = s.plus(part(0, 3, 77, "a", "b"))               // the first code again
        s = step.session
        assertEquals(0, step.added); assertTrue(step.repeat); assertEquals(3, s.accounts.size); assertEquals(1, s.partsMissing)

        step = s.plus(part(1, 3, 77, "c", "d"))
        s = step.session
        assertEquals(2, step.added); assertEquals(0, s.partsMissing)
        assertEquals("All 3 QR codes of this export are scanned.", s.progress())
        assertEquals(listOf("a", "b", "e", "c", "d"), s.accounts.map { it.name })
    }

    @Test fun a_single_code_export_has_no_progress_line_and_duplicates_are_not_listed_twice() {
        val step = OtpMigration.Session().plus(ok(link(payload(listOf(account(hello, "n", "i"), account(hello, "n", "i"), account(hello, "other", "i"))))))
        assertNull(step.session.progress())
        assertEquals(2, step.added); assertEquals(2, step.session.accounts.size)
    }

    @Test fun wiping_an_import_zeroes_its_keys_but_not_the_entries_already_made() {
        val s = OtpMigration.Session().plus(part(0, 1, 5, "a", "b")).session
        val made = s.accounts.map { it.toEntry()!! }
        val before = made.map { it.secret.copyOf() }
        s.wipe()
        assertTrue(s.accounts.all { a -> a.secret.all { it == 0.toByte() } })
        made.forEachIndexed { i, e -> assertArrayEquals(before[i], e.secret) }
    }

    @Test fun a_second_export_is_counted_separately() {
        var s = OtpMigration.Session().plus(part(0, 2, 1, "a")).session
        s = s.plus(part(0, 1, 2, "z")).session
        assertEquals(3, s.partsTotal); assertEquals(2, s.partsScanned); assertEquals(1, s.partsMissing)
        assertEquals(listOf("a", "z"), s.accounts.map { it.name })
    }

    // ── How the data parameter is written ───────────────────────────────────

    /** A payload whose Base64 contains both '+' and '/', so the escaping paths are really exercised. */
    private fun trickyPayload(): ByteArray {
        for (pad in 0..2) {
            val secret = ByteArray(pad) + ByteArray(12) { i -> listOf(0xFB, 0xEF, 0xBE)[i % 3].toByte() } + ByteArray(9) { 0xFF.toByte() }
            val bytes = payload(listOf(account(secret, "n", "i")))
            if (b64(bytes).contains('+') && b64(bytes).contains('/')) return bytes
        }
        throw AssertionError("no payload with + and / found")
    }

    @Test fun data_is_read_however_the_base64_was_escaped() {
        val bytes = trickyPayload()
        val std = b64(bytes)
        val expected = ok(link(bytes)).accounts[0].secret
        fun secretOf(data: String) = ok("otpauth-migration://offline?data=$data").accounts[0].secret
        assertArrayEquals(expected, secretOf(std))                                              // raw + / =
        assertArrayEquals(expected, secretOf(std.replace('+', ' ')))                            // + already turned into a space
        assertArrayEquals(expected, secretOf(std.replace("+", "%2b").replace("/", "%2f").replace("=", "%3d")))
        assertArrayEquals(expected, secretOf(std.replace('+', '-').replace('/', '_').trimEnd('='))) // URL-safe alphabet, no padding
        assertArrayEquals(expected, secretOf(std.trimEnd('=')))
        assertArrayEquals(expected, ok("  OTPAUTH-MIGRATION://OFFLINE?DATA=$std\n").accounts[0].secret)
        assertArrayEquals(expected, ok("otpauth-migration://offline/?other=1&data=$std#frag").accounts[0].secret)
    }

    @Test fun things_that_are_not_a_readable_export() {
        assertEquals(Problem.NOT_MIGRATION, bad("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"))
        assertEquals(Problem.NOT_MIGRATION, bad("https://example.com/?data=CjEK"))
        assertEquals(Problem.NOT_MIGRATION, bad(""))
        assertEquals(Problem.NO_DATA, bad("otpauth-migration://offline"))
        assertEquals(Problem.NO_DATA, bad("otpauth-migration://offline?data="))
        assertEquals(Problem.NO_DATA, bad("otpauth-migration://offline?other=CjEK"))
        assertEquals(Problem.DAMAGED, bad("otpauth-migration://online?data=CjEK"))
        assertEquals(Problem.DAMAGED, bad("otpauth-migration://offline?data=!!!not-base64!!!"))
        assertEquals(Problem.DAMAGED, bad("otpauth-migration://offline?data=A"))                 // one Base64 character is no byte
        assertEquals(Problem.DAMAGED, bad("otpauth-migration://offline?data=" + "A".repeat(OtpMigration.MAX_BYTES * 2 + 4)))
        assertTrue(OtpMigration.isMigration("  OtpAuth-Migration://offline?data=x"))
        assertFalse(OtpMigration.isMigration("otpauth://totp/x"))
    }

    // ── The wire format ─────────────────────────────────────────────────────

    @Test fun unknown_fields_of_every_wire_type_are_skipped() {
        val acct = Msg()
            .int(9, 300)                                        // unknown varint
            .bytes(1, hello)
            .tag(10, 1).raw(1, 2, 3, 4, 5, 6, 7, 8)             // unknown fixed64
            .str(2, "alice")
            .tag(11, 5).raw(1, 2, 3, 4)                         // unknown fixed32
            .str(8, "unique-id-of-a-newer-app")                 // a later field some exports carry
            .str(3, "Example")
            .tag(12, 3).int(1, 5).tag(13, 3).str(2, "x").tag(13, 4).tag(12, 4)   // nested groups
            .int(6, 2)
            .done()
        val top = Msg().int(99, 1).bytes(1, acct).tag(20, 1).raw(0, 0, 0, 0, 0, 0, 0, 0).int(3, 2).int(4, 1).bytes(50, byteArrayOf(1, 2, 3)).done()
        val p = ok(link(top))
        assertEquals(1, p.accounts.size)
        assertArrayEquals(hello, p.accounts[0].secret)
        assertEquals("alice", p.accounts[0].name); assertEquals("Example", p.accounts[0].issuer); assertEquals(Status.OK, p.accounts[0].status)
        assertEquals(2, p.batchSize); assertEquals(1, p.batchIndex)
    }

    @Test fun a_known_field_with_the_wrong_wire_type_is_skipped_not_misread() {
        val top = Msg().str(2, "not-a-number").bytes(1, account(hello, "n", "i")).int(1, 7).done()
        val p = ok(link(top))
        assertEquals(0, p.version); assertEquals(1, p.accounts.size)
    }

    @Test fun the_last_value_of_a_repeated_plain_field_wins() {
        val acct = Msg().bytes(1, seed20).str(2, "first").str(2, "second").int(5, 1).int(5, 2).int(6, 2).done()
        val a = ok(link(Msg().bytes(1, acct).int(3, 1).int(3, 4).done())).accounts[0]
        assertEquals("second", a.name); assertEquals(2, a.digits)
    }

    @Test fun malformed_messages_are_refused() {
        fun damaged(m: Msg) = assertEquals(Problem.DAMAGED, bad(link(m.done())))
        damaged(Msg().tag(1, 2).varint(50).raw(1, 2, 3))                         // length runs past the end
        damaged(Msg().raw(0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01))   // varint of 11 bytes
        damaged(Msg().raw(0x08, 0x80))                                           // varint cut off
        damaged(Msg().raw(0x00, 0x01))                                           // field number 0
        damaged(Msg().tag(5, 4))                                                 // end-group with no start
        damaged(Msg().tag(5, 3).int(1, 1))                                       // group never closed
        damaged(Msg().tag(5, 3).tag(6, 4))                                       // group closed by another field's tag
        damaged(Msg().tag(5, 6))                                                 // wire type 6 does not exist
        damaged(Msg().tag(5, 1).raw(1, 2, 3))                                    // fixed64 cut off
        damaged(Msg().tag(5, 5).raw(1, 2))                                       // fixed32 cut off
        damaged(Msg().bytes(1, Msg().tag(1, 2).varint(9).raw(1).done()))         // damage inside an account
        var deep = Msg()
        repeat(40) { deep = deep.tag(7, 3) }
        damaged(deep)                                                            // groups nested without end
    }

    @Test fun more_accounts_than_any_export_holds_are_refused() {
        val tiny = account(byteArrayOf(1), "", "")
        val m = Msg()
        repeat(OtpMigration.MAX_ACCOUNTS + 1) { m.bytes(1, tiny) }
        assertEquals(Problem.DAMAGED, bad(link(m.done())))
        val m2 = Msg()
        repeat(OtpMigration.MAX_ACCOUNTS) { m2.bytes(1, tiny) }
        assertEquals(OtpMigration.MAX_ACCOUNTS, ok(link(m2.done())).accounts.size)
    }

    @Test fun every_truncation_of_a_real_export_is_handled_without_throwing() {
        val full = payload(listOf(account(seed20, "alice@example.com", "Example"), account(hello, "bob", "Bank", algorithm = 2, digits = 2)), batchSize = 2, batchIndex = 1, batchId = -99)
        for (n in 1 until full.size) {
            // Either a shorter but well-formed message or a refusal; never an exception.
            when (val d = OtpMigration.decode(link(full.copyOf(n)))) {
                is Decoded.Ok -> assertTrue(d.payload.accounts.size <= 2)
                is Decoded.Bad -> assertEquals(Problem.DAMAGED, d.problem)
            }
        }
    }

    @Test fun random_bytes_never_throw() {
        val rnd = java.util.Random(20261222L)
        repeat(5000) {
            val bytes = ByteArray(1 + rnd.nextInt(120)).also { rnd.nextBytes(it) }
            val d = OtpMigration.decode(link(bytes))
            assertTrue(d is Decoded.Ok || d is Decoded.Bad)
            if (d is Decoded.Ok) d.payload.accounts.forEach { it.status; it.title; it.refusal; it.toEntry(); it.key }
        }
    }

    @Test fun names_from_an_export_are_cleaned_like_names_from_a_link() {
        val a = ok(link(payload(listOf(account(hello, "ali\u0000ce\n", "Exa\tmple" + "x".repeat(300)))))).accounts[0]
        assertEquals("alice", a.name)
        assertEquals(OtpUri.MAX_NAME, a.issuer.length)
        assertTrue(a.issuer.startsWith("Examplex"))
    }
}
