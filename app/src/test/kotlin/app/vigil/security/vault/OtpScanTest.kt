package app.vigil.security.vault

import app.vigil.security.vault.OtpScan.Kind
import app.vigil.security.vault.OtpScan.Result
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** What a scanned QR code is taken to be, and the sentence a person reads when Vigil can not use it. */
class OtpScanTest {
    private val secret = "JBSWY3DPEHPK3PXP"

    private fun refused(text: String?): Result.Refused {
        val r = OtpScan.read(text)
        assertTrue("expected a refusal for $text", r is Result.Refused)
        return r as Result.Refused
    }

    @Test fun a_time_based_setup_code_is_accepted() {
        val r = OtpScan.read("otpauth://totp/Example:alice@google.com?secret=$secret&issuer=Example")
        assertTrue(r is Result.Code)
        assertEquals("Example", (r as Result.Code).entry.issuer)
    }

    @Test fun a_google_authenticator_export_is_recognized() {
        val r = OtpScan.read("otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZTAC")
        assertTrue(r is Result.Export)
        assertEquals(1, (r as Result.Export).payload.accounts.size)
    }

    // ── The counter-based (HOTP) decision: refused, with a plain sentence ─────

    @Test fun counter_based_codes_are_refused_and_say_so() {
        for (uri in listOf(
            "otpauth://hotp/Example:alice@google.com?secret=$secret&issuer=Example&counter=0",
            "otpauth://hotp/Token?secret=$secret&counter=42&digits=8",
            "OTPAUTH://HOTP/x?secret=$secret",
            "otpauth://hotp/x?secret=$secret",            // even without the counter the format requires
        )) {
            val r = refused(uri)
            assertEquals(uri, Kind.COUNTER_BASED, r.kind)
            assertEquals(OtpScan.COUNTER_BASED_MESSAGE, r.message)
        }
        assertTrue(OtpScan.COUNTER_BASED_MESSAGE.contains("counter-based", ignoreCase = true))
        assertTrue(OtpScan.COUNTER_BASED_MESSAGE.contains("not supported"))
        assertTrue(OtpScan.COUNTER_BASED_MESSAGE.contains("time-based"))
    }

    @Test fun a_counter_based_code_never_yields_an_entry_by_any_route() {
        val uri = "otpauth://hotp/Example:alice?secret=$secret&counter=1"
        assertNull(TotpManager.parseUri(uri))
        assertNull(TotpManager.parseAny(uri))
        assertEquals(OtpScan.COUNTER_BASED_MESSAGE, OtpScan.fieldProblem(uri))
    }

    // ── Not an authenticator setup code ─────────────────────────────────────

    @Test fun web_links_are_named_and_never_opened() {
        for (text in listOf("https://example.com/login?next=/", "http://192.168.1.1/admin", "HTTPS://EXAMPLE.COM", "www.example.com/promo")) {
            val r = refused(text)
            assertEquals(text, Kind.WEB_LINK, r.kind)
            assertTrue(r.message.contains("web link"))
            assertTrue(r.message.contains("did not open it"))
            assertTrue(r.message.contains("not an authenticator setup code"))
            assertFalse("the link itself is not repeated", r.message.contains("example.com") || r.message.contains("192.168"))
        }
    }

    @Test fun a_wifi_code_is_named() {
        val r = refused("WIFI:T:WPA;S:HomeNetwork;P:hunter2hunter2;;")
        assertEquals(Kind.WIFI, r.kind)
        assertTrue(r.message.contains("Wi-Fi"))
        assertFalse(r.message.contains("hunter2"))
    }

    @Test fun other_content_gets_the_plain_message() {
        for (text in listOf(
            "Hello world", "1234567890", secret, "BEGIN:VCARD\nVERSION:3.0\nFN:Alice\nEND:VCARD", "mailto:alice@example.com",
            "tel:+15551234567", "smsto:+15551234567:hi", "geo:37.7,-122.4", "bitcoin:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "FIDO:/0123456789", "upi://pay?pa=a@b", "{\"secret\":\"$secret\"}", "otpauth:totp/x?secret=$secret", "steam://$secret",
        )) {
            val r = refused(text)
            assertEquals(text, Kind.NOT_A_SETUP_CODE, r.kind)
            assertTrue(r.message.startsWith("This is not an authenticator setup code."))
            assertTrue(r.message.contains("two-step verification"))
        }
    }

    @Test fun nothing_read() {
        for (text in listOf(null, "", "   \n")) {
            val r = refused(text)
            assertEquals(Kind.NOT_A_SETUP_CODE, r.kind)
            assertTrue(r.message.contains("Nothing was read"))
        }
    }

    // ── Setup codes Vigil can not use ───────────────────────────────────────

    @Test fun damaged_setup_codes_say_what_is_wrong() {
        assertTrue(refused("otpauth://totp/Example:alice?issuer=Example").let { it.kind == Kind.DAMAGED && it.message.contains("no secret key") })
        assertTrue(refused("otpauth://totp/Example:alice?secret=NOT-BASE32-0189").let { it.kind == Kind.DAMAGED && it.message.contains("not valid") })
        assertTrue(refused("otpauth://totp/x?secret=$secret&period=0").let { it.kind == Kind.DAMAGED && it.message.contains("time step") })
    }

    @Test fun unsupported_setup_codes_say_what_is_supported() {
        val md5 = refused("otpauth://totp/x?secret=$secret&algorithm=MD5")
        assertEquals(Kind.UNSUPPORTED, md5.kind)
        assertTrue(md5.message.contains("(MD5)")); assertTrue(md5.message.contains("SHA-1, SHA-256 and SHA-512"))
        val digits = refused("otpauth://totp/x?secret=$secret&digits=10")
        assertEquals(Kind.UNSUPPORTED, digits.kind)
        assertTrue(digits.message.contains("(10)")); assertTrue(digits.message.contains("6, 7 or 8 digits"))
        val type = refused("otpauth://yaotp/x?secret=$secret")
        assertEquals(Kind.UNSUPPORTED, type.kind)
        assertTrue(type.message.contains("(yaotp)"))
    }

    @Test fun a_refusal_never_repeats_the_secret() {
        for (uri in listOf(
            "otpauth://totp/x?secret=$secret&digits=10", "otpauth://totp/x?secret=$secret&algorithm=MD5", "otpauth://totp/x?secret=$secret&period=0",
            "otpauth://hotp/x?secret=$secret&counter=1", "otpauth://motp/x?secret=$secret", "otpauth://totp/x?secret=${secret}0",
        )) assertFalse(uri, refused(uri).message.contains(secret))
    }

    @Test fun unreadable_and_empty_exports() {
        val broken = refused("otpauth-migration://offline?data=%%%")
        assertEquals(Kind.EXPORT_UNREADABLE, broken.kind)
        assertTrue(broken.message.contains("Google Authenticator export")); assertTrue(broken.message.contains("Export accounts"))
        assertEquals(Kind.EXPORT_UNREADABLE, refused("otpauth-migration://offline").kind)
        // "EAE=" is a message with only "version = 1" in it: a valid export of zero accounts.
        val empty = refused("otpauth-migration://offline?data=EAE%3D")
        assertEquals(Kind.EXPORT_EMPTY, empty.kind)
        assertTrue(empty.message.contains("no accounts"))
    }

    // ── The authenticator field in the edit form ────────────────────────────

    @Test fun field_problem_is_null_for_empty_and_for_usable_input() {
        assertNull(OtpScan.fieldProblem(""))
        assertNull(OtpScan.fieldProblem("   "))
        assertNull(OtpScan.fieldProblem(secret))
        assertNull(OtpScan.fieldProblem("jbsw y3dp ehpk 3pxp"))
        assertNull(OtpScan.fieldProblem("otpauth://totp/Example:alice?secret=$secret"))
    }

    @Test fun field_problem_explains_what_is_wrong() {
        assertTrue(OtpScan.fieldProblem("hunter2")!!.contains("letters A-Z and digits 2-7"))
        assertTrue(OtpScan.fieldProblem("https://example.com")!!.contains("otpauth:// link"))
        assertTrue(OtpScan.fieldProblem("otpauth://totp/x?secret=$secret&algorithm=MD5")!!.contains("(MD5)"))
        assertTrue(OtpScan.fieldProblem("otpauth://totp/x?issuer=Example")!!.contains("no secret key"))
        assertTrue(OtpScan.fieldProblem("otpauth-migration://offline?data=CjEK")!!.contains("Google Authenticator export"))
        assertNotNull(OtpScan.fieldProblem("otpauth:broken"))
    }

    @Test fun describe_reads_like_a_sentence() {
        val e = TotpManager.parseUri("otpauth://totp/x?secret=$secret")!!
        assertEquals("Time-based code: 6 digits, new code every 30 seconds", OtpScan.describe(e))
        val e8 = TotpManager.parseUri("otpauth://totp/x?secret=$secret&digits=8&period=60")!!
        assertEquals("Time-based code: 8 digits, new code every 60 seconds", OtpScan.describe(e8))
        val steam = TotpManager.parseUri("otpauth://totp/Steam:x?secret=$secret")!!
        assertEquals("Steam Guard code: 5 characters, new code every 30 seconds", OtpScan.describe(steam))
        assertEquals("Time-based code: 6 digits, new code every second", OtpScan.describe(TotpManager.parseUri("otpauth://totp/x?secret=$secret&period=1")!!))
    }
}
