package app.vigil.security.vault

import app.vigil.security.vault.OtpLogin.Ref
import app.vigil.security.vault.TotpManager.TotpEntry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Which login a scanned code is offered for, and what a scanned code fills in. */
class OtpLoginTest {
    private val key = "Hello!".toByteArray() + byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte())
    private fun entry(issuer: String, account: String) = TotpEntry(id = "x", secret = key, issuer = issuer, account = account)
    private fun login(id: String, title: String, username: String = "", email: String = "", url: String = "", hasCode: Boolean = false) =
        Ref(id, title, username, email, url, hasCode)

    private val logins = listOf(
        login("gh1", "GitHub", username = "octocat", url = "https://github.com/login"),
        login("gh2", "GitHub (work)", username = "octo-work", url = "github.com"),
        login("goog", "Google", email = "alice@gmail.com", url = "https://accounts.google.com"),
        login("bank", "My bank", username = "alice", url = "https://www.examplebank.com/signin"),
        login("misc", "Forum", username = "alice@gmail.com"),
    )

    // ── Matching ────────────────────────────────────────────────────────────

    @Test fun same_site_and_same_account_is_an_exact_match_and_hides_the_others() {
        val m = OtpLogin.matches(logins, "GitHub", "octo-work")
        assertEquals(listOf("gh2"), m.map { it.login.id })
        assertTrue(m.single().exact)
    }

    @Test fun same_site_with_another_account_name_offers_every_login_of_that_site() {
        // Sites often label the code with an email while the login is saved under a handle.
        val m = OtpLogin.matches(logins, "GitHub", "octocat@example.com")
        assertEquals(setOf("gh1", "gh2"), m.map { it.login.id }.toSet())
        assertTrue(m.none { it.exact })
    }

    @Test fun the_site_is_recognized_by_title_or_by_website() {
        assertEquals(listOf("goog"), OtpLogin.matches(logins, "Google", "alice@gmail.com").map { it.login.id })       // title, and account = email
        assertEquals(listOf("goog"), OtpLogin.matches(logins, "google", "").map { it.login.id })                       // case does not matter
        assertEquals(listOf("bank"), OtpLogin.matches(logins, "ExampleBank", "alice").map { it.login.id })             // website label
        assertEquals(listOf("bank"), OtpLogin.matches(logins, "examplebank.com", "someone").map { it.login.id })       // issuer is a domain
        assertEquals(listOf("gh1", "gh2").toSet(), OtpLogin.matches(logins, "github.com", "").map { it.login.id }.toSet())
        assertEquals(listOf("bank"), OtpLogin.matches(logins, "Example Bank", "alice").map { it.login.id })            // spacing does not matter
    }

    @Test fun no_issuer_means_no_match_even_when_the_account_is_known() {
        assertTrue(OtpLogin.matches(logins, "", "alice@gmail.com").isEmpty())
        assertTrue(OtpLogin.matches(logins, "   ", "octocat").isEmpty())
    }

    @Test fun an_unknown_site_matches_nothing() {
        assertTrue(OtpLogin.matches(logins, "Dropbox", "alice@gmail.com").isEmpty())
        assertTrue(OtpLogin.matches(emptyList(), "GitHub", "octocat").isEmpty())
        // Short host labels ("com", "www") never make two sites the same.
        assertTrue(OtpLogin.matches(logins, "com", "alice").isEmpty())
        assertTrue(OtpLogin.matches(listOf(login("a", "Alpha", url = "alpha.com")), "beta.com", "").isEmpty())
    }

    @Test fun logins_without_a_code_come_first_and_the_list_is_bounded() {
        val many = (1..20).map { login("id$it", "Site", username = "u$it", hasCode = it % 2 == 0) }
        val m = OtpLogin.matches(many, "Site", "nobody")
        assertEquals(OtpLogin.MAX_MATCHES, m.size)
        assertTrue(m.all { !it.login.hasCode })
        val two = OtpLogin.matches(listOf(login("has", "Site", hasCode = true), login("free", "Site")), "Site", "")
        assertEquals(listOf("free", "has"), two.map { it.login.id })
    }

    // ── Filling a login ─────────────────────────────────────────────────────

    @Test fun an_empty_login_is_filled_from_the_code() {
        val f = OtpLogin.fill("", emptyMap(), entry("GitHub", "octocat"))
        assertEquals("GitHub", f.title)
        assertEquals("octocat", f.fields["username"])
        assertNull("a brand name is not turned into a guessed address", f.fields["url"])
        val back = TotpManager.parseAny(f.fields[OtpLogin.FIELD]!!)!!
        assertArrayEquals(key, back.secret); assertEquals("GitHub", back.issuer); assertEquals("octocat", back.account)
    }

    @Test fun the_website_is_filled_only_when_the_issuer_is_a_domain_name() {
        assertEquals("github.com", OtpLogin.fill("", emptyMap(), entry("github.com", "octocat")).fields["url"])
        assertEquals("login.example.org", OtpLogin.fill("", emptyMap(), entry("https://www.login.example.org/", "a")).fields["url"])
        assertNull(OtpLogin.fill("", emptyMap(), entry("ACME Co", "a")).fields["url"])
        assertNull(OtpLogin.fill("", emptyMap(), entry("", "a")).fields["url"])
    }

    @Test fun what_the_person_already_typed_is_never_overwritten() {
        val before = mapOf("url" to "https://my.example.com", "username" to "me", "password" to "pw", "totp_secret" to "OLDOLDOLDOLDOLDO")
        val f = OtpLogin.fill("My title", before, entry("github.com", "octocat"))
        assertEquals("My title", f.title)
        assertEquals("https://my.example.com", f.fields["url"])
        assertEquals("me", f.fields["username"])
        assertEquals("pw", f.fields["password"])
        assertTrue("the code itself is replaced", f.fields[OtpLogin.FIELD]!!.startsWith("otpauth://totp/"))
    }

    @Test fun a_saved_email_counts_as_the_user_name() {
        val f = OtpLogin.fill("", mapOf("email" to "alice@example.com"), entry("Example", "alice"))
        assertNull(f.fields["username"])
        assertEquals("alice@example.com", f.fields["email"])
    }

    @Test fun keys_from_older_builds_do_not_shadow_the_new_code() {
        val f = OtpLogin.fill("T", mapOf("totp" to "AAAAAAAAAAAAAAAA", "totp secret" to "BBBBBBBBBBBBBBBB"), entry("Example", "alice"))
        assertFalse(f.fields.containsKey("totp")); assertFalse(f.fields.containsKey("totp secret"))
        assertTrue(f.fields.containsKey("totp_secret"))
    }

    @Test fun a_new_login_always_has_a_title() {
        assertEquals("Example", OtpLogin.newLogin(entry("Example", "alice")).title)
        assertEquals("alice", OtpLogin.newLogin(entry("", "alice")).title)
        assertEquals(OtpLogin.UNTITLED, OtpLogin.newLogin(entry("", "")).title)
        assertEquals("alice", OtpLogin.newLogin(entry("Example", "alice")).fields["username"])
    }

    // ── The code shown as a QR for another phone ────────────────────────────

    @Test fun a_hand_typed_key_is_exported_under_the_items_own_name() {
        val bare = TotpManager.parseAny("JBSWY3DPEHPK3PXP")!!
        val e = OtpLogin.forExport(bare, " GitHub ", "octocat")
        assertEquals("GitHub", e.issuer); assertEquals("octocat", e.account)
        assertEquals("otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30", OtpUri.build(e))
        assertEquals("GitHub", OtpLogin.forExport(bare, "GitHub", "").account)   // no user name saved: the label still has an account
    }

    @Test fun a_scanned_code_is_exported_exactly_as_it_was_scanned() {
        val scanned = TotpManager.parseUri("otpauth://totp/Bank:me@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Bank&algorithm=SHA256&digits=8&period=60")!!
        val e = OtpLogin.forExport(scanned, "My renamed item", "other-user")
        assertEquals("otpauth://totp/Bank:me@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Bank&algorithm=SHA256&digits=8&period=60", OtpUri.build(e))
    }

    @Test fun host_of() {
        assertEquals("github.com", OtpLogin.hostOf("GitHub.com"))
        assertEquals("example.co.uk", OtpLogin.hostOf("http://www.example.co.uk:8443/path?q=1"))
        assertEquals("login.gov", OtpLogin.hostOf(" login.gov "))
        assertNull(OtpLogin.hostOf("GitHub"))
        assertNull(OtpLogin.hostOf("ACME Co."))
        assertNull(OtpLogin.hostOf("192.168.1.1"))
        assertNull(OtpLogin.hostOf("v2.0"))
        assertNull(OtpLogin.hostOf("-bad-.com"))
        assertNull(OtpLogin.hostOf(""))
        assertNull(OtpLogin.hostOf("a".repeat(250) + ".com"))
    }
}
