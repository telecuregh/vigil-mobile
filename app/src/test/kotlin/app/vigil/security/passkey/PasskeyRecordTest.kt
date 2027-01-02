package app.vigil.security.passkey

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/** The vault item contract, and which saved passkeys a request may use. */
class PasskeyRecordTest {
    private fun passkey(rpId: String, user: String, id: Byte, handle: Byte = id, signCount: Long = 0, lastUsed: Long = 0, rpName: String = "Site") =
        Passkey(rpId, rpName, user, "Display $user", byteArrayOf(handle, 9), byteArrayOf(id, 1, 2), "a2V5", signCount, 1_700_000_000_000L, lastUsed)

    @Test fun fieldNamesAreExactlyTheSharedContract() {
        val fields = PasskeyFields.toFields(passkey("example.com", "alice", 7))
        assertEquals(
            setOf("rpId", "rpName", "userName", "userDisplayName", "userHandle", "credentialId", "privateKey", "algorithm", "signCount", "created", "lastUsed"),
            fields.keys)
        assertEquals("example.com", fields["rpId"])
        assertEquals("Site", fields["rpName"])
        assertEquals("alice", fields["userName"])
        assertEquals("Display alice", fields["userDisplayName"])
        assertEquals("Bwk", fields["userHandle"])          // base64url of 07 09, no padding
        assertEquals("BwEC", fields["credentialId"])       // base64url of 07 01 02
        assertEquals("a2V5", fields["privateKey"])
        assertEquals("-7", fields["algorithm"])
        assertEquals("0", fields["signCount"])
        assertEquals("1700000000000", fields["created"])
        assertEquals("never used is stored as an empty field", "", fields["lastUsed"])
        assertEquals("1700000009999", PasskeyFields.toFields(passkey("example.com", "alice", 7, lastUsed = 1_700_000_009_999L))["lastUsed"])
    }

    @Test fun fieldsRoundTrip() {
        val original = passkey("login.example.com", "bob", 3, signCount = 12, lastUsed = 1_700_000_500_000L)
        val back = PasskeyFields.parse(PasskeyFields.toFields(original))!!
        assertEquals(original.rpId, back.rpId)
        assertEquals(original.rpName, back.rpName)
        assertEquals(original.userName, back.userName)
        assertEquals(original.userDisplayName, back.userDisplayName)
        assertArrayEquals(original.userHandle, back.userHandle)
        assertArrayEquals(original.credentialId, back.credentialId)
        assertEquals(original.privateKey, back.privateKey)
        assertEquals(12L, back.signCount)
        assertEquals(original.created, back.created)
        assertEquals(original.lastUsed, back.lastUsed)
    }

    @Test fun incompleteOrUnknownItemsAreNotUsable() {
        val good = PasskeyFields.toFields(passkey("example.com", "alice", 7))
        assertNotNull(PasskeyFields.parse(good))
        for (required in listOf("rpId", "userHandle", "credentialId", "privateKey", "algorithm")) assertNull(required, PasskeyFields.parse(good - required))
        assertNull(PasskeyFields.parse(good + ("algorithm" to "-8")))
        assertNull(PasskeyFields.parse(good + ("credentialId" to "not base64!")))
        assertNull(PasskeyFields.parse(good + ("credentialId" to "")))
        assertNull(PasskeyFields.parse(good + ("rpId" to "")))
        assertNull(PasskeyFields.parse(emptyMap()))
        // Optional or damaged bookkeeping fields fall back to safe values instead of losing the passkey.
        val sparse = PasskeyFields.parse(good - "rpName" - "userName" - "userDisplayName" - "created" - "lastUsed" + ("signCount" to "junk"))!!
        assertEquals("", sparse.rpName); assertEquals(0L, sparse.signCount); assertEquals(0L, sparse.created); assertEquals(0L, sparse.lastUsed)
        assertEquals(0L, PasskeyFields.parse(good + ("signCount" to "-5"))!!.signCount)
    }

    @Test fun titleAndAccountLabelFallBackSensibly() {
        assertEquals("Site", passkey("example.com", "alice", 1).title)
        assertEquals("example.com", passkey("example.com", "alice", 1, rpName = "").title)
        assertEquals("alice", passkey("example.com", "alice", 1).accountLabel)
        assertEquals("Display ", Passkey("e.com", "", "", "Display ", ByteArray(1), ByteArray(1), "k", 0, 0, 0).accountLabel)
        assertEquals("Account without a name", Passkey("e.com", "", "", "", ByteArray(1), ByteArray(1), "k", 0, 0, 0).accountLabel)
    }

    @Test fun afterUseMovesOnlyTheCounterAndTheLastUse() {
        val before = PasskeyFields.toFields(passkey("example.com", "alice", 7))
        val after = PasskeyFields.afterUse(before, 0L, 1_800_000_000_000L)
        assertEquals("1800000000000", after["lastUsed"])
        assertEquals("0", after["signCount"])
        assertEquals(before - "lastUsed" - "signCount", after - "lastUsed" - "signCount")
        // Fields another part of the app added to the item are carried along untouched.
        assertEquals("kept", PasskeyFields.afterUse(before + ("extra" to "kept"), 3L, 5L)["extra"])
    }

    @Test fun aPasskeyAnswersOnlyForItsOwnSite() {
        val a = passkey("example.com", "alice", 1)
        val b = passkey("example.com", "bob", 2)
        val other = passkey("example.org", "alice", 3)
        val sub = passkey("login.example.com", "alice", 4)
        val all = listOf(a, b, other, sub)
        assertEquals(listOf(a, b), PasskeyMatch.forSignIn(all, "example.com", emptyList()))
        assertEquals(listOf(other), PasskeyMatch.forSignIn(all, "example.org", emptyList()))
        assertEquals(listOf(sub), PasskeyMatch.forSignIn(all, "login.example.com", emptyList()))
        assertTrue(PasskeyMatch.forSignIn(all, "evil.example", emptyList()).isEmpty())
        assertTrue("a look-alike name is a different site", PasskeyMatch.forSignIn(all, "example.com.evil.example", emptyList()).isEmpty())
        assertTrue("letter case is part of the id", PasskeyMatch.forSignIn(all, "Example.com", emptyList()).isEmpty())
    }

    @Test fun anAllowListNarrowsTheChoiceAndNeverWidensIt() {
        val a = passkey("example.com", "alice", 1)
        val b = passkey("example.com", "bob", 2)
        val other = passkey("example.org", "carol", 3)
        val all = listOf(a, b, other)
        assertEquals(listOf(b), PasskeyMatch.forSignIn(all, "example.com", listOf(byteArrayOf(2, 1, 2))))
        assertEquals(listOf(a, b), PasskeyMatch.forSignIn(all, "example.com", listOf(byteArrayOf(2, 1, 2), byteArrayOf(1, 1, 2), byteArrayOf(99))))
        assertTrue(PasskeyMatch.forSignIn(all, "example.com", listOf(byteArrayOf(99))).isEmpty())
        assertTrue("an id from another site does not unlock it here", PasskeyMatch.forSignIn(all, "example.com", listOf(byteArrayOf(3, 1, 2))).isEmpty())
    }

    @Test fun excludedCredentialsBlockOnlyOnTheSameSite() {
        val a = passkey("example.com", "alice", 1)
        val other = passkey("example.org", "alice", 3)
        val all = listOf(a, other)
        assertSame(a, PasskeyMatch.excluded(all, "example.com", listOf(byteArrayOf(8), byteArrayOf(1, 1, 2))))
        assertNull(PasskeyMatch.excluded(all, "example.com", listOf(byteArrayOf(3, 1, 2))))
        assertNull(PasskeyMatch.excluded(all, "example.com", emptyList()))
        assertNull(PasskeyMatch.excluded(emptyList(), "example.com", listOf(byteArrayOf(1, 1, 2))))
    }

    @Test fun sameAccountMeansSameSiteAndSameUserHandle() {
        val a = passkey("example.com", "alice", 1, handle = 50)
        val b = passkey("example.com", "bob", 2, handle = 51)
        val other = passkey("example.org", "alice", 3, handle = 50)
        val all = listOf(a, b, other)
        assertEquals(listOf(a), PasskeyMatch.sameAccount(all, "example.com", byteArrayOf(50, 9)))
        assertEquals(listOf(b), PasskeyMatch.sameAccount(all, "example.com", byteArrayOf(51, 9)))
        assertEquals(listOf(other), PasskeyMatch.sameAccount(all, "example.org", byteArrayOf(50, 9)))
        assertTrue(PasskeyMatch.sameAccount(all, "example.net", byteArrayOf(50, 9)).isEmpty())
        assertTrue(PasskeyMatch.sameAccount(all, "example.com", byteArrayOf(52, 9)).isEmpty())
    }

    @Test fun aNewPasskeyRemembersWhichOnesItReplacesUntilTheSiteIsKnownToAcceptIt() {
        val fresh = passkey("example.com", "alice", 7).replacing(listOf("item-1", "item-2"))
        val fields = PasskeyFields.toFields(fresh)
        assertEquals("item-1 item-2", fields["replaces"]); assertEquals(listOf("item-1", "item-2"), PasskeyFields.parse(fields)!!.replaces)
        assertTrue(PasskeyFields.parse(fields - "replaces")!!.replaces.isEmpty())
        val now = 1_800_000_000_000L; val day = 86_400_000L
        assertTrue("signing alone proves nothing: ShieldLark never hears whether the site accepted it", !PasskeyMatch.accepted(fresh, emptyList(), now))
        assertTrue("the site names another passkey only", !PasskeyMatch.accepted(fresh, listOf(byteArrayOf(1, 1, 2)), now))
        assertTrue("the site itself names it", PasskeyMatch.accepted(fresh, listOf(byteArrayOf(1, 1, 2), byteArrayOf(7, 1, 2)), now))
        assertTrue("a second try minutes later", !PasskeyMatch.accepted(passkey("example.com", "alice", 7, lastUsed = now - 60_000), emptyList(), now))
        assertTrue("still in use the next day", PasskeyMatch.accepted(passkey("example.com", "alice", 7, lastUsed = now - day), emptyList(), now))
        assertEquals("a sign-in leaves the note alone", "item-1 item-2", PasskeyFields.afterUse(fields, 0, now)["replaces"])
    }

    @Test fun theCounterStaysAtZeroUnlessItWasAlreadyRunning() {
        assertEquals(0L, PasskeyMatch.nextSignCount(0L))
        assertEquals(0L, PasskeyMatch.nextSignCount(-3L))
        assertEquals(2L, PasskeyMatch.nextSignCount(1L))
        assertEquals(1000L, PasskeyMatch.nextSignCount(999L))
        assertEquals(0xFFFFFFFFL, PasskeyMatch.nextSignCount(0xFFFFFFFEL))
        assertEquals("it never wraps back to a lower number", 0xFFFFFFFFL, PasskeyMatch.nextSignCount(0xFFFFFFFFL))
    }
}
