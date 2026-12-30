package app.vigil.security.vault

import app.vigil.security.vault.VaultSyncCrypto.BadBlob
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** The uploaded blob format and the pairing code: what opens, and above all what must not. */
class VaultSyncCryptoTest {
    private fun bytes(hex: String) = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    private val keys = VaultSyncCrypto.newKeys()
    private val secretText = """{"items":[{"title":"My bank","fields":{"password":"correct horse battery staple"}}]}"""
    private fun reason(block: () -> Unit): BadBlob.Reason? = try { block(); null } catch (e: BadBlob) { e.reason }

    // ---- Key derivation --------------------------------------------------------------------------------------------------

    @Test fun hkdfMatchesRfc5869TestCase1() {
        val okm = VaultSyncCrypto.hkdf(bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), bytes("000102030405060708090a0b0c"), bytes("f0f1f2f3f4f5f6f7f8f9"), 42)
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", VaultSyncCrypto.hex(okm))
    }

    @Test fun hkdfMatchesRfc5869TestCase3_noSaltNoInfo() {
        val okm = VaultSyncCrypto.hkdf(bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), ByteArray(0), ByteArray(0), 42)
        assertEquals("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8", VaultSyncCrypto.hex(okm))
    }

    @Test fun newKeysAreThreeDifferentRandomValues() {
        val a = VaultSyncCrypto.newKeys(); val b = VaultSyncCrypto.newKeys()
        assertEquals(32, a.groupId.size); assertEquals(32, a.accessSecret.size); assertEquals(32, a.syncKey.size)
        assertFalse(a.groupId.contentEquals(a.accessSecret)); assertFalse(a.accessSecret.contentEquals(a.syncKey)); assertFalse(a.sameAs(b))
    }

    @Test fun keysPackUnpackAndWipe() {
        val copy = VaultSyncKeys.unpack(keys.pack())
        assertTrue(copy.sameAs(keys))
        copy.wipe()
        assertTrue(copy.syncKey.all { it == 0.toByte() } && copy.accessSecret.all { it == 0.toByte() } && copy.groupId.all { it == 0.toByte() })
        assertFalse("wiping a copy leaves the original alone", keys.syncKey.all { it == 0.toByte() })
        try { VaultSyncKeys.unpack(ByteArray(95)); fail("a short bundle must be refused") } catch (e: IllegalArgumentException) { }
    }

    // ---- The item document ---------------------------------------------------------------------------------------------------

    @Test fun documentRoundTrip() {
        val blob = VaultSyncCrypto.sealDoc(keys, 7, secretText.toByteArray())
        assertEquals(secretText, String(VaultSyncCrypto.openDoc(keys, 7, blob)))
        assertEquals(7, VaultSyncCrypto.peekRevision(blob))
    }

    @Test fun emptyAndLargeDocumentsRoundTrip() {
        assertEquals(0, VaultSyncCrypto.openDoc(keys, 1, VaultSyncCrypto.sealDoc(keys, 1, ByteArray(0))).size)
        val big = ByteArray(300_000) { (it * 31).toByte() }
        assertArrayEquals(big, VaultSyncCrypto.openDoc(keys, 2, VaultSyncCrypto.sealDoc(keys, 2, big)))
    }

    @Test fun nothingOfThePlaintextIsVisibleInTheBlob() {
        val blob = VaultSyncCrypto.sealDoc(keys, 1, secretText.toByteArray())
        val seen = String(blob, Charsets.ISO_8859_1)
        for (word in listOf("My bank", "password", "correct horse", "items")) assertFalse(word, seen.contains(word))
    }

    @Test fun everyUploadUsesAFreshNonce() {
        val a = VaultSyncCrypto.sealDoc(keys, 3, secretText.toByteArray()); val b = VaultSyncCrypto.sealDoc(keys, 3, secretText.toByteArray())
        assertFalse(a.contentEquals(b))
        assertFalse("nonce", a.copyOfRange(13, 25).contentEquals(b.copyOfRange(13, 25)))
        val nonces = (1..200).map { VaultSyncCrypto.hex(VaultSyncCrypto.sealDoc(keys, 1, ByteArray(1)).copyOfRange(13, 25)) }.toSet()
        assertEquals(200, nonces.size)
    }

    @Test fun sizesAreRoundedSoSmallChangesDoNotShow() {
        val short = VaultSyncCrypto.sealDoc(keys, 1, ByteArray(10)); val longer = VaultSyncCrypto.sealDoc(keys, 1, ByteArray(900))
        assertEquals(short.size, longer.size)
        assertEquals(0, (short.size - VaultSyncCrypto.OVERHEAD) % VaultSyncCrypto.PAD_BLOCK)
        for (n in listOf(0L, 1L, 1019L, 1020L, 1021L, 5000L, 10L * 1024 * 1024)) {
            if (n <= 5000) assertEquals(VaultSyncCrypto.sealedSize(n), VaultSyncCrypto.sealDoc(keys, 1, ByteArray(n.toInt())).size.toLong())
            assertTrue(VaultSyncCrypto.sealedSize(n) >= n + 4 + VaultSyncCrypto.OVERHEAD)
        }
    }

    @Test fun anyChangedByteIsDetected() {
        val blob = VaultSyncCrypto.sealDoc(keys, 5, secretText.toByteArray())
        for (i in blob.indices step 7) {
            val bad = blob.copyOf(); bad[i] = (bad[i].toInt() xor 0x01).toByte()
            assertTrue("byte $i", reason { VaultSyncCrypto.openDoc(keys, 5, bad) } != null)
        }
        val lastBad = blob.copyOf(); lastBad[blob.size - 1] = (lastBad[blob.size - 1].toInt() xor 0x80).toByte()
        assertEquals(BadBlob.Reason.NOT_AUTHENTIC, reason { VaultSyncCrypto.openDoc(keys, 5, lastBad) })
    }

    @Test fun truncatedOrExtendedBlobsAreRefused() {
        val blob = VaultSyncCrypto.sealDoc(keys, 5, secretText.toByteArray())
        assertEquals(BadBlob.Reason.NOT_AUTHENTIC, reason { VaultSyncCrypto.openDoc(keys, 5, blob.copyOf(blob.size - 1)) })
        assertEquals(BadBlob.Reason.NOT_AUTHENTIC, reason { VaultSyncCrypto.openDoc(keys, 5, blob + byteArrayOf(0)) })
        assertEquals(BadBlob.Reason.TOO_SHORT, reason { VaultSyncCrypto.openDoc(keys, 5, blob.copyOf(20)) })
        assertEquals(BadBlob.Reason.TOO_SHORT, reason { VaultSyncCrypto.openDoc(keys, 5, ByteArray(0)) })
    }

    @Test fun somethingThatIsNotASyncBlobIsRefused() {
        assertEquals(BadBlob.Reason.NOT_A_SYNC_BLOB, reason { VaultSyncCrypto.openDoc(keys, 1, ByteArray(200) { 'x'.code.toByte() }) })
        assertEquals(-1, VaultSyncCrypto.peekRevision(ByteArray(200)))
    }

    @Test fun theWrongSyncKeyOpensNothing() {
        val blob = VaultSyncCrypto.sealDoc(keys, 5, secretText.toByteArray())
        val otherKey = VaultSyncKeys(keys.groupId.copyOf(), keys.accessSecret.copyOf(), VaultSyncCrypto.randomBytes(32))
        assertEquals(BadBlob.Reason.NOT_AUTHENTIC, reason { VaultSyncCrypto.openDoc(otherKey, 5, blob) })
    }

    @Test fun aBlobWrittenForAnotherGroupOpensNothing_evenWithTheSameKey() {
        val blob = VaultSyncCrypto.sealDoc(keys, 5, secretText.toByteArray())
        val otherGroup = VaultSyncKeys(VaultSyncCrypto.randomBytes(32), keys.accessSecret.copyOf(), keys.syncKey.copyOf())
        assertEquals(BadBlob.Reason.NOT_AUTHENTIC, reason { VaultSyncCrypto.openDoc(otherGroup, 5, blob) })
    }

    @Test fun anOlderRevisionReplayedAsTheNewOneIsRefused() {
        val old = VaultSyncCrypto.sealDoc(keys, 5, secretText.toByteArray())
        // The server answers "this is revision 6" but sends the bytes of revision 5.
        assertEquals(BadBlob.Reason.WRONG_REVISION, reason { VaultSyncCrypto.openDoc(keys, 6, old) })
        // It also rewrites the revision number in the blob's header to 6: the number is authenticated, so it still fails.
        val relabeled = old.copyOf(); java.nio.ByteBuffer.wrap(relabeled, 5, 8).putLong(6)
        assertEquals(6, VaultSyncCrypto.peekRevision(relabeled))
        assertEquals(BadBlob.Reason.NOT_AUTHENTIC, reason { VaultSyncCrypto.openDoc(keys, 6, relabeled) })
        // Served honestly as revision 5 it opens; the caller is the one who knows 5 is older than what it has seen.
        assertEquals(secretText, String(VaultSyncCrypto.openDoc(keys, 5, old)))
    }

    @Test fun aNewerRevisionCannotBePassedOffAsAnOlderOne() {
        val newer = VaultSyncCrypto.sealDoc(keys, 9, secretText.toByteArray())
        assertEquals(BadBlob.Reason.WRONG_REVISION, reason { VaultSyncCrypto.openDoc(keys, 8, newer) })
    }

    // ---- Attachments --------------------------------------------------------------------------------------------------------------

    @Test fun attachmentRoundTrip() {
        val slot = VaultSyncCrypto.attachmentSlot(keys, "3f1c_passport scan.jpg")
        val file = ByteArray(70_000) { (it % 251).toByte() }
        val blob = VaultSyncCrypto.sealAttachment(keys, slot, file)
        assertArrayEquals(file, VaultSyncCrypto.openAttachment(keys, slot, blob))
        assertEquals(VaultSyncCrypto.sealedSize(file.size.toLong()), blob.size.toLong())
    }

    @Test fun anAttachmentOnlyOpensInItsOwnSlot() {
        val slotA = VaultSyncCrypto.attachmentSlot(keys, "a_file.pdf"); val slotB = VaultSyncCrypto.attachmentSlot(keys, "b_file.pdf")
        val blob = VaultSyncCrypto.sealAttachment(keys, slotA, ByteArray(100))
        assertEquals("the server cannot swap two files", BadBlob.Reason.NOT_AUTHENTIC, reason { VaultSyncCrypto.openAttachment(keys, slotB, blob) })
    }

    @Test fun aDocumentIsNotAnAttachmentAndTheOtherWayRound() {
        val slot = VaultSyncCrypto.attachmentSlot(keys, "a_file.pdf")
        assertEquals(BadBlob.Reason.WRONG_KIND, reason { VaultSyncCrypto.openAttachment(keys, slot, VaultSyncCrypto.sealDoc(keys, 0, ByteArray(10))) })
        assertEquals(BadBlob.Reason.WRONG_KIND, reason { VaultSyncCrypto.openDoc(keys, 0, VaultSyncCrypto.sealAttachment(keys, slot, ByteArray(10))) })
    }

    @Test fun attachmentNamesOnTheServerRevealNothing() {
        val id = "9b2e7a10-aaaa-bbbb-cccc-1234567890ab_tax-return-2026.pdf"
        val slot = VaultSyncCrypto.attachmentSlot(keys, id)
        assertTrue(slot.matches(Regex("[0-9a-f]{64}"))); assertFalse(slot.contains("tax"))
        assertEquals("every phone in the group computes the same name", slot, VaultSyncCrypto.attachmentSlot(keys.copy(), id))
        assertNotEquals(slot, VaultSyncCrypto.attachmentSlot(keys, id + "x"))
        assertNotEquals("another group gives another name for the same file", slot, VaultSyncCrypto.attachmentSlot(VaultSyncCrypto.newKeys(), id))
        assertNotEquals("it is not a plain hash of the id", VaultSyncCrypto.sha256Hex(id.toByteArray()), slot)
    }

    @Test fun headerValuesUseBase64UrlWithoutPadding() {
        val text = VaultSyncCrypto.base64Url(keys.groupId)
        assertEquals(43, text.length); assertTrue(text.matches(Regex("[A-Za-z0-9_-]+")))
        assertArrayEquals(keys.groupId, VaultSyncCrypto.base64UrlDecode(text))
    }

    // ---- The pairing code ------------------------------------------------------------------------------------------------------------

    private val fixedPublic = ByteArray(32) { (it * 7 + 3).toByte() }

    @Test fun pairingCodeRoundTrip() {
        val joiner = VaultSyncPairing.newJoiner()
        assertEquals(56, joiner.code.length); assertTrue(joiner.code.all { it in "0123456789ABCDEFGHJKMNPQRSTVWXYZ" })
        assertArrayEquals(joiner.publicKey, VaultSyncPairing.parse(joiner.code).publicKey)
        assertArrayEquals(joiner.publicKey, VaultSyncPairing.parse(joiner.qrText).publicKey)
        assertEquals("VIGIL-VAULT-SYNC:2:" + joiner.code, joiner.qrText)
        assertTrue("fits a QR code's compact upper-case mode", joiner.qrText.all { it in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:" })
    }

    @Test fun theCodeIsShownInFourteenGroupsOfFour() {
        val grouped = VaultSyncPairing.grouped(VaultSyncPairing.encode(fixedPublic))
        assertEquals(14, grouped.split("-").size); assertTrue(grouped.split("-").all { it.length == 4 })
        assertArrayEquals(fixedPublic, VaultSyncPairing.parse(grouped).publicKey)
    }

    @Test fun typingIsForgiving() {
        val code = VaultSyncPairing.encode(fixedPublic)
        assertArrayEquals(fixedPublic, VaultSyncPairing.parse("  " + VaultSyncPairing.grouped(code).lowercase().replace("-", " ") + "\n").publicKey)
        assertArrayEquals("O is read as 0, I and L as 1", fixedPublic, VaultSyncPairing.parse(code.replace('0', 'O').replace('1', 'l')).publicKey)
        assertArrayEquals(fixedPublic, VaultSyncPairing.parse("vigil-vault-sync:2:" + code.lowercase()).publicKey)
    }

    @Test fun aMistypedCharacterIsCaughtByTheCheckValue() {
        val code = VaultSyncPairing.encode(fixedPublic)
        val alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
        var tried = 0; var slippedThrough = 0
        for (i in code.indices) for (c in alphabet) {
            if (c == code[i]) continue
            tried++
            val parsed = VaultSyncPairing.parse(code.substring(0, i) + c + code.substring(i + 1))
            if (parsed.publicKey != null) { slippedThrough++; assertFalse("a slip never yields the right key", parsed.publicKey!!.contentEquals(fixedPublic)) }
            else assertTrue(parsed.error == VaultSyncPairing.CodeError.TYPO || parsed.error == VaultSyncPairing.CodeError.NEWER_VERSION || parsed.error == VaultSyncPairing.CodeError.OLDER_VERSION)
        }
        assertEquals(56 * 31, tried)
        assertTrue("two check bytes let about 1 in 65,536 slips through; here $slippedThrough of $tried", slippedThrough <= 2)
    }

    @Test fun swappingTwoNeighbouringCharactersIsCaught() {
        val code = VaultSyncPairing.encode(fixedPublic)
        var caught = 0; var total = 0
        for (i in 0 until code.length - 1) {
            if (code[i] == code[i + 1]) continue
            total++
            val swapped = StringBuilder(code).apply { setCharAt(i, code[i + 1]); setCharAt(i + 1, code[i]) }.toString()
            if (VaultSyncPairing.parse(swapped).publicKey == null) caught++
        }
        assertEquals(total, caught)
    }

    @Test fun wrongLengthBadCharactersAndEmptyInputAreNamed() {
        val code = VaultSyncPairing.encode(fixedPublic)
        assertEquals(VaultSyncPairing.CodeError.WRONG_LENGTH, VaultSyncPairing.parse(code.dropLast(1)).error)
        assertEquals(VaultSyncPairing.CodeError.WRONG_LENGTH, VaultSyncPairing.parse(code + "0").error)
        assertEquals(VaultSyncPairing.CodeError.BAD_CHARACTER, VaultSyncPairing.parse(code.dropLast(1) + "U").error)
        assertEquals(VaultSyncPairing.CodeError.BAD_CHARACTER, VaultSyncPairing.parse(code.dropLast(1) + "!").error)
        assertEquals(VaultSyncPairing.CodeError.EMPTY, VaultSyncPairing.parse("   ").error)
        assertNull(VaultSyncPairing.parse(code.dropLast(1)).publicKey)
    }

    @Test fun otherQrCodesAreNotMistakenForASyncCode() {
        for (text in listOf("https://example.com/login", "otpauth://totp/Example:sam?secret=JBSWY3DPEHPK3PXP", "WIFI:S:Home;T:WPA;P:secret;;", "sgnl://linkdevice?uuid=x", "VIGIL-VAULT-SYNC:", "VIGIL-VAULT-SYNC:x:ABC"))
            assertEquals(text, VaultSyncPairing.CodeError.NOT_A_SYNC_CODE, VaultSyncPairing.parse(text).error)
    }

    @Test fun aCodeFromANewerVigilSaysSo() {
        assertEquals(VaultSyncPairing.CodeError.NEWER_VERSION, VaultSyncPairing.parse("VIGIL-VAULT-SYNC:3:" + VaultSyncPairing.encode(fixedPublic)).error)
        assertEquals("a phone without the receipt step", VaultSyncPairing.CodeError.OLDER_VERSION, VaultSyncPairing.parse("VIGIL-VAULT-SYNC:1:" + VaultSyncPairing.encode(fixedPublic)).error)
    }

    @Test fun theTicketIdIsAHashNotTheKey() {
        val id = VaultSyncPairing.ticketId(fixedPublic)
        assertTrue(id.matches(Regex("[0-9a-f]{64}"))); assertNotEquals(VaultSyncCrypto.hex(fixedPublic), id); assertNotEquals(VaultSyncCrypto.sha256Hex(fixedPublic), id)
        assertEquals(id, VaultSyncPairing.ticketId(fixedPublic.copyOf()))
    }

    // ---- The ticket ------------------------------------------------------------------------------------------------------------------

    @Test fun aTicketCarriesTheKeysToTheNewPhoneAndBothSeeTheSameCode() {
        val joiner = VaultSyncPairing.newJoiner()
        val offer = VaultSyncPairing.makeOffer(VaultSyncPairing.parse(joiner.qrText).publicKey!!, keys, revision = 41)
        assertEquals(joiner.ticketId, offer.ticketId); assertEquals(VaultSyncPairing.TICKET_BYTES, offer.body.size)
        val opened = VaultSyncPairing.openOffer(joiner, offer.body)
        assertTrue(opened.keys.sameAs(keys)); assertEquals(41, opened.revision)
        assertTrue(VaultSyncPairing.receiptMatches(offer, opened.receipt)); assertFalse(VaultSyncPairing.receiptMatches(offer, opened.receipt.copyOf(31)))
        assertFalse("another ticket for the same code has another receipt", VaultSyncPairing.receiptMatches(offer, VaultSyncPairing.makeOffer(joiner.publicKey, keys).receipt))
        assertEquals(offer.confirmCode, opened.confirmCode); assertTrue(offer.confirmCode.matches(Regex("\\d{6}")))
        assertTrue(VaultSyncPairing.confirmMatches(opened.confirmCode, VaultSyncPairing.spaced(offer.confirmCode)))
    }

    @Test fun theTicketShowsNothingOfTheKeys() {
        val joiner = VaultSyncPairing.newJoiner()
        val body = VaultSyncCrypto.hex(VaultSyncPairing.makeOffer(joiner.publicKey, keys).body)
        for (secret in listOf(keys.groupId, keys.accessSecret, keys.syncKey)) assertFalse(body.contains(VaultSyncCrypto.hex(secret).substring(0, 16)))
    }

    @Test fun aPhotoOfTheQrCodeOpensNothing() {
        val joiner = VaultSyncPairing.newJoiner()
        val offer = VaultSyncPairing.makeOffer(joiner.publicKey, keys)
        // The photographer knows everything that was on the screen (the public key) and gets the ticket, but has another private key.
        val photographer = VaultSyncPairing.Joiner(VaultSyncCrypto.randomBytes(32), joiner.publicKey.copyOf())
        try { VaultSyncPairing.openOffer(photographer, offer.body); fail("opened without the private key") } catch (e: VaultSyncPairing.BadTicket) { }
    }

    @Test fun aTicketForAnotherPhoneDoesNotOpen() {
        val joiner = VaultSyncPairing.newJoiner(); val other = VaultSyncPairing.newJoiner()
        try { VaultSyncPairing.openOffer(other, VaultSyncPairing.makeOffer(joiner.publicKey, keys).body); fail() } catch (e: VaultSyncPairing.BadTicket) { }
    }

    @Test fun aForgedTicketOpensButShowsADifferentCode() {
        // Anyone who saw the QR code can seal a ticket to it, hoping the new phone joins THEIR group and uploads its items.
        val joiner = VaultSyncPairing.newJoiner()
        val honest = VaultSyncPairing.makeOffer(joiner.publicKey, keys)
        val forged = VaultSyncPairing.makeOffer(joiner.publicKey, VaultSyncCrypto.newKeys())
        val opened = VaultSyncPairing.openOffer(joiner, forged.body)
        assertFalse(opened.keys.sameAs(keys))
        // The person types the code their own phone shows. The forged ticket derives another one (equal only 1 time in a million).
        assertFalse(VaultSyncPairing.confirmMatches(opened.confirmCode, honest.confirmCode))
    }

    @Test fun aChangedTicketIsRefused() {
        val joiner = VaultSyncPairing.newJoiner()
        val body = VaultSyncPairing.makeOffer(joiner.publicKey, keys).body
        for (i in body.indices) {
            val bad = body.copyOf(); bad[i] = (bad[i].toInt() xor 0x04).toByte()
            try { VaultSyncPairing.openOffer(joiner, bad); fail("byte $i") } catch (e: VaultSyncPairing.BadTicket) { }
        }
        try { VaultSyncPairing.openOffer(joiner, body.copyOf(body.size - 1)); fail() } catch (e: VaultSyncPairing.BadTicket) { }
        try { VaultSyncPairing.openOffer(joiner, ByteArray(0)); fail() } catch (e: VaultSyncPairing.BadTicket) { }
    }

    @Test fun aPublicKeyThatForcesAKnownSecretIsRefused() {
        try { VaultSyncPairing.makeOffer(ByteArray(32), keys); fail("the all-zero key must be refused") } catch (e: VaultSyncPairing.BadTicket) { }
    }

    @Test fun everyAttemptUsesNewKeys() {
        val a = VaultSyncPairing.newJoiner(); val b = VaultSyncPairing.newJoiner()
        assertFalse(a.publicKey.contentEquals(b.publicKey)); assertNotEquals(a.ticketId, b.ticketId)
        val one = VaultSyncPairing.makeOffer(a.publicKey, keys); val two = VaultSyncPairing.makeOffer(a.publicKey, keys)
        assertFalse("a fresh sender key each time", one.body.copyOfRange(1, 33).contentEquals(two.body.copyOfRange(1, 33)))
    }

    @Test fun aWipedJoinerCanNoLongerOpenItsTicket() {
        val joiner = VaultSyncPairing.newJoiner()
        val body = VaultSyncPairing.makeOffer(joiner.publicKey, keys).body
        joiner.wipe()
        try { VaultSyncPairing.openOffer(joiner, body); fail() } catch (e: VaultSyncPairing.BadTicket) { }
    }

    @Test fun theConfirmationCodeMustMatchExactly() {
        assertTrue(VaultSyncPairing.confirmMatches("042917", "042 917")); assertTrue(VaultSyncPairing.confirmMatches("042917", " 042917 "))
        assertFalse(VaultSyncPairing.confirmMatches("042917", "042918")); assertFalse(VaultSyncPairing.confirmMatches("042917", "42917"))
        assertFalse(VaultSyncPairing.confirmMatches("042917", "")); assertFalse(VaultSyncPairing.confirmMatches("042917", "0429170"))
        assertEquals("042 917", VaultSyncPairing.spaced("042917"))
    }
}
