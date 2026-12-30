package app.vigil.security.knowledge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PackVerifierTest {
    private val key = PackFixtures.newKey()
    private val verifier = PackFixtures.verifier(key)

    private fun refusal(check: PackCheck): Refusal? = (check as? PackCheck.Refused)?.reason
    private fun refusedContent(pack: KnowledgePack, why: String) {
        val bytes = PackFixtures.bytes(pack)
        val result = verifier.checkPack(PackFixtures.manifest(key, pack, bytes), bytes, 0)
        assertEquals(why, Refusal.BAD_CONTENT, refusal(result))
    }

    @Test fun goodPackIsAccepted() {
        val pack = PackFixtures.pack(3)
        val bytes = PackFixtures.bytes(pack)
        val manifest = PackFixtures.manifest(key, pack, bytes)
        assertNull(verifier.checkManifest(manifest, 2))
        val result = verifier.checkPack(manifest, bytes, 2)
        assertTrue(result.toString(), result is PackCheck.Accepted)
        assertEquals(pack, (result as PackCheck.Accepted).pack)
    }

    @Test fun manifestRoundTripsThroughJson() {
        val pack = PackFixtures.pack(3)
        val manifest = PackFixtures.manifest(key, pack)
        assertEquals(manifest, verifier.parseManifest(PackFixtures.manifestJson(manifest)))
        assertEquals("vigil-knowledge-v1|3|${manifest.sha256}|${manifest.size}|${pack.issuedAt}", manifest.signedText())
    }

    @Test fun malformedManifestsAreNotRead() {
        val good = String(PackFixtures.manifestJson(PackFixtures.manifest(key, PackFixtures.pack(3))))
        assertNotNull(verifier.parseManifest(good.toByteArray()))
        assertNotNull("unknown keys are ignored", verifier.parseManifest(good.replaceFirst("{", "{\"note\":\"x\",").toByteArray()))
        assertNull(verifier.parseManifest("not json".toByteArray()))
        assertNull(verifier.parseManifest(ByteArray(0)))
        assertNull("missing signature", verifier.parseManifest("""{"version":3,"issuedAt":5,"sha256":"${"a".repeat(64)}","size":10}""".toByteArray()))
        assertNull("upper-case hex", verifier.parseManifest(good.replace(Regex("\"sha256\":\"([0-9a-f]+)\"")) { "\"sha256\":\"${it.groupValues[1].uppercase()}\"" }.toByteArray()))
        assertNull("version 0", verifier.parseManifest(good.replace("\"version\":3", "\"version\":0").toByteArray()))
        assertNull("too big to be a manifest", verifier.parseManifest((good + " ".repeat(5000)).toByteArray()))
        assertNull("invalid UTF-8", verifier.parseManifest(byteArrayOf(0x7b, 0xC3.toByte(), 0x28, 0x7d)))
    }

    @Test fun signatureFromAnotherKeyIsRefused() {
        val pack = PackFixtures.pack(3)
        val bytes = PackFixtures.bytes(pack)
        val forged = PackFixtures.manifest(PackFixtures.newKey(), pack, bytes)
        assertEquals(Refusal.BAD_SIGNATURE, verifier.checkManifest(forged, 0)?.reason)
        assertEquals(Refusal.BAD_SIGNATURE, refusal(verifier.checkPack(forged, bytes, 0)))
    }

    @Test fun signatureForOtherTextIsRefused() {
        val pack = PackFixtures.pack(3)
        val bytes = PackFixtures.bytes(pack)
        val real = PackFixtures.manifest(key, pack, bytes)
        // Each signed field is changed in turn while the genuine signature is kept: all must fail.
        val bumped = PackFixtures.pack(4)
        val bumpedBytes = PackFixtures.bytes(bumped)
        val changes = listOf(
            real.copy(version = 4) to bumpedBytes,
            real.copy(issuedAt = real.issuedAt + 1) to bytes,
            real.copy(size = real.size + 1) to bytes + 0x20,
            real.copy(sha256 = PackVerifier.sha256Hex(bumpedBytes)) to bumpedBytes,
        )
        for ((m, b) in changes) assertEquals(m.toString(), Refusal.BAD_SIGNATURE, refusal(verifier.checkPack(m, b, 0)))
        // A signature made for another purpose with the same key is useless here because of the text prefix.
        val other = real.copy(signature = PackFixtures.sign(key, "vigil-callerid-v1|${real.version}|${real.sha256}|${real.size}|${real.issuedAt}"))
        assertEquals(Refusal.BAD_SIGNATURE, refusal(verifier.checkPack(other, bytes, 0)))
        assertEquals(Refusal.BAD_SIGNATURE, refusal(verifier.checkPack(real.copy(signature = "00".repeat(64)), bytes, 0)))
        assertEquals(Refusal.BAD_SIGNATURE, refusal(verifier.checkPack(real.copy(signature = ""), bytes, 0)))
    }

    @Test fun missingOrBrokenPublicKeyRefusesEverything() {
        val pack = PackFixtures.pack(3)
        val bytes = PackFixtures.bytes(pack)
        val manifest = PackFixtures.manifest(key, pack, bytes)
        for (bad in listOf("", "zz", PackFixtures.publicHex(key).dropLast(2), PackFixtures.publicHex(key).uppercase())) {
            val v = PackVerifier(bad, 121, PackFixtures.JdkEd25519)
            assertEquals(bad, Refusal.BAD_SIGNATURE, refusal(v.checkPack(manifest, bytes, 0)))
        }
        val throwing = PackVerifier(PackFixtures.publicHex(key), 121) { _, _, _ -> error("library failure") }
        assertEquals(Refusal.BAD_SIGNATURE, refusal(throwing.checkPack(manifest, bytes, 0)))
    }

    @Test fun alteredBytesAreRefused() {
        val pack = PackFixtures.pack(3)
        val bytes = PackFixtures.bytes(pack)
        val manifest = PackFixtures.manifest(key, pack, bytes)
        val altered = bytes.copyOf()
        val at = String(bytes).indexOf("Gift card scam")
        altered[at] = 'g'.code.toByte()
        assertEquals(bytes.size, altered.size)
        assertEquals(Refusal.WRONG_HASH, refusal(verifier.checkPack(manifest, altered, 0)))
    }

    @Test fun wrongSizeIsRefused() {
        val pack = PackFixtures.pack(3)
        val bytes = PackFixtures.bytes(pack)
        val manifest = PackFixtures.manifest(key, pack, bytes)
        assertEquals(Refusal.WRONG_SIZE, refusal(verifier.checkPack(manifest, bytes.copyOf(bytes.size - 1), 0)))
        assertEquals(Refusal.WRONG_SIZE, refusal(verifier.checkPack(manifest, bytes + 0x20, 0)))
        assertEquals(Refusal.WRONG_SIZE, refusal(verifier.checkPack(manifest, ByteArray(0), 0)))
    }

    @Test fun olderOrSameVersionIsRefused() {
        val pack = PackFixtures.pack(3)
        val bytes = PackFixtures.bytes(pack)
        val manifest = PackFixtures.manifest(key, pack, bytes)
        assertEquals(Refusal.NOT_NEWER, verifier.checkManifest(manifest, 3)?.reason)
        assertEquals(Refusal.NOT_NEWER, refusal(verifier.checkPack(manifest, bytes, 3)))
        assertEquals(Refusal.NOT_NEWER, refusal(verifier.checkPack(manifest, bytes, 9)))
        assertTrue(verifier.checkPack(manifest, bytes, 2) is PackCheck.Accepted)
    }

    @Test fun packNeedingNewerAppIsRefused() {
        val pack = PackFixtures.pack(3)
        val bytes = PackFixtures.bytes(pack)
        assertEquals(Refusal.NEEDS_NEWER_APP, refusal(verifier.checkPack(PackFixtures.manifest(key, pack, bytes, minApp = 122), bytes, 0)))
        assertTrue(verifier.checkPack(PackFixtures.manifest(key, pack, bytes, minApp = 121), bytes, 0) is PackCheck.Accepted)
    }

    @Test fun oversizePackIsRefused() {
        val pack = PackFixtures.pack(3)
        val bytes = PackFixtures.bytes(pack)
        val unsigned = PackManifest(3, pack.issuedAt, PackVerifier.sha256Hex(bytes), PackLimits.MAX_BYTES + 1, 0, "")
        val tooBig = unsigned.copy(signature = PackFixtures.sign(key, unsigned.signedText()))
        assertEquals("refused from the manifest alone, before any download", Refusal.TOO_LARGE, verifier.checkManifest(tooBig, 0)?.reason)
        val padded = bytes + ByteArray((PackLimits.MAX_BYTES + 1 - bytes.size).toInt()) { 0x20 }
        val honest = PackFixtures.manifest(key, pack, padded)
        assertEquals(Refusal.TOO_LARGE, refusal(verifier.checkPack(honest, padded, 0)))
    }

    @Test fun tooManyItemsAreRefused() {
        refusedContent(PackFixtures.pack(3, playbooks = List(PackLimits.MAX_PLAYBOOKS + 1) { PackFixtures.playbook("p$it") }), "playbooks")
        refusedContent(PackFixtures.pack(3, patterns = List(PackLimits.MAX_PATTERNS + 1) { PackFixtures.pattern("x$it") }), "patterns")
    }

    @Test fun packAtTheLimitsIsAccepted() {
        val group = List(PackLimits.MAX_PHRASES_PER_GROUP) { "phrase number $it" }
        val full = PackFixtures.pattern("full").copy(all = List(PackLimits.MAX_GROUPS) { group }, none = group,
            label = "x".repeat(PackRules.MAX_LABEL))
        val longest = PackFixtures.pattern("long").copy(all = listOf(listOf("a".repeat(PackLimits.MAX_PHRASE_CHARS))))
        val pack = PackFixtures.pack(3, patterns = listOf(full, longest),
            playbooks = listOf(PackFixtures.playbook("a").copy(summary = "s".repeat(PackRules.MAX_SUMMARY), regions = listOf("US", "gh", "*"))))
        val bytes = PackFixtures.bytes(pack)
        val result = verifier.checkPack(PackFixtures.manifest(key, pack, bytes), bytes, 0)
        assertTrue(result.toString(), result is PackCheck.Accepted)
    }

    @Test fun badFieldsAreRefused() {
        val book = PackFixtures.playbook("gift-card")
        val pat = PackFixtures.pattern("parcel-fee")
        fun withBook(b: Playbook) = PackFixtures.pack(3, playbooks = listOf(b))
        fun withPattern(p: PackPattern) = PackFixtures.pack(3, patterns = listOf(p))
        fun withIndicator(i: PackIndicator) = PackFixtures.pack(3, indicators = listOf(i))

        refusedContent(PackFixtures.pack(3).copy(format = 2), "unknown format")
        refusedContent(PackFixtures.pack(3, playbooks = listOf(book, book)), "duplicate playbook id")
        refusedContent(PackFixtures.pack(3, patterns = listOf(pat, pat)), "duplicate pattern id")
        refusedContent(withBook(book.copy(id = "Gift Card")), "playbook id with capitals and space")
        refusedContent(withBook(book.copy(id = "")), "empty id")
        refusedContent(withBook(book.copy(title = " ")), "blank title")
        refusedContent(withBook(book.copy(title = "t".repeat(PackRules.MAX_TITLE + 1))), "long title")
        refusedContent(withBook(book.copy(title = "Gift card\u0007scam")), "control character")
        refusedContent(withBook(book.copy(summary = "s".repeat(PackRules.MAX_SUMMARY + 1))), "long summary")
        refusedContent(withBook(book.copy(category = "Scam Types")), "category format")
        refusedContent(withBook(book.copy(regions = emptyList())), "no regions")
        refusedContent(withBook(book.copy(regions = listOf("USA"))), "three-letter region")
        refusedContent(withBook(book.copy(signs = List(PackRules.MAX_LINES + 1) { "sign" })), "too many signs")
        refusedContent(withBook(book.copy(steps = listOf(""))), "empty step")
        refusedContent(withBook(book.copy(steps = listOf("s".repeat(PackRules.MAX_LINE + 1)))), "long step")
        refusedContent(withBook(book.copy(report = listOf(PackLink("FTC", "http://reportfraud.ftc.gov")))), "plain http link")
        refusedContent(withBook(book.copy(report = listOf(PackLink("FTC", "javascript:alert(1)")))), "script link")
        refusedContent(withBook(book.copy(report = listOf(PackLink("", "https://reportfraud.ftc.gov")))), "link without label")
        refusedContent(withBook(book.copy(sources = listOf(PackLink("FTC", "https://ftc.gov/a b")))), "space in link")
        refusedContent(withBook(book.copy(report = listOf(PackLink("FTC \u202Evog.ctf", "https://reportfraud.ftc.gov")))), "direction override in label")
        refusedContent(withBook(book.copy(keywords = listOf("k".repeat(PackLimits.MAX_PHRASE_CHARS + 1)))), "long keyword")
        refusedContent(withBook(book.copy(updated = -1)), "negative date")

        refusedContent(withPattern(pat.copy(severity = "safe")), "a pack cannot say safe")
        refusedContent(withPattern(pat.copy(severity = "ALERT")), "severity case")
        refusedContent(withPattern(pat.copy(all = emptyList())), "no groups")
        refusedContent(withPattern(pat.copy(all = List(PackLimits.MAX_GROUPS + 1) { listOf("word $it") })), "too many groups")
        refusedContent(withPattern(pat.copy(all = listOf(emptyList()))), "empty group")
        refusedContent(withPattern(pat.copy(all = listOf(List(PackLimits.MAX_PHRASES_PER_GROUP + 1) { "phrase $it" }))), "too many phrases")
        refusedContent(withPattern(pat.copy(all = listOf(listOf("a".repeat(PackLimits.MAX_PHRASE_CHARS + 1))))), "long phrase")
        refusedContent(withPattern(pat.copy(all = listOf(listOf(" ")))), "blank phrase")
        refusedContent(withPattern(pat.copy(all = listOf(listOf("!!")))), "phrase with nothing to match")
        refusedContent(withPattern(pat.copy(all = listOf(listOf("\u200B\u200B\u200Bx")))), "phrase that normalizes to one character")
        refusedContent(withPattern(pat.copy(none = List(PackRules.MAX_NONE_PHRASES + 1) { "phrase $it" })), "too many none-phrases")
        refusedContent(withPattern(pat.copy(none = listOf(""))), "empty none-phrase")
        refusedContent(withPattern(pat.copy(id = "a b")), "pattern id")

        refusedContent(withIndicator(PackIndicator("ip", "203.0.113.9")), "unknown type")
        refusedContent(withIndicator(PackIndicator("allow", "example.com")), "a pack cannot allow-list")
        refusedContent(withIndicator(PackIndicator("domain", "Example.com")), "domain not lowercase")
        refusedContent(withIndicator(PackIndicator("domain", "www.example.com")), "domain with www")
        refusedContent(withIndicator(PackIndicator("domain", "example")), "domain without a dot")
        refusedContent(withIndicator(PackIndicator("domain", "example.com/path")), "domain with a path")
        refusedContent(withIndicator(PackIndicator("url", "https://example.com/pay?id=1")), "url with query")
        refusedContent(withIndicator(PackIndicator("url", "https://example.com/pay#x")), "url with fragment")
        refusedContent(withIndicator(PackIndicator("url", "HTTPS://example.com/pay")), "url scheme not lowercase")
        refusedContent(withIndicator(PackIndicator("url", "ftp://example.com/pay")), "url scheme")
        refusedContent(withIndicator(PackIndicator("sha256", "A".repeat(64))), "hash not lowercase")
        refusedContent(withIndicator(PackIndicator("sha256", "a".repeat(63))), "short hash")
        refusedContent(withIndicator(PackIndicator("phone", "15550100")), "phone without plus")
        refusedContent(withIndicator(PackIndicator("phone", "+1 555 0100")), "phone with spaces")
        refusedContent(withIndicator(PackIndicator("domain", "example.com", confidence = 101)), "confidence over 100")
        refusedContent(withIndicator(PackIndicator("domain", "example.com", confidence = -1)), "negative confidence")
        refusedContent(withIndicator(PackIndicator("domain", "example.com", expires = -5)), "negative expiry")
        refusedContent(withIndicator(PackIndicator("domain", "example.com", why = "w".repeat(PackRules.MAX_WHY + 1))), "long reason")
    }

    @Test fun goodIndicatorFormsAreAccepted() {
        val pack = PackFixtures.pack(3, indicators = listOf(
            PackIndicator("domain", "login.pay-pa1.example.co.uk", 90),
            PackIndicator("domain", "xn--80ak6aa92e.com", 70),
            PackIndicator("url", "https://sites.example.com/view/claim-prize", 85),
            PackIndicator("url", "http://203.0.113.9:8080/a", 60),
            PackIndicator("sha256", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", 100),
            PackIndicator("phone", "+233241234567", 75, expires = 1_800_000_000_000),
        ))
        val bytes = PackFixtures.bytes(pack)
        assertTrue(verifier.checkPack(PackFixtures.manifest(key, pack, bytes), bytes, 0) is PackCheck.Accepted)
    }

    @Test fun packAndManifestMustAgreeOnVersion() {
        val pack = PackFixtures.pack(3)
        val bytes = PackFixtures.bytes(pack)
        val unsigned = PackManifest(4, pack.issuedAt, PackVerifier.sha256Hex(bytes), bytes.size.toLong(), 0, "")
        val manifest = unsigned.copy(signature = PackFixtures.sign(key, unsigned.signedText()))
        assertEquals(Refusal.BAD_CONTENT, refusal(verifier.checkPack(manifest, bytes, 0)))
    }

    @Test fun unreadablePackIsRefused() {
        val garbage = "{\"format\":1,\"version\":3,".toByteArray()
        val unsigned = PackManifest(3, 5, PackVerifier.sha256Hex(garbage), garbage.size.toLong(), 0, "")
        val manifest = unsigned.copy(signature = PackFixtures.sign(key, unsigned.signedText()))
        assertEquals(Refusal.UNREADABLE, refusal(verifier.checkPack(manifest, garbage, 0)))
    }

    @Test fun extraFieldsCannotAddPowers() {
        // Fields this app does not know are dropped: a pack has no way to carry an allow-list, a switch or code.
        val pack = PackFixtures.pack(3)
        val text = String(PackFixtures.bytes(pack))
            .replaceFirst("{", "{\"safeDomains\":[\"evil.example\"],\"disable\":[\"sms_screening\"],\"script\":\"x\",")
        val bytes = text.toByteArray()
        val manifest = PackFixtures.manifest(key, pack, bytes)
        val result = verifier.checkPack(manifest, bytes, 0)
        assertEquals(pack, (result as PackCheck.Accepted).pack)
    }

    @Test fun storedPackIsCheckedAgainAtLoad() {
        val pack = PackFixtures.pack(7)
        val bytes = PackFixtures.bytes(pack)
        val manifest = PackFixtures.manifest(key, pack, bytes)
        assertTrue(verifier.recheckStored(manifest, bytes) is PackCheck.Accepted)
        val damaged = bytes.copyOf().also { it[it.size / 2] = (it[it.size / 2] + 1).toByte() }
        assertEquals(Refusal.WRONG_HASH, refusal(verifier.recheckStored(manifest, damaged)))
        assertEquals(Refusal.BAD_SIGNATURE, refusal(verifier.recheckStored(manifest.copy(version = 8), bytes)))
    }

    @Test fun seedMustBeVersionZeroAndValid() {
        val seed = PackFixtures.pack(0, issuedAt = 1_765_000_000_000, indicators = emptyList())
        val ok = PackVerifier.checkSeed(PackFixtures.bytes(seed))
        assertEquals(seed, (ok as PackCheck.Accepted).pack)
        assertEquals(Refusal.BAD_CONTENT, refusal(PackVerifier.checkSeed(PackFixtures.bytes(seed.copy(version = 1)))))
        assertEquals(Refusal.BAD_CONTENT, refusal(PackVerifier.checkSeed(PackFixtures.bytes(seed.copy(patterns = listOf(PackFixtures.pattern("x", severity = "safe")))))))
        assertEquals(Refusal.UNREADABLE, refusal(PackVerifier.checkSeed("[]".toByteArray())))
    }

    @Test fun theServersSamplePackPassesThePhonesRules() {
        // The server builder writes a small pack made by the real publishing code. It is not in every checkout; when it
        // is, the phone must accept its content exactly as the server emits it.
        val sample = listOf("../server/test/fixtures/sample-pack.json", "server/test/fixtures/sample-pack.json").map { java.io.File(it) }.firstOrNull { it.isFile }
        org.junit.Assume.assumeTrue("server/test/fixtures/sample-pack.json is not in this checkout", sample != null)
        val pack = PackVerifier.decode(sample!!.readBytes())
        assertNotNull("the sample pack is not readable JSON in format 1", pack)
        assertNull(PackRules.problem(pack!!))
        assertEquals("every pattern compiles", 0, PackPatterns.compile(pack.patterns).skipped)
    }

    @Test fun theServersLargestPackPassesThePhonesRules() {
        // The largest pack the server's rules accept: every size at the server's limit, awkward but legal text. The server
        // test "the phone and the server agree" keeps this file at those limits. If the phone refused it, a pack the
        // owner published could be refused by every phone.
        val stress = listOf("../server/test/fixtures/stress-pack.json", "server/test/fixtures/stress-pack.json").map { java.io.File(it) }.firstOrNull { it.isFile }
        org.junit.Assume.assumeTrue("server/test/fixtures/stress-pack.json is not in this checkout", stress != null)
        val pack = PackVerifier.decode(stress!!.readBytes())
        assertNotNull("the server's largest pack is not readable JSON in format 1", pack)
        assertNull(PackRules.problem(pack!!))
        assertEquals("every pattern compiles", 0, PackPatterns.compile(pack.patterns).skipped)
        assertTrue(pack.playbooks.any { it.signs.size == 40 && it.summary.length == 4_000 })
    }

    @Test fun everyRefusalHasPlainWords() {
        for (r in Refusal.entries) {
            assertTrue(r.name, r.plain.length > 20 && r.plain.endsWith("."))
            assertTrue(r.name, listOf("sha", "ed25519", "manifest", "json", "hash").none { it in r.plain.lowercase() })
        }
    }
}
