package app.vigil.security.knowledge

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class PackStoreTest {
    private val key = PackFixtures.newKey()
    private val verifier = PackFixtures.verifier(key)
    private val dir: File = Files.createTempDirectory("vigil-knowledge").toFile()
    private val seed = PackFixtures.pack(0, playbooks = listOf(PackFixtures.playbook("gift-card", "Gift card scam (built in)"), PackFixtures.playbook("seed-only", "Romance scam")),
        patterns = emptyList(), indicators = emptyList())
    private fun store(seedBytes: ByteArray? = PackFixtures.bytes(seed)) = PackStore(dir, verifier) { seedBytes }

    @After fun cleanUp() { dir.deleteRecursively() }

    private fun install(store: PackStore, pack: KnowledgePack): PackCheck {
        val bytes = PackFixtures.bytes(pack)
        return store.install(PackFixtures.manifest(key, pack, bytes), bytes)
    }

    @Test fun withNothingDownloadedTheSeedIsInUse() {
        val active = store().load()
        assertEquals(0, active.version)
        assertEquals(PackSource.SEED, active.source)
        assertEquals(listOf("gift-card", "seed-only"), active.pack.playbooks.map { it.id })
        assertNull(active.note)
        assertEquals("", active.sha256)
        assertEquals(2, active.search.size)
    }

    @Test fun aVerifiedDownloadIsLaidOverTheSeed() {
        val s = store()
        val v3 = PackFixtures.pack(3, playbooks = listOf(PackFixtures.playbook("gift-card", "Gift card scam (updated)"), PackFixtures.playbook("toll", "Unpaid toll text")))
        assertTrue(install(s, v3) is PackCheck.Accepted)
        val active = s.active()
        assertEquals(3, active.version)
        assertEquals(PackSource.DOWNLOADED, active.source)
        assertEquals(v3.issuedAt, active.issuedAt)
        assertEquals("the download replaces the seed's playbook with the same id and keeps the seed's others",
            listOf("Gift card scam (updated)", "Unpaid toll text", "Romance scam"), active.pack.playbooks.map { it.title })
        assertEquals(1, active.patterns.size)
        assertEquals(2, active.pack.indicators.size)
        assertEquals(64, active.sha256.length)
    }

    @Test fun theInstalledPackSurvivesARestart() {
        install(store(), PackFixtures.pack(3))
        val reopened = store().load()
        assertEquals(3, reopened.version)
        assertEquals(PackSource.DOWNLOADED, reopened.source)
        assertNull(reopened.note)
    }

    @Test fun refusedPacksChangeNothing() {
        val s = store()
        assertTrue(install(s, PackFixtures.pack(5)) is PackCheck.Accepted)
        val before = File(dir, PackStore.CURRENT).readBytes()
        // an older version, the same version, a forged signature and bad content
        assertEquals(Refusal.NOT_NEWER, (install(s, PackFixtures.pack(4)) as PackCheck.Refused).reason)
        assertEquals(Refusal.NOT_NEWER, (install(s, PackFixtures.pack(5)) as PackCheck.Refused).reason)
        val forged = PackFixtures.pack(6)
        val forgedBytes = PackFixtures.bytes(forged)
        assertEquals(Refusal.BAD_SIGNATURE, (s.install(PackFixtures.manifest(PackFixtures.newKey(), forged, forgedBytes), forgedBytes) as PackCheck.Refused).reason)
        assertEquals(Refusal.BAD_CONTENT, (install(s, PackFixtures.pack(7, patterns = listOf(PackFixtures.pattern("x", severity = "safe")))) as PackCheck.Refused).reason)
        assertEquals(5, s.active().version)
        assertTrue(before.contentEquals(File(dir, PackStore.CURRENT).readBytes()))
        assertFalse(File(dir, PackStore.CURRENT + ".tmp").exists())
    }

    @Test fun aDamagedFileFallsBackToThePreviousPack() {
        val s = store()
        install(s, PackFixtures.pack(3, playbooks = listOf(PackFixtures.playbook("v3", "Version three"))))
        install(s, PackFixtures.pack(4, playbooks = listOf(PackFixtures.playbook("v4", "Version four"))))
        assertTrue(File(dir, PackStore.PREVIOUS).exists())
        val file = File(dir, PackStore.CURRENT)
        val bytes = file.readBytes()
        bytes[bytes.size - 20] = (bytes[bytes.size - 20] + 1).toByte()
        file.writeBytes(bytes)
        val active = store().load()
        assertEquals(3, active.version)
        assertEquals(PackSource.PREVIOUS, active.source)
        assertTrue(active.pack.playbooks.any { it.id == "v3" })
        assertTrue(active.pack.playbooks.none { it.id == "v4" })
        assertNotNull(active.note)
        assertTrue(active.note!!.contains("went back"))
    }

    @Test fun withBothFilesDamagedTheSeedIsUsed() {
        val s = store()
        install(s, PackFixtures.pack(3))
        install(s, PackFixtures.pack(4))
        File(dir, PackStore.CURRENT).writeText("not a pack")
        File(dir, PackStore.PREVIOUS).writeBytes(ByteArray(64) { 7 })
        val active = store().load()
        assertEquals(0, active.version)
        assertEquals(PackSource.SEED, active.source)
        assertEquals(listOf("gift-card", "seed-only"), active.pack.playbooks.map { it.id })
        assertTrue(active.note!!.contains("built-in"))
    }

    @Test fun aSwappedManifestOrTruncatedFileIsNotTrusted() {
        val s = store()
        install(s, PackFixtures.pack(3))
        val file = File(dir, PackStore.CURRENT)
        val text = String(file.readBytes())
        // the manifest line of a higher version in front of the old bytes
        val other = PackFixtures.pack(9)
        val otherManifest = String(PackFixtures.manifestJson(PackFixtures.manifest(key, other)))
        file.writeText(otherManifest + "\n" + text.substringAfter('\n'))
        assertEquals(0, store().load().version)
        file.writeText(text.take(text.length / 2))
        assertEquals(0, store().load().version)
        file.writeText(text.substringAfter('\n'))
        assertEquals("no manifest line", 0, store().load().version)
        file.writeBytes(ByteArray(0))
        assertEquals(0, store().load().version)
    }

    @Test fun afterADamagedFileTheNextUpdateRepairsTheStore() {
        val s = store()
        install(s, PackFixtures.pack(3))
        File(dir, PackStore.CURRENT).writeText("garbage")
        val reopened = store()
        assertEquals(0, reopened.load().version)
        assertTrue(install(reopened, PackFixtures.pack(3)) is PackCheck.Accepted)
        assertEquals(3, store().load().version)
        assertNull(store().load().note)
    }

    @Test fun aPackSignedWithAnotherKeyOnDiskIsIgnored() {
        install(store(), PackFixtures.pack(3))
        val otherVerifier = PackFixtures.verifier(PackFixtures.newKey())
        val active = PackStore(dir, otherVerifier) { PackFixtures.bytes(seed) }.load()
        assertEquals(0, active.version)
        assertEquals(PackSource.SEED, active.source)
    }

    @Test fun aMissingOrBrokenSeedNeverCrashes() {
        val none = store(seedBytes = null).load()
        assertTrue(none.pack.playbooks.isEmpty())
        assertNotNull(none.note)
        assertTrue(store(seedBytes = "{bad".toByteArray()).load().pack.playbooks.isEmpty())
        assertTrue(PackStore(dir, verifier) { error("assets unavailable") }.load().pack.playbooks.isEmpty())
        // a download still works without a seed
        val s = store(seedBytes = null)
        assertTrue(install(s, PackFixtures.pack(2)) is PackCheck.Accepted)
        assertEquals(listOf("gift-card"), s.active().pack.playbooks.map { it.id })
    }

    @Test fun overlayKeepsWithinTheLimits() {
        val big = PackFixtures.pack(2, playbooks = List(PackLimits.MAX_PLAYBOOKS) { PackFixtures.playbook("p$it") }, patterns = emptyList(), indicators = emptyList())
        val merged = PackMerge.overlay(seed, big)
        assertEquals(PackLimits.MAX_PLAYBOOKS, merged.playbooks.size)
        assertEquals("the download has priority", "p0", merged.playbooks.first().id)
        assertEquals(seed, PackMerge.overlay(seed, null))
        assertEquals(big, PackMerge.overlay(null, big))
        assertTrue(PackMerge.overlay(null, null).playbooks.isEmpty())
        val withPatterns = PackMerge.overlay(seed.copy(patterns = listOf(PackFixtures.pattern("a"), PackFixtures.pattern("b", quiet = true)),
            indicators = listOf(PackIndicator("domain", "a.example", 50), PackIndicator("domain", "b.example", 50))),
            PackFixtures.pack(2, patterns = listOf(PackFixtures.pattern("b")), indicators = listOf(PackIndicator("domain", "b.example", 90))))
        assertEquals(listOf("b", "a"), withPatterns.patterns.map { it.id })
        assertFalse("the download's version of a pattern wins", withPatterns.patterns.first().quiet)
        assertEquals(listOf(90, 50), withPatterns.indicators.map { it.confidence })
    }

    private fun damage(vararg names: String) { for (n in names) File(dir, n).writeText("not a pack") }

    @Test fun afterDamageAnOlderSignedPackIsStillRefused() {
        val s = store()
        install(s, PackFixtures.pack(3)); install(s, PackFixtures.pack(5))
        damage(PackStore.CURRENT)
        val back = store()
        assertEquals("fell back to the previous pack", 3, back.load().version)
        assertEquals(Refusal.NOT_NEWER, (install(back, PackFixtures.pack(4)) as PackCheck.Refused).reason)
        damage(PackStore.CURRENT, PackStore.PREVIOUS)
        val bare = store()
        assertEquals(0, bare.load().version)
        for (old in 1..4) assertEquals("v$old", Refusal.NOT_NEWER, (install(bare, PackFixtures.pack(old)) as PackCheck.Refused).reason)
        assertEquals("a refusal changes nothing", 0, bare.active().version)
        // A different pack that also calls itself version 5 is not the one this phone had.
        assertEquals(Refusal.NOT_NEWER, (install(bare, PackFixtures.pack(5, playbooks = listOf(PackFixtures.playbook("other")))) as PackCheck.Refused).reason)
        assertTrue("the same version 5 repairs the store", install(bare, PackFixtures.pack(5)) is PackCheck.Accepted)
        assertTrue(install(bare, PackFixtures.pack(6)) is PackCheck.Accepted)
        assertEquals(6, store().load().version)
    }

    @Test fun aDamagedOrForgedMarkNeitherBlocksUpdatesNorForgetsWhatThePacksStillProve() {
        val s = store()
        install(s, PackFixtures.pack(5))
        val forged = PackFixtures.manifest(PackFixtures.newKey(), PackFixtures.pack(999_999))
        File(dir, PackStore.MARK).writeBytes(PackFixtures.manifestJson(forged))
        assertTrue("an unsigned mark is ignored", install(s, PackFixtures.pack(6)) is PackCheck.Accepted)
        // No mark at all, and the pack's bytes damaged behind a manifest line that is still whole and signed.
        File(dir, PackStore.MARK).delete()
        File(dir, PackStore.PREVIOUS).delete()
        val file = File(dir, PackStore.CURRENT)
        file.writeBytes(file.readBytes().let { it.copyOf(it.size - 5) })
        val back = store()
        assertEquals(0, back.load().version)
        assertEquals(Refusal.NOT_NEWER, (install(back, PackFixtures.pack(5, issuedAt = 1)) as PackCheck.Refused).reason)
        assertTrue(install(back, PackFixtures.pack(6)) is PackCheck.Accepted)
    }
}
