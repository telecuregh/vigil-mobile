package app.vigil.security.knowledge

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.IOException
import java.nio.file.Files

class PackSyncTest {
    private val key = PackFixtures.newKey()
    private val verifier = PackFixtures.verifier(key)
    private val dir: File = Files.createTempDirectory("vigil-sync").toFile()
    private val store = PackStore(dir, verifier) { PackFixtures.bytes(PackFixtures.pack(0, patterns = emptyList(), indicators = emptyList())) }

    @After fun cleanUp() { dir.deleteRecursively() }

    /** A stand-in for Vigil's server that records what the phone asked for. */
    private class Server(var manifest: () -> Reply, var pack: (Int, String, Long) -> Reply = { _, _, _ -> Reply(500) }) : PackTransport {
        var manifestCalls = 0
        var packCalls = 0
        var lastEtag = "none"
        override fun manifest(): Reply { manifestCalls++; return manifest.invoke() }
        override fun pack(version: Int, etag: String, maxBytes: Long): Reply { packCalls++; lastEtag = etag; return pack.invoke(version, etag, maxBytes) }
    }

    private fun serving(pack: KnowledgePack, signedBy: java.security.KeyPair = key, bytes: ByteArray = PackFixtures.bytes(pack)): Server {
        val manifest = PackFixtures.manifest(signedBy, pack, PackFixtures.bytes(pack))
        return Server({ Reply(200, PackFixtures.manifestJson(manifest)) }, { v, etag, _ -> if (etag == manifest.sha256) Reply(304) else if (v == pack.version) Reply(200, bytes) else Reply(404) })
    }

    @Test fun downloadsVerifiesAndInstallsANewerPack() {
        val server = serving(PackFixtures.pack(4))
        val result = PackSync.run(store, verifier, server)
        assertEquals(SyncOutcome.UPDATED, result.outcome)
        assertEquals(4, result.version)
        assertTrue(result.ok)
        assertEquals(4, store.active().version)
        assertEquals("", server.lastEtag)
        assertEquals("Updated to version 4.", result.plain)
    }

    @Test fun doesNotDownloadWhatItAlreadyHas() {
        val server = serving(PackFixtures.pack(4))
        PackSync.run(store, verifier, server)
        val again = PackSync.run(store, verifier, server)
        assertEquals(SyncOutcome.UP_TO_DATE, again.outcome)
        assertEquals("one download only", 1, server.packCalls)
        assertEquals(2, server.manifestCalls)
        assertTrue(again.ok)
    }

    @Test fun nothingPublishedYetKeepsTheSeed() {
        val result = PackSync.run(store, verifier, Server({ Reply(404) }))
        assertEquals(SyncOutcome.NOTHING_PUBLISHED, result.outcome)
        assertTrue(result.ok)
        assertFalse(result.retry)
        assertEquals(0, store.active().version)
        assertTrue(result.plain.contains("built-in"))
    }

    @Test fun planAndServerProblemsAreReportedInPlainWords() {
        for (code in listOf(401, 402, 403)) assertEquals(SyncOutcome.NOT_IN_PLAN, PackSync.run(store, verifier, Server({ Reply(code) })).outcome)
        val error = PackSync.run(store, verifier, Server({ Reply(503) }))
        assertEquals(SyncOutcome.SERVER_ERROR, error.outcome)
        assertTrue(error.retry)
        assertTrue(error.plain.contains("503"))
        val offline = PackSync.run(store, verifier, Server({ throw IOException("no route") }))
        assertEquals(SyncOutcome.OFFLINE, offline.outcome)
        assertTrue(offline.retry)
        assertFalse(offline.ok)
        assertEquals(0, store.active().version)
    }

    @Test fun aFailedPackDownloadKeepsTheCurrentKnowledge() {
        PackSync.run(store, verifier, serving(PackFixtures.pack(2)))
        val manifest = PackFixtures.manifest(key, PackFixtures.pack(3))
        val json = PackFixtures.manifestJson(manifest)
        assertEquals(SyncOutcome.OFFLINE, PackSync.run(store, verifier, Server({ Reply(200, json) }, { _, _, _ -> throw IOException("reset") })).outcome)
        assertEquals(SyncOutcome.SERVER_ERROR, PackSync.run(store, verifier, Server({ Reply(200, json) }, { _, _, _ -> Reply(500) })).outcome)
        assertEquals(SyncOutcome.NOT_IN_PLAN, PackSync.run(store, verifier, Server({ Reply(200, json) }, { _, _, _ -> Reply(402) })).outcome)
        assertEquals(2, store.active().version)
    }

    @Test fun aForgedManifestIsRefusedBeforeAnyDownload() {
        val server = serving(PackFixtures.pack(4), signedBy = PackFixtures.newKey())
        val result = PackSync.run(store, verifier, server)
        assertEquals(SyncOutcome.REFUSED, result.outcome)
        assertEquals(Refusal.BAD_SIGNATURE, result.refusal)
        assertEquals(0, server.packCalls)
        assertEquals(0, store.active().version)
        assertFalse(result.ok)
        assertFalse(result.retry)
    }

    @Test fun tamperedBytesAreRefused() {
        val pack = PackFixtures.pack(4)
        val bytes = PackFixtures.bytes(pack)
        val altered = bytes.copyOf().also { it[it.size / 3] = (it[it.size / 3] + 1).toByte() }
        val result = PackSync.run(store, verifier, serving(pack, bytes = altered))
        assertEquals(Refusal.WRONG_HASH, result.refusal)
        assertEquals(Refusal.WRONG_SIZE, PackSync.run(store, verifier, serving(pack, bytes = bytes.copyOf(bytes.size - 3))).refusal)
        assertEquals(0, store.active().version)
        assertTrue(result.plain.endsWith("The knowledge already on the phone keeps working."))
    }

    @Test fun anOlderPackFromTheServerIsRefused() {
        PackSync.run(store, verifier, serving(PackFixtures.pack(5)))
        val result = PackSync.run(store, verifier, serving(PackFixtures.pack(4)))
        assertEquals(SyncOutcome.REFUSED, result.outcome)
        assertEquals(Refusal.NOT_NEWER, result.refusal)
        assertEquals(5, store.active().version)
    }

    @Test fun aReplayedOldPackIsRefusedBeforeItIsDownloadedEvenAfterDamage() {
        PackSync.run(store, verifier, serving(PackFixtures.pack(5)))
        File(dir, PackStore.CURRENT).writeText("damaged")
        store.load()
        assertEquals(0, store.active().version)
        val replay = serving(PackFixtures.pack(4))
        assertEquals(Refusal.NOT_NEWER, PackSync.run(store, verifier, replay).refusal)
        assertEquals(0, replay.packCalls)
        assertEquals(SyncOutcome.UPDATED, PackSync.run(store, verifier, serving(PackFixtures.pack(5))).outcome)
    }

    @Test fun anUnreadableManifestOrTooNewPackIsRefused() {
        assertEquals(Refusal.UNREADABLE, PackSync.run(store, verifier, Server({ Reply(200, "<html>maintenance</html>".toByteArray()) })).refusal)
        val pack = PackFixtures.pack(4)
        val manifest = PackFixtures.manifest(key, pack, minApp = 999)
        val server = Server({ Reply(200, PackFixtures.manifestJson(manifest)) })
        val result = PackSync.run(store, verifier, server)
        assertEquals(Refusal.NEEDS_NEWER_APP, result.refusal)
        assertEquals(0, server.packCalls)
    }

    @Test fun theInstalledPacksHashIsSentAsTheEtag() {
        PackSync.run(store, verifier, serving(PackFixtures.pack(2)))
        val sha = store.active().sha256
        val next = serving(PackFixtures.pack(3))
        PackSync.run(store, verifier, next)
        assertEquals(sha, next.lastEtag)
        assertEquals(3, store.active().version)
    }

    @Test fun countsHoldOnlyIdsAndNumbers() {
        val counts = PatternCounts()
        counts.matched(listOf("toll-text", "gift.card_2"))
        counts.matched(listOf("toll-text"))
        counts.notScam(listOf("toll-text"))
        counts.matched(listOf("Not An Id", "", "a".repeat(200), "x\ny 1 1"))
        val snap = counts.snapshot()
        assertEquals(setOf("toll-text", "gift.card_2"), snap.keys)
        assertEquals(listOf(2, 1), snap.getValue("toll-text").toList())
        val body = PatternCounts.body(PatternCounts.batch(snap))
        assertEquals("""{"patterns":[{"id":"gift.card_2","matches":1,"notScam":0},{"id":"toll-text","matches":2,"notScam":1}]}""", body)
    }

    @Test fun countsSurviveSavingAndSubtractWhatWasSent() {
        val counts = PatternCounts()
        repeat(3) { counts.matched(listOf("a")) }
        counts.notScam(listOf("b"))
        val restored = PatternCounts.decode(counts.encode())
        assertEquals(counts.snapshot().mapValues { it.value.toList() }, restored.snapshot().mapValues { it.value.toList() })
        val sent = PatternCounts.batch(restored.snapshot())
        restored.matched(listOf("a"))
        restored.subtract(sent)
        assertEquals(mapOf("a" to listOf(1, 0)), restored.snapshot().mapValues { it.value.toList() })
        restored.clear()
        assertTrue(restored.isEmpty())
        assertTrue(PatternCounts.decode("garbage\nid x y\n\nok 1 2").snapshot().keys == setOf("ok"))
        assertTrue(PatternCounts.batch(mapOf("zero" to intArrayOf(0, 0))).isEmpty())
    }

    @Test fun uploadsAndTrackingAreCapped() {
        val counts = PatternCounts()
        counts.matched(List(PatternCounts.MAX_PATTERNS_TRACKED + 50) { "p$it" })
        assertEquals(PatternCounts.MAX_PATTERNS_TRACKED, counts.snapshot().size)
        assertEquals(PatternCounts.MAX_PER_UPLOAD, PatternCounts.batch(counts.snapshot()).size)
        assertNull(counts.snapshot()["p${PatternCounts.MAX_PATTERNS_TRACKED + 10}"])
    }

    @Test fun aLargePackWaitsForWifiAndIsTakenLater() {
        val server = serving(PackFixtures.pack(4))
        val wait = PackSync.run(store, verifier, server, maxBytes = 100)
        assertEquals(SyncOutcome.WAITS_FOR_WIFI, wait.outcome)
        assertEquals("nothing was downloaded", 0, server.packCalls)
        assertFalse("it does not count as up to date", wait.ok)
        assertFalse(wait.retry)
        assertTrue(wait.plain, "1 MB" in wait.plain)
        assertEquals(0, store.active().version)
        assertEquals(SyncOutcome.UPDATED, PackSync.run(store, verifier, server, maxBytes = MobileRule.MAX_BYTES).outcome)
        assertEquals("a check that finds nothing new is small enough", SyncOutcome.UP_TO_DATE, PackSync.run(store, verifier, server, maxBytes = 100).outcome)
    }

    @Test fun mobileDataIsUsedOnlyAfterThreeDaysAndOnlyIfAllowed() {
        val now = 1_800_000_000_000L; val day = 86_400_000L
        fun due(allowed: Boolean = true, everyDay: Boolean = false, lastOk: Long = 0, first: Long = 0) = MobileRule.due(allowed, everyDay, now, lastOk, first)
        assertTrue(due(lastOk = now - 3 * day)); assertFalse(due(lastOk = now - 3 * day + 1))
        assertFalse("switched off", due(allowed = false, lastOk = now - 90 * day)); assertFalse("the daily job already does it", due(everyDay = true, lastOk = now - 90 * day))
        assertTrue("a phone that never got one", due(first = now - 4 * day)); assertFalse(due(first = now - day)); assertFalse(due())
        assertTrue("the clock was far ahead once", due(lastOk = now + 400 * day)); assertFalse(due(lastOk = now + 60_000))
    }
}
