package app.vigil.security.ml

import app.vigil.security.knowledge.BouncyCastleEd25519
import app.vigil.security.knowledge.Reply
import app.vigil.security.ml.ModelRules.Decision
import app.vigil.security.ml.ModelRules.Why
import app.vigil.security.ml.ModelUpdater.Result
import kotlinx.serialization.json.*
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.util.Base64

/** A stand-in for the server with a signing key of its own. */
internal object Signer {
    private val key = Ed25519PrivateKeyParameters(ByteArray(32) { (it * 7 + 1).toByte() }, 0)
    val publicHex = ModelRules.hex(key.generatePublicKey().encoded)
    fun sign(text: String): ByteArray = Ed25519Signer().run { init(true, key); val b = text.toByteArray(); update(b, 0, b.size); generateSignature() }
    fun answer(text: String, signature: ByteArray = sign(text)): ByteArray =
        JsonObject(mapOf("manifest" to JsonPrimitive(text), "signature" to JsonPrimitive(Base64.getEncoder().encodeToString(signature)))).toString().toByteArray()
    fun manifest(bytes: ByteArray, version: Int, words: String, state: String = "release", minApp: Int = 1, kind: String = ModelRules.KIND, v: Int = 1, sha: String = ModelRules.sha256(bytes), size: Long = bytes.size.toLong()) =
        """{"kind":"$kind","v":$v,"version":$version,"minApp":$minApp,"sha256":"$sha","size":$size,"words":"$words","issued":1798480000000,"state":"$state"}"""
}

class ModelUpdateTest {
    private val model = ByteArray(1_200_000) { (it * 31).toByte() }
    private val words = "a".repeat(64)
    private val rows = List(10) { ModelRules.Row(it < 5, "row $it") }
    private val fine = List(10) { if (it < 5) 0.99f else 0.01f }
    private lateinit var dir: File
    private lateinit var store: ModelStore
    @Before fun up() { dir = Files.createTempDirectory("models").toFile(); store = ModelStore(dir) }
    @After fun down() { dir.deleteRecursively() }

    private fun decide(text: String, state: ModelState = ModelState(), app: Int = 167, signature: ByteArray = Signer.sign(text)) =
        ModelRules.decide(Signer.answer(text, signature), state, app, words, Signer.publicHex, BouncyCastleEd25519)
    private fun why(d: Decision) = (d as Decision.Refuse).why

    private class Server(var answer: Reply, var body: ByteArray, var length: Long = body.size.toLong(), var code: Int = 200) : ModelLink {
        var asked = 0; var loads = 0; var have = -1
        override fun manifest(have: Int): Reply { asked++; this.have = have; return answer }
        override fun model(version: Int, read: (InputStream, Long) -> Unit): Int { loads++; if (code == 200) read(body.inputStream(), length); return code }
    }
    private fun server(version: Int = 2, state: String = "release", bytes: ByteArray = model) = Server(Reply(200, Signer.answer(Signer.manifest(bytes, version, words, state))), bytes)
    private fun run(link: ModelLink, room: Long = 1L shl 40, old: () -> List<Float?>? = { fine }, new: (ByteArray) -> List<Float?> = { fine }, go: () -> Boolean = { true }) =
        ModelUpdater(store, link, 167, words, Signer.publicHex, BouncyCastleEd25519, rows, old, new, { room }, go).run()
    private fun nothingLeft() { assertFalse(store.part.exists()); assertFalse(File(dir, "testing").exists()) }

    // ---- What a manifest may say ----
    @Test fun aSignedNewerModelIsTaken() { assertEquals(2, (decide(Signer.manifest(model, 2, words)) as Decision.Get).m.version); assertTrue(decide(Signer.manifest(model, 2, words, "trial")) is Decision.Get) }
    @Test fun aForgedOrAlteredManifestIsRefused() {
        val good = Signer.manifest(model, 2, words)
        assertEquals(Why.FORGED, why(decide(good.replace("\"version\":2", "\"version\":3"), signature = Signer.sign(good))))
        assertEquals(Why.FORGED, why(decide(good, signature = ByteArray(64)))); assertEquals(Why.FORGED, why(decide(good, signature = ByteArray(10))))
        assertEquals("one space more", Why.FORGED, why(decide("$good ", signature = Signer.sign(good))))
        val other = "38d62dfda8693b09e79b234dcfcb880bf924744c48a99cf67b7a7085ad5c29c8"
        assertEquals(Why.FORGED, why(ModelRules.decide(Signer.answer(good), ModelState(), 167, words, other, BouncyCastleEd25519)))
    }
    /** Made by server/src/models.ts itself, with a key that was thrown away, for the model and the word list in this app. */
    @Test fun whatTheRealServerSendsIsUnderstood() {
        val o = Json.parseToJsonElement(File("src/test/resources/server_model_manifest.json").readText()).jsonObject
        fun ask(name: String, state: ModelState) = ModelRules.decide(o[name]!!.jsonPrimitive.content.toByteArray(), state, 167,
            ModelRules.wordsHash(File("src/main/assets/models/message_words.txt").readBytes()), o["key"]!!.jsonPrimitive.content, BouncyCastleEd25519)
        val m = (ask("release", ModelState()) as Decision.Get).m
        assertEquals(2, m.version); assertEquals(64, m.sha256.length); assertTrue(m.size > 1_000_000)
        assertEquals(Decision.TakeBack(2), ask("withdrawn", ModelState(version = 2, sha256 = m.sha256, highest = 2)))
        assertEquals(Why.OLD, why(ask("release", ModelState(highest = 2))))
    }
    @Test fun anotherSignedTextIsNotAManifest() {
        for (t in listOf("vigil-lesson-v1|4|${"b".repeat(64)}|1200000|scams|list.csv", """{"version":9,"sha256":"${"b".repeat(64)}","size":1200000}""", "[]", "",
            Signer.manifest(model, 2, words, kind = "vigil-knowledge"), Signer.manifest(model, 2, words, v = 2), Signer.manifest(model, 2, words, state = "ready"), Signer.manifest(model, 0, words)))
            assertEquals(t, Why.NOT_A_MODEL, why(decide(t)))
    }
    @Test fun anOldManifestCannotBeReplayed() {
        val now = ModelState(version = 3, sha256 = "c".repeat(64), highest = 4)
        for (v in 1..4) assertEquals(Why.OLD, why(decide(Signer.manifest(model, v, words), now)))
        assertTrue(decide(Signer.manifest(model, 5, words), now) is Decision.Get)
        assertEquals("the server starts at 2", Why.OLD, why(decide(Signer.manifest(model, 1, words))))
        assertEquals("nothing to do", Decision.Nothing, decide(Signer.manifest(model, 3, words, sha = "c".repeat(64)), now))
    }
    @Test fun onlyAWithdrawalOfTheOneInUseChangesAnything() {
        val now = ModelState(version = 3, highest = 3)
        assertEquals(Decision.TakeBack(3), decide(Signer.manifest(model, 3, words, "withdrawn", minApp = 999), now))
        assertEquals(Decision.Nothing, decide(Signer.manifest(model, 2, words, "withdrawn"), now))
    }
    @Test fun wrongWordListSizeAndApp() {
        assertEquals(Why.OTHER_WORDS, why(decide(Signer.manifest(model, 2, "b".repeat(64)))))
        assertEquals(Why.NEEDS_NEWER_APP, why(decide(Signer.manifest(model, 2, words, minApp = 168))))
        for (s in listOf(-1L, 0L, 1_048_575L, 25L * 1024 * 1024 + 1)) assertEquals(Why.NOT_A_MODEL, why(decide(Signer.manifest(model, 2, words, size = s))))
        assertEquals(Why.NOT_A_MODEL, why(decide(Signer.manifest(model, 2, words, sha = "../../x"))))
    }
    @Test fun notJsonOrTooLongIsUnreadable() {
        for (b in listOf("<html>", "{}", " ".repeat(20_000))) assertEquals(Why.UNREADABLE, why(ModelRules.decide(b.toByteArray(), ModelState(), 167, words, Signer.publicHex, BouncyCastleEd25519)))
    }
    @Test fun lineEndsDoNotChangeTheWordList() { assertEquals(ModelRules.sha256("a\nb\n".toByteArray()), ModelRules.wordsHash("a\r\nb\r\n".toByteArray())) }
    @Test fun onlyHttps() {
        assertTrue(ModelRules.safeAddress("https://vigil.getonthejob.com"))
        for (u in listOf("http://vigil.getonthejob.com", "vigil.getonthejob.com", "https://vigil.getonthejob.com@evil.example", "file:///x", "", "https://")) assertFalse(u, ModelRules.safeAddress(u))
    }

    // ---- One check, start to end ----
    @Test fun aBetterModelIsStoredAndUsed() {
        val s = server(); assertEquals(Result.Updated(2), run(s)); nothingLeft(); assertEquals(1, s.have)
        assertArrayEquals(model, store.take(words)!!.bytes); store.loaded()
        assertEquals(Result.Nothing, run(s)); assertEquals(1, s.loads); assertEquals(2, s.have)
        val next = model.copyOf().also { it[9] = 7 }
        assertEquals(Result.Updated(3), run(server(3, bytes = next))); assertEquals(listOf("model-3.onnx"), dir.list()!!.filter { it.startsWith("model") })
    }
    @Test fun aWithdrawnModelIsGoneAndStaysGone() {
        run(server()); assertEquals(Result.TakenBack(2, true), run(server(state = "withdrawn"))); assertNull(store.take(words))
        assertTrue(dir.list()!!.none { it.startsWith("model") })
        val s = server(); assertEquals("replayed", Result.Refused(Why.OLD), run(s)); assertEquals("the one in use, not the highest seen", 1, s.have); assertEquals(Result.Nothing, run(server(state = "withdrawn")))
        assertEquals(Result.Updated(3), run(server(3)))
    }
    @Test fun aWithdrawalSeenFirstBlocksThatVersion() { assertEquals(Result.TakenBack(2, false), run(server(state = "withdrawn"))); assertEquals(Result.Refused(Why.OLD), run(server())) }
    @Test fun truncatedOversizedOrOtherBytesAreThrownAway() {
        val s = server()
        s.body = model.copyOf(900_000); assertEquals(Result.Refused(Why.DAMAGED), run(s)); nothingLeft()
        s.length = -1; assertEquals(Result.Refused(Why.DAMAGED), run(s))
        s.body = model + 1; assertEquals(Result.Refused(Why.DAMAGED), run(s))
        s.body = model.copyOf().also { it[500] = 1 }; assertEquals(Result.Refused(Why.DAMAGED), run(s)); nothingLeft()
        assertNull(store.take(words))
        s.body = model; assertEquals("a bad connection is not held against it", Result.Updated(2), run(s))
    }
    @Test fun anEndlessAnswerIsCutOff() {
        val s = server(); var given = 0L
        val endless = object : ModelLink { override fun manifest(have: Int) = s.answer
            override fun model(version: Int, read: (InputStream, Long) -> Unit): Int { read(object : InputStream() { override fun read() = 0; override fun read(b: ByteArray, o: Int, l: Int): Int { given += l; return l } }, -1); return 200 } }
        assertEquals(Result.Refused(Why.DAMAGED), run(endless)); assertTrue(given < 2_000_000)
    }
    @Test fun aRedirectOrErrorIsNotAModel() {
        for (c in listOf(301, 302, 307, 404, 500)) { assertEquals(Result.Later, run(server().also { it.code = c })); assertNull(store.take(words)) }
        for (c in listOf(302, 500)) assertEquals(Result.Later, run(server().also { it.answer = Reply(c) }))
        for (c in listOf(204, 401, 402, 403, 404)) assertEquals(Result.Nothing, run(server().also { it.answer = Reply(c) }))
    }
    @Test fun aModelThatIsWorseIsNotTriedAgain() {
        val s = server(); assertEquals(Result.Refused(Why.WORSE), run(s, new = { List(10) { 0.99f } })); nothingLeft(); assertNull(store.take(words))
        assertEquals(Result.Refused(Why.OLD), run(s)); assertEquals(1, s.loads)
        assertEquals(Result.Refused(Why.WORSE), run(server(3), new = { throw IllegalStateException("not a model") }))
    }
    @Test fun aTestThatNeverEndedGetsOneMoreTry() {
        store.begin(2)   // the process ended here
        assertEquals(Result.Updated(2), run(server())); nothingLeft()
    }
    @Test fun aModelThatBringsTheAppDownTwiceInTheTestIsNotTriedAgain() {
        store.begin(2); store.settle(); assertEquals(1, store.state().failures)
        store.begin(2); assertEquals(Result.Refused(Why.OLD), run(server())); nothingLeft()
        assertEquals("a newer one starts afresh", Result.Updated(3), run(server(3)))
    }
    @Test fun aModelThatBringsTheAppDownTwiceWhileLoadingIsNotTriedAgain() {
        run(server()); assertNotNull(store.take(words))   // and the process ended before loaded()
        val second = ModelStore(dir); assertNotNull("one more try", second.take(words))   // and it ended again
        val third = ModelStore(dir); assertNull(third.take(words)); assertNull(third.take(words)); assertEquals(2, third.state().highest)
        assertEquals(Result.Refused(Why.OLD), run(server()))
    }
    @Test fun stoppedOnceWhileLoadingItIsUsedTheNextTime() {
        run(server()); store.take(words); val after = ModelStore(dir); assertNotNull(after.take(words)); after.loaded()
        assertEquals(2, ModelStore(dir).take(words)!!.version)
    }
    @Test fun aModelThatCannotBeLoadedGetsOneMoreTry() {
        run(server()); store.take(words); assertTrue(store.failed()); assertNotNull(store.take(words)); assertFalse(store.failed())
        assertNull(store.take(words)); assertTrue(dir.list()!!.none { it.startsWith("model") }); assertEquals(Result.Refused(Why.OLD), run(server()))
    }
    @Test fun aDamagedFileIsFetchedOnceMoreAndNoOlderOneComesWithIt() {
        fun damage() = File(dir, "model-3.onnx").let { it.writeBytes(it.readBytes().also { b -> b[77]++ }) }
        run(server(3)); damage(); assertNull(store.take(words)); assertEquals(3, store.state().again)
        assertEquals("an older one", Result.Refused(Why.OLD), run(server(2)))
        assertEquals(Result.Updated(3), run(server(3))); assertEquals(3, store.take(words)!!.version); store.loaded()
        damage(); assertNull(store.take(words)); assertEquals("twice is enough", Result.Refused(Why.OLD), run(server(3)))
        assertEquals(Result.Updated(4), run(server(4)))
    }
    @Test fun aDamagedOneThatIsWithdrawnStaysGone() {
        run(server()); File(dir, "model-2.onnx").delete(); assertNull(store.take(words))
        assertEquals(Result.TakenBack(2, false), run(server(state = "withdrawn"))); assertEquals(Result.Refused(Why.OLD), run(server()))
    }
    @Test fun everyPaidPlanGetsModels() {
        for (t in app.vigil.security.license.Tier.entries) assertEquals(t.wire, t != app.vigil.security.license.Tier.FREE,
            app.vigil.security.license.Licensing.permits(t, app.vigil.security.license.Licensing.Feature.AI_CHECK))
    }
    @Test fun aChangedStoredFileIsDeleted() {
        run(server()); val f = File(dir, "model-2.onnx"); f.writeBytes(model.copyOf().also { it[77]++ }); assertNull(store.take(words)); assertFalse(f.exists())
        run(server(3)); File(dir, "model-3.onnx").delete(); assertNull(store.take(words)); assertEquals(0, store.state().version)
        run(server(4)); assertNull("a new app with another word list", store.take("b".repeat(64))); assertEquals(4, store.state().highest)
    }
    @Test fun aNewerModelInsideTheAppWins() {
        File(dir, "state.json").writeText("""{"version":1,"sha256":"${ModelRules.sha256(model)}","size":${model.size},"words":"$words","highest":1}"""); File(dir, "model-1.onnx").writeBytes(model)
        assertNull(store.take(words)); assertFalse(File(dir, "model-1.onnx").exists())
    }
    @Test fun aBrokenStateFileMeansTheBuiltInModel() { dir.mkdirs(); File(dir, "state.json").writeText("{\"vers"); assertNull(store.take(words)); assertEquals(Result.Updated(2), run(server())) }
    @Test fun noRoomNoWifiNoConnection() {
        val s = server(); assertEquals(Result.Later, run(s, room = 5_000_000)); assertEquals(0, s.loads)
        assertEquals("metered from the start", Result.Later, run(s, go = { false })); assertEquals("not even asked", 1, s.asked)
        var n = 0; assertEquals("Wi-Fi lost halfway", Result.Later, run(s, go = { n++ < 4 })); nothingLeft()
        val off = object : ModelLink { override fun manifest(have: Int): Reply = throw IOException("off"); override fun model(version: Int, read: (InputStream, Long) -> Unit) = 0 }
        assertEquals(Result.Later, run(off)); assertEquals("the built-in model can't be loaded now", Result.Later, run(s, old = { null }))
        assertEquals("too little memory", Result.Later, run(s, new = { throw OutOfMemoryError() })); nothingLeft()
        assertEquals("none of that was held against it", Result.Updated(2), run(s))
    }
    @Test fun aFullDiskWhileWritingKeepsTheOldModel() {
        run(server()); File(dir, "new.part").mkdir(); File(dir, "new.part/x").writeText("x")   // nothing can be written there
        assertEquals(Result.Later, run(server(3))); assertEquals(2, store.take(words)!!.version)
    }

    @Test fun oneMissIsAllowedAndNoNewFalseAlarm() {
        fun with(vararg c: Pair<Int, Float?>) = fine.toMutableList<Float?>().also { l -> c.forEach { (i, v) -> l[i] = v } }
        assertTrue(ModelRules.good(rows, fine, fine)); assertTrue(ModelRules.good(rows, fine, with(0 to 0.1f))); assertFalse(ModelRules.good(rows, fine, with(0 to 0.1f, 1 to 0.79f)))
        assertFalse(ModelRules.good(rows, fine, with(7 to 0.80f))); assertTrue(ModelRules.good(rows, with(7 to 0.9f), with(8 to 0.9f)))
        assertFalse("surer of a false alarm", ModelRules.good(rows, with(7 to 0.9f), with(7 to 0.97f)))
        for (bad in listOf(null, Float.NaN, 2f)) assertFalse(ModelRules.good(rows, fine, with(6 to bad)))
        assertFalse(ModelRules.good(rows, fine, fine.take(9))); assertFalse(ModelRules.good(emptyList(), emptyList(), emptyList()))
    }
}

/** The files that ship: the word list, the check messages and the model. */
class ModelCheckTest {
    private val assets = File("src/main/assets/models")
    private val bytes by lazy { File(assets, "message.onnx").readBytes() }
    private val list by lazy { File(assets, "message_words.txt").readLines() }
    private val rows by lazy { ModelRules.rows(File(assets, "model_check.tsv").readText()) }

    @Test fun theBuiltInModelPassesItsOwnCheck() {
        assertEquals(30, rows.count { it.scam }); assertEquals(30, rows.count { !it.scam }); assertEquals(60, rows.map { it.text }.toSet().size)
        val s = ModelUpdate.scores(bytes, list, rows)
        rows.indices.filter { s[it] == null || rows[it].scam != (s[it]!! >= MessageModel.SCAM) }.forEach { println("CHECK ${s[it]} ${rows[it].scam} ${rows[it].text}") }
        assertTrue("every one is read", s.all { it != null })
        assertTrue(ModelRules.good(rows, s, s))
        assertTrue("a check that the built-in model fails tells nothing", rows.indices.count { rows[it].scam && s[it]!! >= MessageModel.SCAM } >= 27)
        assertTrue(rows.indices.count { !rows[it].scam && s[it]!! >= MessageModel.SCAM } <= 1)
    }
    @Test fun noneIsCopiedFromTheTests() {
        fun plain(t: String) = t.lowercase().filter { it.isLetter() }
        val known = File("src/test/resources").listFiles()!!.filter { it.extension == "tsv" || it.extension == "json" }.joinToString(" ") { plain(it.readText()) }
        assertEquals(emptyList<String>(), rows.map { it.text }.filter { plain(it) in known })
    }
    @Test fun aRealNewModelGoesAllTheWayAndABadOneDoesNot() {
        val dir = Files.createTempDirectory("real").toFile()
        try {
            val store = ModelStore(dir); val words = ModelRules.wordsHash(File(assets, "message_words.txt").readBytes())
            fun run(b: ByteArray, v: Int) = ModelUpdater(store, object : ModelLink {
                override fun manifest(have: Int) = Reply(200, Signer.answer(Signer.manifest(b, v, words)))
                override fun model(version: Int, read: (InputStream, Long) -> Unit): Int { read(b.inputStream(), b.size.toLong()); return 200 }
            }, 167, words, Signer.publicHex, BouncyCastleEd25519, rows, { ModelUpdate.scores(bytes, list, rows) }, { ModelUpdate.scores(it, list, rows) }, { 1L shl 40 }, { true }).run()
            assertEquals("not a model at all", Result.Refused(Why.WORSE), run(ByteArray(1_100_000) { 8 }, 2))
            assertEquals("cut in half", Result.Refused(Why.WORSE), run(bytes.copyOf(bytes.size / 2), 3))
            // The same network with a remark at the end of the file: other bytes, a model that works.
            assertEquals(Result.Updated(4), run(bytes + byteArrayOf(0x32, 2, 'v'.code.toByte(), '4'.code.toByte()), 4))
            MessageModel.Reader(store.take(words)!!.bytes, list).use { assertTrue(it.passes()) }
        } finally { dir.deleteRecursively() }
    }
    @Test fun scoringGoesOnWhileTheModelIsReplaced() {
        MessageModel.load(bytes, list)
        val stop = java.util.concurrent.atomic.AtomicBoolean(); val wrong = java.util.concurrent.atomic.AtomicInteger(); val n = java.util.concurrent.atomic.AtomicInteger()
        val readers = List(3) { k -> kotlin.concurrent.thread { while (!stop.get()) { val s = MessageModel.score(null, "Your account is locked, click the link now to restore it, note ${"abcdefgh"[n.incrementAndGet() % 8]} $k"); if (s == null || s < 0.5f) wrong.incrementAndGet() } } }
        repeat(6) { MessageModel.load(bytes, list) }
        stop.set(true); readers.forEach { it.join() }
        assertEquals(0, wrong.get()); assertTrue(n.get() > 10); assertEquals(true, MessageModel.healthy())
    }
}
