package app.vigil.security.voice.neural

import app.vigil.security.ai.AiModel
import app.vigil.security.ai.ModelDownload
import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorOutputStream
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.security.MessageDigest

class NeuralVoiceTest {
    private fun temp() = Files.createTempDirectory("voice").toFile()
    private fun sha(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }

    // ---- What can be said ----

    /** A stand-in word list: each word "sounds" like itself in capitals, so what was looked up can be read back. */
    private val words = ("a the is your phone i found warning recorded in last day scam dollar cent and percent point zero one two " +
        "three five six nine twelve twenty thirty hundred thousand oh o'clock first third twentieth on now call bank from").split(' ').toSet()
    private fun say(s: String) = EnglishSpeech.prepare(s) { it.takeIf { w -> w in words } }

    @Test fun numbersBecomeWordsBecauseTheEngineDropsDigits() {
        assertEquals("three warningz recorded in the last day.", say("3 warnings recorded in the last day."))
        assertEquals("twelve dollarz and five cents", say("$12.05"))
        assertEquals("twenty percent", say("20%"))
        assertEquals("one point five", say("1.5"))
        assertEquals("three oh five", say("3:05"))
        assertEquals("twentieth twenty twenty six", say("20th 2026"))
        assertEquals("one thousand two hundred", say("1,200"))
        assertEquals("zero zero five", say("005"))
    }

    @Test fun aSentenceWithAWordThatCannotBeSaidIsRefused() {
        assertNull(say("Call Zbigniew from your phone."))
        assertNull(say("Your phone is Ünsafe."))
        assertNull("a sign that carries meaning", say("warning = scam"))
        assertEquals("banks warning", say("Bank’s warning 🚨"))
    }

    @Test fun otherFormsOfAWordAreMadeFromIt() {
        val list = mapOf("app" to "ˈæp", "open" to "ˈOpən", "use" to "jˈuz", "us" to "ˈʌs", "stop" to "stˈɑp", "add" to "ˈæd", "reply" to "ɹəplˈI", "wi-fi" to "wˈIfI")
        fun p(s: String) = EnglishSpeech.prepare(s, list::get)
        assertEquals("ˈæps", p("apps"))
        assertEquals("ˈOpənd", p("opened"))
        assertEquals("jˈuzd", p("used"))
        assertEquals("jˈuzɪŋ", p("using"))
        assertEquals("stˈɑpt stˈɑpɪŋ", p("stopped stopping"))
        assertEquals("ˈædᵻd ɹəplˈIz", p("added replies"))
        assertEquals("wˈIfI ˈæp", p("Wi-Fi app"))
    }

    @Test fun abbreviationsAreSpelled() {
        assertEquals("vˈi pˈi ˈɛn", EnglishSpeech.prepare("VPN") { null })
        assertEquals("dˈi ˈɛn ˈɛs.", EnglishSpeech.prepare("DNS.") { null })
        assertEquals("ˈA pˈi kˈAᵻz", EnglishSpeech.prepare("APKs") { null })
        assertEquals(mapOf("hello" to "həlˈO"), EnglishSpeech.words(sequenceOf("hello h ə l ˈ O", "")))
    }

    @Test fun sentencesAreOnePieceEachAndNeverLoseText() {
        assertEquals(listOf("Good morning, Sam.", "None of your main protections is fully on."),
            SpeechText.sentences("Good morning, Sam. None of your main protections is fully on."))
        assertEquals(listOf("Hi. I am listening."), SpeechText.sentences("Hi. I am listening."))
        val long = "word ".repeat(200).trim()
        val parts = SpeechText.sentences(long)
        assertTrue(parts.all { it.length <= 220 })
        assertEquals(long, parts.joinToString(" "))
        val solid = "x".repeat(500)
        assertEquals(solid, SpeechText.sentences(solid).joinToString(""))
    }

    // ---- Spanish ----

    @Test fun spanishSpellingToSounds() {
        fun p(s: String) = SpanishSpeech.phonemes(s)
        assertEquals("ˈola", p("Hola"))
        assertEquals("bwˈenos ðˈias", p("buenos días"))
        assertEquals("kˈomo estˈa tu telˈefono?", p("¿Cómo está tu teléfono?"))
        assertEquals("la ʝamˈaða fwˈe βlokeˈaða.", p("La llamada fue bloqueada."))
        assertEquals("ˈaɪ tɾˈes aβˈisos", p("Hay 3 avisos"))
        assertEquals("ɡwaɾðˈaɾ el nˈumeɾo ðel βˈanko", p("guardar el número del banco"))
        assertEquals("pˈeɾo pˈero", p("pero perro"))
        assertNull(p("тест"))
    }

    @Test fun spanishNumbers() {
        assertEquals("veintiún avisos", SpanishSpeech.numbers("21 avisos").trim().replace(Regex(" +"), " "))
        assertEquals("un aviso", SpanishSpeech.numbers("1 aviso").trim().replace(Regex(" +"), " "))
        assertEquals("una alerta", SpanishSpeech.numbers("1 alerta").trim().replace(Regex(" +"), " "))
        assertEquals("mil quinientos", SpanishSpeech.numbers("1,500").trim().replace(Regex(" +"), " "))
        assertEquals("ciento uno", SpanishSpeech.cardinal(101))
    }

    // ---- When it is used ----

    private val good = VoiceRules.Facts(arm64 = true, lowRam = false, totalMb = 11_000, freeMb = 4_000, lowMemory = false, thermal = 0,
        installed = true, on = true, broken = false, rtf = 0.3f, loaded = false, language = "en")

    @Test fun theSystemVoiceReadsWheneverTheNaturalOneShouldNot() {
        assertEquals(VoiceRules.Use.NATURAL, VoiceRules.use(good))
        assertEquals(VoiceRules.Use.NOT_INSTALLED, VoiceRules.use(good.copy(installed = false)))
        assertEquals(VoiceRules.Use.OFF, VoiceRules.use(good.copy(on = false)))
        assertEquals(VoiceRules.Use.UNSUPPORTED, VoiceRules.use(good.copy(totalMb = 3_700)))
        assertEquals(VoiceRules.Use.UNSUPPORTED, VoiceRules.use(good.copy(arm64 = false)))
        assertEquals(VoiceRules.Use.LANGUAGE, VoiceRules.use(good.copy(language = "fr")))
        assertEquals(VoiceRules.Use.BROKEN, VoiceRules.use(good.copy(broken = true)))
        assertEquals(VoiceRules.Use.UNTESTED, VoiceRules.use(good.copy(rtf = 0f)))
        assertEquals(VoiceRules.Use.SLOW, VoiceRules.use(good.copy(rtf = 1.4f)))
        assertEquals(VoiceRules.Use.HEAT, VoiceRules.use(good.copy(thermal = 3)))
        assertEquals(VoiceRules.Use.MEMORY, VoiceRules.use(good.copy(freeMb = 900)))
        assertEquals("already loaded", VoiceRules.Use.NATURAL, VoiceRules.use(good.copy(freeMb = 900, loaded = true)))
        assertEquals("ef_dora", KokoroVoices.pick("es", "af_heart")!!.key)
        assertEquals("am_puck", KokoroVoices.pick("en", "am_puck")!!.key)
    }

    // ---- Unpacking and downloading ----

    private fun archive(dir: File, vararg files: Pair<String, ByteArray>): File {
        val out = File(dir, "a.tar.bz2")
        TarArchiveOutputStream(BZip2CompressorOutputStream(out.outputStream())).use { tar ->
            files.forEach { (name, data) ->
                tar.putArchiveEntry(TarArchiveEntry(name, true).apply { size = data.size.toLong() })
                tar.write(data)
                tar.closeArchiveEntry()
            }
        }
        return out
    }
    private val data = ByteArray(5_000) { (it % 251).toByte() }
    private val part = VoicePack.Part("model.onnx", data.size.toLong(), sha(data))

    @Test fun onlyTheWantedFilesAreWrittenAndNeverOutsideTheFolder() {
        val dir = temp()
        val a = archive(dir, "../escape" to data, "/abs" to data, "pack/espeak-ng-data/x" to data, "pack/../model.onnx" to data, "pack/model.onnx" to data)
        val into = File(dir, "out/pack")
        into.parentFile!!.mkdirs()
        assertTrue(VoiceArchive.unpack(a, into, listOf(part), "pack"))
        assertArrayEquals(data, File(into, "model.onnx").readBytes())
        assertEquals(listOf("model.onnx"), into.list()!!.toList())
        assertEquals(listOf("pack"), into.parentFile!!.list()!!.toList())
        assertFalse(File(dir, "escape").exists())
    }

    @Test fun aChangedOrMissingFileLeavesNothingBehind() {
        val dir = temp()
        val into = File(dir, "pack")
        for (bad in listOf(archive(dir, "pack/model.onnx" to ByteArray(data.size)), archive(dir, "pack/other" to data))) {
            assertThrows(java.io.IOException::class.java) { VoiceArchive.unpack(bad, into, listOf(part), "pack") }
            assertFalse(into.exists())
            assertFalse(File(dir, "pack.unpacking").exists())
        }
        assertFalse(VoiceArchive.unpack(archive(dir, "pack/model.onnx" to data), into, listOf(part), "pack", keepGoing = { false }))
        assertFalse(into.exists())
    }

    @Test fun aReleaseHostRedirectIsFollowedOnlyWhenAskedAndTheNameIsAllThatGoesWithIt() {
        // Android's unit test classpath has no com.sun.net.httpserver, so the few lines of HTTP needed are written out.
        val server = ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"))
        val licenses = java.util.Collections.synchronizedList(ArrayList<Boolean>())
        Thread {
            while (!server.isClosed) runCatching {
                server.accept().use { socket ->
                    val input = socket.getInputStream().bufferedReader()
                    val request = generateSequence { input.readLine() }.takeWhile { it.isNotEmpty() }.toList()
                    val out = socket.getOutputStream()
                    if (request.first().contains("/start"))
                        out.write("HTTP/1.1 302 X\r\nLocation: /file\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                    else {
                        licenses.add(request.any { it.startsWith("X-License", ignoreCase = true) })
                        out.write("HTTP/1.1 200 X\r\nContent-Length: ${data.size}\r\nConnection: close\r\n\r\n".toByteArray())
                        out.write(data)
                    }
                    out.flush()
                }
            }
        }.apply { isDaemon = true }.start()
        try {
            val url = "http://127.0.0.1:${server.localPort}/start"
            val model = VoicePack.ARCHIVE.copy(file = "f", bytes = data.size.toLong(), sha256 = sha(data), workBytes = 0)
            val headers = mapOf("User-Agent" to "t", "X-License" to "secret")
            assertEquals(ModelDownload.Result.Refused(ModelDownload.Why.SERVER),
                ModelDownload(temp()) { Long.MAX_VALUE }.run(model, url, headers, { true }) { _, _ -> })
            assertEquals(ModelDownload.Result.Done,
                ModelDownload(temp(), redirects = 3) { Long.MAX_VALUE }.run(model, url, headers, { true }) { _, _ -> })
            assertEquals(listOf(false), licenses.toList())
        } finally { server.close() }
    }
}
