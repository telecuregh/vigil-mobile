package app.vigil.security.voice

import app.vigil.security.ai.OwnWords
import app.vigil.security.core.FeedbackEntry
import app.vigil.security.core.OwnExamples
import app.vigil.security.core.Quiet
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.sin
import kotlin.math.sqrt
import kotlin.random.Random

class EarsTest {
    /** Something with the bursts and gaps of talk. */
    private fun talk(seed: Int, n: Int, loud: Float): FloatArray {
        val r = Random(seed); var low = 0f; val out = FloatArray(n); var env = 0f; var want = 1f
        for (i in 0 until n) { if (i % 2_400 == 0) want = if (r.nextInt(4) == 0) 0f else 0.4f + r.nextFloat(); env += (want - env) * 0.002f; low += 0.4f * ((r.nextFloat() - 0.5f) - low); out[i] = low * env * loud * 6 }
        return out
    }
    private fun rms(x: FloatArray, a: Int, b: Int): Double { var s = 0.0; for (i in a until b) s += x[i] * x[i]; return sqrt(s / (b - a)) }

    private fun run(person: FloatArray?): Triple<Double, Int, Int> {
        val n = 16_000 * 9; val ref = talk(1, n, 0.3f); val mic = FloatArray(n)
        for (i in 0 until n) for (k in 0 until 12) { val j = i - 700 - k * 9; if (j >= 0) mic[i] += ref[j] * 0.05f * (if (k % 2 == 0) 1f else -0.6f) / (k + 1) }
        val echo = rms(mic, n - 32_000, n)
        val rnd = Random(5); for (i in 0 until n) mic[i] += (rnd.nextFloat() - 0.5f) * 0.0004f
        person?.let { for (i in it.indices) mic[16_000 * 7 + i] += it[i] }
        val e = EchoCancel(); val d = OverTalk(); val out = FloatArray(n); val m = FloatArray(256); val r = FloatArray(256); val o = FloatArray(256); val y = FloatArray(256)
        var first = -1; var early = 0
        for (b in 0 until n / 256) {
            for (i in 0 until 256) { m[i] = mic[b * 256 + i] * EchoCancel.SCALE; r[i] = ref[b * 256 + i] }
            e.block(m, r, o, y)
            for (i in 0 until 256) { o[i] /= EchoCancel.SCALE; y[i] /= EchoCancel.SCALE; out[b * 256 + i] = o[i] }
            if (b * 256 == 16_000 * 4 / 256 * 256) d.next()
            if (d.block(o, y) && b * 256 > 16_000 * 4) { if (b * 256 < 16_000 * 7) early++ else if (first < 0) first = b * 256 - 16_000 * 7 }
        }
        return Triple(rms(out, n - 32_000, n) / echo, first, early)
    }

    @Test fun vigilsOwnVoiceIsTakenOutAndAPersonIsHeardOverIt() {
        val (left, first, early) = run(null)
        assertTrue("left $left", left < 0.15); assertEquals(0, early); assertEquals(-1, first)
        val heard = run(talk(9, 24_000, 0.03f)).second
        assertTrue("after $heard samples", heard in 0..12_000)
    }

    @Test fun thePlayedSoundIsFoundAtTheMomentItWasHeard() {
        PlayedSound.begin(24_000)
        val x = FloatArray(48_000) { sin(2 * Math.PI * 440 * it / 24_000).toFloat() * 0.5f }
        PlayedSound.add(x, 0, x.size)
        val out = FloatArray(256)
        assertFalse(PlayedSound.at(1_000_000_000L, out))   // nothing known yet about when it is heard
        PlayedSound.heard(12_000, 1_000_000_000L)
        assertTrue(PlayedSound.at(1_000_000_000L - 40_000_000L, out))
        for (i in out.indices) assertEquals(0.5 * sin(2 * Math.PI * 440 * (12_000 + i * 1.5) / 24_000), out[i].toDouble(), 0.02)
        PlayedSound.volume(0.2f); PlayedSound.at(1_000_000_000L - 40_000_000L, out)
        assertTrue(out.max() < 0.11f)
        PlayedSound.end(); assertFalse(PlayedSound.at(1_000_000_000L, out))
    }

    @Test fun aQuietVoiceStartsAndEndsATurn() {
        val g = SpeechGate(); val r = Random(2)
        fun room() = FloatArray(256) { (r.nextFloat() - 0.5f) * 0.0004f }
        repeat(100) { assertFalse(g.block(room())) }
        val soft = talk(3, 256 * 60, 0.004f)
        assertTrue((0 until 60).any { g.block(soft.copyOfRange(it * 256, it * 256 + 256)) })
        repeat(25) { g.block(room()) }
        assertFalse(g.talking)
        val far = FloatArray(256 * 40) { sin(it * 0.2f) * 0.0015f }; val l = Loudness()
        var last = FloatArray(0)
        for (i in 0 until 40) last = far.copyOfRange(i * 256, i * 256 + 256).also { l.raise(it) }
        assertEquals(0.08, rms(last, 0, 256), 0.02)
    }

    @Test fun soundsCanBeTurnedOffInOrdinaryWords() {
        for (s in listOf("turn off the notification sound", "ShieldLark, turn off that notification sound please", "stop the beeping", "turn that noise off", "can you turn off the sound", "stop making that noise", "mute the notification sounds", "disable the listening sound"))
            assertEquals(s, Quiet.Ask.OFF, Quiet.ask(s))
        assertEquals(Quiet.Ask.ON, Quiet.ask("turn the notification sound back on"))
        assertEquals(Quiet.Ask.ON, Quiet.ask("turn on the notification sounds"))
        assertEquals(Quiet.Ask.WHAT, Quiet.ask("what's that noise?"))
        for (s in listOf("turn off the lights", "turn off wifi", "what does a scam call sound like", "play the sound of rain", "stop", "turn off notifications for WhatsApp")) assertNull(s, Quiet.ask(s))
    }

    @Test fun trainingAndMailboxesAreFoundByVoice() {
        for (s in listOf("train yourself", "I want to train ShieldLark myself", "teach you something", "train vigil", "how do I train you")) assertEquals(s, "train", OwnWords.place(s)?.route)
        for (s in listOf("connect another Gmail account", "add my second gmail", "connect multiple gmails at the same time", "add another email", "I want to connect to multiple emails at the same time")) assertEquals(s, "email", OwnWords.place(s)?.route)
        for (s in listOf("what time is the train", "teach me about phishing", "open my email", "read my last email")) assertNull(s, OwnWords.place(s))
    }

    private fun e(label: Int, text: String) = FeedbackEntry(0, label, "TRAIN", "", text, 0f)
    @Test fun aMarkedMessageTeachesOnesLikeItAndNoOthers() {
        val scam = e(1, "Hello, this is Mr Mensah from the church office. Your blessing package is held at the port, send 200 cedis release fee today to claim it")
        val real = e(0, "GetOnTheJob weekly report: 12 new students joined your class and 3 labs were graded. View the report at getonthejob.com/reports")
        val all = listOf(scam, real)
        assertEquals(1, OwnExamples.judge(all, "Good morning, Mr Owusu from church office here. A blessing package is held at the port for you, please send the release fee of 350 cedis today to claim"))
        assertEquals(0, OwnExamples.judge(all, "GetOnTheJob weekly report: 7 new students joined your class and 9 labs were graded. View the report at getonthejob.com/reports"))
        // The same words with another site behind them are not the person's real message any more.
        assertNull(OwnExamples.judge(all, "GetOnTheJob weekly report: 7 new students joined your class and 9 labs were graded. View the report at getonthejob-login.top/reports"))
        assertNull(OwnExamples.judge(all, "See you at church on Sunday, I will bring the package"))
        assertNull(OwnExamples.judge(emptyList(), scam.text))
    }

    @Test fun overlappingWordsAreCutFromTheCall() {
        assertEquals("what is the weather like today?", WakePhrase.match("Hey Vigil, what is the weather like today?")?.rest)
        assertEquals("", WakePhrase.match("Hey, vigil")?.rest)
        val t = TurnAssembler(); t.start(0); assertTrue(t.quiet && t.empty)
        t.partial("what", 100); assertFalse(t.quiet)
    }
}
