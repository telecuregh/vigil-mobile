package app.vigil.security.family

import org.junit.Assert.*
import org.junit.Test

class CodeWordTest {
    private val r = CodeWordRules.make("Blue Mango", "fruit and sky", 1_000)
    @Test fun theWordIsNowhereInWhatIsKept() { val s = r.toString().lowercase(); assertFalse("blue" in s); assertFalse("mango" in s) }
    @Test fun saidDifferentlyItIsTheSameWord() { for (w in listOf("blue mango", "  BLUE   MANGO! ", "Blue, mango.")) assertEquals(w, CodeWordRules.Result.Match, CodeWordRules.check(r, w, 2_000, 2_000, 1).first) }
    @Test fun aWrongOrEmptyWordNeverMatches() { for (w in listOf("green mango", "", "bluemang", "!!!")) assertTrue(w, CodeWordRules.check(r, w, 2_000, 2_000, 1).first is CodeWordRules.Result.Miss) }
    @Test fun fiveMissesThenEvenTheRightWordWaits() {
        val x = missedFive()
        for (clock in listOf(0L, 15_000L, 4_000_000_000_000L)) assertTrue("the date set to $clock", ask(x, up = 5_015_000, boot = 7, now = clock) is CodeWordRules.Result.Wait)
        assertEquals(CodeWordRules.Result.Wait(1), ask(x, up = x.missUp + CodeWordRules.WAIT_MS - 1, boot = 7))
        assertEquals(CodeWordRules.Result.Match, ask(x, up = x.missUp + CodeWordRules.WAIT_MS, boot = 7))
    }
    private fun missedFive(boot: Int = 7): CodeWordRecord {
        var x = r; var t = 10_000L
        repeat(5) { val (a, n) = CodeWordRules.check(x, "wrong word", t, 5_000_000 + t, boot); assertEquals(CodeWordRules.Result.Miss(4 - it), a); x = n; t += 1_000 }
        return x
    }
    private fun ask(x: CodeWordRecord, up: Long, boot: Int, now: Long = 0) = CodeWordRules.check(x, "blue mango", now, up, boot).first
    @Test fun aRestartBeginsTheWaitAgain() {
        val x = missedFive()
        assertEquals(CodeWordRules.Result.Wait(CodeWordRules.WAIT_MS - 30_000), ask(x, up = 30_000, boot = 8))
        assertEquals(CodeWordRules.Result.Wait(1), ask(x, up = CodeWordRules.WAIT_MS - 1, boot = 8))
        assertEquals(CodeWordRules.Result.Match, ask(x, up = CodeWordRules.WAIT_MS, boot = 8))
    }
    @Test fun withoutACountOfStartsTheWaitIsNeverShorter() {
        val x = missedFive(CodeWordRules.NO_BOOT)
        assertTrue(ask(x, up = 60_000, boot = CodeWordRules.NO_BOOT) is CodeWordRules.Result.Wait)
        assertTrue(ask(x, up = x.missUp + 60_000, boot = CodeWordRules.NO_BOOT) is CodeWordRules.Result.Wait)
        assertEquals(CodeWordRules.Result.Match, ask(x, up = x.missUp + CodeWordRules.WAIT_MS, boot = CodeWordRules.NO_BOOT))
    }
    @Test fun aRecordFromAnEarlierVersionIsRead() {
        val old = kotlinx.serialization.json.Json.decodeFromString(CodeWordRecord.serializer(), """{"salt":"${r.salt}","hash":"${r.hash}","rounds":${r.rounds},"setAt":1,"misses":5,"lastMissAt":9}""")
        assertTrue(ask(old, up = 60_000, boot = 3) is CodeWordRules.Result.Wait)
        assertEquals(CodeWordRules.Result.Match, ask(old, up = CodeWordRules.WAIT_MS, boot = 3))
    }
    @Test fun easyWordsAreRefused() {
        assertEquals(CodeWordRules.Problem.COMMON, CodeWordRules.problem("Password")); assertEquals(CodeWordRules.Problem.SHORT, CodeWordRules.problem("cat"))
        assertEquals(CodeWordRules.Problem.NUMBERS, CodeWordRules.problem("19840312")); assertNull(CodeWordRules.problem("purple tractor"))
    }
    @Test fun aHintMayNotGiveItAway() { assertTrue(CodeWordRules.hintLeaks("the mango one", "Blue Mango")); assertFalse(CodeWordRules.hintLeaks("fruit and sky", "Blue Mango")) }
    @Test fun twoFamiliesWithOneWordKeepDifferentRecords() = assertNotEquals(r.hash, CodeWordRules.make("Blue Mango", "", 1_000).hash)
}
