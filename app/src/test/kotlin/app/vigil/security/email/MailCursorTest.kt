package app.vigil.security.email

import app.vigil.security.email.MailCursor.Got
import app.vigil.security.email.MailCursor.Listing
import org.junit.Assert.*
import org.junit.Test

/** No new email is passed over: not one that arrives during a run, not the 26th, not one that failed to download. */
class MailCursorTest {
    private val start = 1_800_000_000_000L
    private val always = { true }
    private fun ids(n: IntRange) = n.reversed().map { "m$it" }

    @Test fun theMarkIsTheTimeBeforeTheServerWasAsked() {
        val end = MailCursor(1_000).run(start, Listing(ids(1..3)), always) { Got.CHECKED }
        assertEquals(3, end.checked); assertEquals(start - MailCursor.SLACK_MS, end.next.mark)
        // The next run lists the same ones again, because of the slack, and a new one. Only that is checked.
        val asked = ArrayList<String>()
        end.next.run(start + 900_000, Listing(ids(1..4)), always) { asked += it; Got.CHECKED }
        assertEquals(listOf("m4"), asked)
    }

    @Test fun aFullMailboxIsCheckedInSeveralRuns() {
        var c = MailCursor(1_000); val seen = ArrayList<String>(); var runs = 0
        while (c.mark == 1_000L) { c = c.run(start + runs, Listing(ids(1..250)), always) { seen += it; Got.CHECKED }.next; runs++ }
        assertEquals(3, runs); assertEquals(250, seen.size); assertEquals(250, seen.toSet().size); assertEquals("the newest first", "m250", seen.first())
    }

    @Test fun aFailureIsTriedAgainAndThenTold() {
        var c = MailCursor(1_000); var tries = 0; var told = 0
        repeat(6) { val e = c.run(start + it, Listing(ids(1..5)), always) { id -> if (id == "m2") { tries++; Got.FAILED } else Got.CHECKED }; if (c.mark == 1_000L && e.givenUp == 0) assertEquals(1_000L, e.next.mark); told += e.givenUp; c = e.next }
        assertEquals(MailCursor.TRIES, tries); assertEquals(1, told); assertTrue(c.mark > 1_000)
    }

    @Test fun oneEmailThatBreaksTheConnectionDoesNotHoldUpTheRest() {
        var c = MailCursor(1_000); var told = 0; var runs = 0
        while (c.mark == 1_000L && runs < 50) { runs++; val e = c.run(start + runs, Listing(ids(1..5)), always) { if (it == "m3") Got.BROKE else Got.CHECKED }; told += e.givenUp; c = e.next }
        assertEquals("older mail is read right after the last try", MailCursor.BROKEN_TRIES + 1, runs); assertEquals("and the person is told", 1, told)
        val s = MailCursor(1_000).run(start, Listing(ids(1..5)), always) { if (it == "m3") Got.STOP else Got.CHECKED }
        assertTrue("an ended sign-in blames no email", s.next.fails.isEmpty())
    }

    @Test fun aLostConnectionMovesNothing() {
        val old = MailCursor(1_000, listOf("m1"))
        assertEquals(old, old.run(start, null, always) { Got.CHECKED }.next)
        val stop = old.run(start, Listing(ids(1..5)), always) { if (it == "m4") Got.STOP else Got.CHECKED }
        assertEquals(1_000L, stop.next.mark); assertEquals(setOf("m1", "m5"), stop.next.done.toSet()); assertTrue(stop.next.fails.isEmpty()); assertEquals(3, stop.waiting)
        assertEquals("a page of the list is missing", 1_000L, old.run(start, Listing(ids(1..5), complete = false), always) { Got.CHECKED }.next.mark)
        assertEquals("out of time", 1_000L, old.run(start, Listing(ids(1..5)), { false }) { Got.CHECKED }.next.mark)
        assertTrue("deleted meanwhile is not waiting", old.run(start, Listing(ids(1..5)), always) { Got.GONE }.next.mark > 1_000)
        assertTrue("beyond the limit the person is told", old.run(start, Listing(ids(1..5), more = true), always) { Got.CHECKED }.skippedOlder)
    }

    @Test fun itIsKeptAndTakesOverTheOldTime() {
        val c = MailCursor(5_000, listOf("a", "b"), mapOf("c" to 2))
        assertEquals(c, MailCursor.read(c.text(), 0, start))
        assertEquals("from before the update", 7_000L, MailCursor.read(null, 7_000, start).mark)
        assertEquals("connected again", MailCursor(9_000), MailCursor.read(c.text(), 9_000, start))
        assertEquals("first time: the last hour", start - 3_600_000, MailCursor.read(null, 0, start).mark)
        assertEquals("unreadable", 7_000L, MailCursor.read("{x", 7_000, start).mark)
    }

    @Test fun everyPageIsAskedFor() {
        fun page(n: IntRange, next: String?) = """{"messages":[${n.joinToString(",") { "{\"id\":\"m$it\"}" }}]${if (next == null) "" else ",\"nextPageToken\":\"$next\""}}"""
        val server = mapOf("" to page(1..100, "p2"), "p2" to page(101..160, null))
        fun list(answer: (String) -> String?) = EmailFetcher.pages({ it.orEmpty() }, answer) { o ->
            o["messages"].toString().split("\"id\":\"").drop(1).map { it.substringBefore('"') } to o["nextPageToken"]?.toString()?.trim('"') }
        val all = list { server[it] }!!
        assertEquals(160, all.ids.size); assertTrue(all.complete); assertFalse(all.more)
        assertFalse("the second page did not come", list { if (it == "p2") null else server[it] }!!.complete)
        assertNull(list { null })
        var n = 0; val huge = list { n++; page(n * 100 + 1..n * 100 + 100, "p$n") }!!
        assertEquals(MailCursor.LIST, huge.ids.size); assertTrue(huge.more); assertEquals(10, n)
    }

    @Test fun whatAnAnswerMeans() {
        assertEquals(Got.GONE, EmailFetcher.got(404)); assertEquals(Got.BROKE, EmailFetcher.got(0)); assertEquals(Got.STOP, EmailFetcher.got(401)); assertEquals(Got.BROKE, EmailFetcher.got(503)); assertEquals(Got.STOP, EmailFetcher.got(429)); assertEquals(Got.FAILED, EmailFetcher.got(400))
    }

    @Test fun anEndedSignInIsToldOnce() {
        val (s, news) = MailSignIn.change(emptySet(), "Sam@Example.com", false)
        assertTrue(news); assertEquals(setOf("sam@example.com"), s)
        assertFalse(MailSignIn.change(s, "sam@example.com", false).second)
        val (back, again) = MailSignIn.change(s, "sam@example.com", true)
        assertTrue(back.isEmpty()); assertFalse(again); assertTrue("the next time counts again", MailSignIn.change(back, "sam@example.com", false).second)
    }
}
