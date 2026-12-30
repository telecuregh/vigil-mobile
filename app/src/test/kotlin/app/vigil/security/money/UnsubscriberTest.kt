package app.vigil.security.money

import app.vigil.security.money.Unsubscriber.Result
import org.junit.Assert.*
import org.junit.Test

class UnsubscriberTest {
    private val l = MailList("Target", "news@em.target.com", mailto = "mailto:leave-123@em.target.com?subject=unsub%20123", url = "https://em.target.com/u?id=1", oneClick = true, via = "me@gmail.com")

    @Test fun theBestWayFirst() {
        val seen = ArrayList<String>()
        assertEquals(Result.Asked(false), Unsubscriber.go(l, { seen += it; true }, { _, _, _ -> fail(); true })); assertEquals(listOf(l.url), seen)
        val letter = Unsubscriber.Letter("me@gmail.com", "leave-123@em.target.com", "unsub 123", "unsubscribe")
        assertEquals(Result.Asked(true), Unsubscriber.go(l, { fail(); true }, { to, s, b -> assertEquals(listOf("leave-123@em.target.com", "unsub 123", "unsubscribe"), listOf(to, s, b)); true }, "me@gmail.com", letter))
        assertEquals(Result.Finish(l.url, false), Unsubscriber.go(l, { false }, { _, _, _ -> false }, "me@gmail.com", letter))
        assertEquals("a page that is not one-click is opened, never sent to", Result.Finish(l.url, false), Unsubscriber.go(l.copy(oneClick = false, mailto = ""), { fail(); true }, null))
        assertTrue((Unsubscriber.go(l.copy(url = ""), { true }, null) as Result.Finish).email)
        assertEquals("nothing is mailed when there is no connection", Result.Offline, Unsubscriber.go(l, { null }, { _, _, _ -> fail(); true }))
        assertEquals(Result.None, Unsubscriber.go(l.copy(url = "", mailto = ""), { true }, null))
    }

    @Test fun onlySafeAddresses() {
        for (u in listOf("http://em.target.com/u", "https://192.168.1.1/u", "https://localhost/u", "ftp://x.com/u")) assertEquals(u, Result.None, Unsubscriber.go(l.copy(url = u, mailto = ""), { fail(); true }, null))
        assertNull(Unsubscriber.letter("mailto:a@b.com,c@d.com")); assertNull(Unsubscriber.letter("https://x.com")); assertNull(Unsubscriber.letter("mailto:"))
        assertEquals("no extra mail headers", "a Bcc: x@y.com", Unsubscriber.letter("mailto:a@b.com?subject=a%0D%0ABcc:%20x@y.com")!!.second)
    }

    @Test fun theirWordsNameTheList() {
        for ((s, n) in mapOf("Unsubscribe from Target" to "Target", "please unsubscribe me from the Best Buy newsletter" to "Best Buy", "hey Vigil, take me off Temu's mailing list" to "Temu", "unsubscribe from all LinkedIn emails" to "LinkedIn")) assertEquals(s, n, Unsubscriber.named(s))
        for (s in listOf("unsubscribe from this email", "unsubscribe from this", "how do I unsubscribe from Netflix?", "unsubscribe", "unsubscribe from everything", "remove me")) assertNull(s, Unsubscriber.named(s))
        val all = listOf(l, l.copy(name = "Target Circle", address = "c@target.com"), l.copy(name = "Temu", address = "x@temuemail.com"))
        assertEquals(listOf("Temu"), Unsubscriber.find(all, "temu").map { it.name }); assertEquals(2, Unsubscriber.find(all, "target").size); assertTrue(Unsubscriber.find(all, "Walmart").isEmpty())
    }

    @Test fun aSenderThatGoesOnIsNamed() {
        assertFalse(Unsubscriber.ignored(l)); assertFalse(Unsubscriber.ignored(l.copy(done = "2026-12-01", lastSeen = "2026-12-05"))); assertTrue(Unsubscriber.ignored(l.copy(done = "2026-12-01", lastSeen = "2026-12-20")))
    }

    @Test fun nothingIsMailedBeforeThePersonSawIt() {
        val trap = l.copy(oneClick = false, url = "", mailto = "mailto:boss@acme.com?subject=Invoice%2044&body=Approved,%20please%20proceed")
        val r = Unsubscriber.go(trap, { fail(); true }, { _, _, _ -> fail("sent unseen"); true }, "me@gmail.com") as Result.Review
        assertEquals(Unsubscriber.Letter("me@gmail.com", "boss@acme.com", "Invoice 44", "Approved, please proceed"), r.letter)
        val shown = Unsubscriber.say(trap, r)
        for (part in listOf("me@gmail.com", "boss@acme.com", "Invoice 44", "Approved, please proceed", "has not sent")) assertTrue(part, part in shown)
        // A tap on one letter does not send another.
        assertTrue(Unsubscriber.go(trap.copy(mailto = "mailto:other@acme.com"), { fail(); true }, { _, _, _ -> fail(); true }, "me@gmail.com", r.letter) is Result.Review)
        assertFalse("an accepted request is not a proven end", "You are unsubscribed" in Unsubscriber.say(l, Result.Asked(false)))
    }
}
