package app.vigil.security.files

import app.vigil.security.files.AppCheckRules.Record
import org.junit.Assert.*
import org.junit.Test

class AppCheckRulesTest {
    private val sha = "ab".repeat(32); private val now = 1_800_000_000_000L; private val day = 86_400_000L

    @Test fun `a store name set from a computer is not a store`() {
        assertTrue(AppCheckRules.fromStore("com.android.vending", "com.android.vending"))
        assertTrue("before Android 11 only the first is known", AppCheckRules.fromStore("com.android.vending", null))
        assertFalse(AppCheckRules.fromStore("com.android.vending", "com.android.shell"))
        for (i in listOf(null, "com.google.android.packageinstaller", "com.android.chrome", "com.google.android.packageinstaller.store")) assertFalse(AppCheckRules.fromStore(i, i))
    }

    @Test fun `what is remembered survives saving and belongs to one version of the file`() {
        val r = Record(5, 9, sha, now, "Trojan|Bank\nX")
        assertEquals(r.copy(malware = "Trojan Bank X"), Record.decode(r.encode()))
        assertTrue(r.matches(5, 9)); assertFalse(r.matches(6, 9)); assertFalse(r.matches(5, 10))
        for (bad in listOf(null, "", "1|2|3", "2|5|9|$sha|0|", "1|5|9|zz|0|", "1|x|9|$sha|0|")) assertNull(Record.decode(bad))
    }

    @Test fun `positive online evidence is refreshed daily and never reused after expiry`() {
        val r = Record(1, 1, sha, now, "Example")
        assertEquals("Example", AppCheckRules.currentListing(r, now + day - 1))
        assertNull(AppCheckRules.currentListing(r, now + day))
        assertNull(AppCheckRules.currentListing(r, now - 1))
        assertTrue(AppCheckRules.mayAsk(r, now + day))
        assertNull(AppCheckRules.currentListing(r.copy(malware = ""), now))
    }

    @Test fun `the server is asked only with consent, plan and network`() {
        val r = mapOf("a.b" to Record(1, 1, sha))
        assertEquals(listOf("a.b"), AppCheckRules.toAsk(r, now, online = true, licensed = true, network = true))
        assertTrue(AppCheckRules.toAsk(r, now, online = false, licensed = true, network = true).isEmpty())
        assertTrue(AppCheckRules.toAsk(r, now, online = true, licensed = false, network = true).isEmpty())
        assertTrue(AppCheckRules.toAsk(r, now, online = true, licensed = true, network = false).isEmpty())
    }

    @Test fun `it asks weekly, newest first and never too much at once`() {
        fun ask(at: Long) = AppCheckRules.mayAsk(Record(1, 1, sha, at), now)
        assertFalse(ask(now - 6 * day)); assertTrue(ask(now - 7 * day)); assertTrue("the clock was set back", ask(now + day))
        val many = (1..50).associate { "app.n$it" to Record(it.toLong(), 1, sha) }
        assertEquals((50 downTo 31).map { "app.n$it" }, AppCheckRules.toAsk(many, now, true, true, true))
    }
}
