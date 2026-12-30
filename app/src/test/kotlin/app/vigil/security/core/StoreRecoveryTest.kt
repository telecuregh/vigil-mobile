package app.vigil.security.core

import app.vigil.security.core.StoreRecovery.Step
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class StoreRecoveryTest {
    @get:Rule val dir = TemporaryFolder()
    private class Mem(var n: Int = 0) : StoreRecovery.Strikes { override fun get() = n; override fun set(n: Int) { this.n = n } }

    @Test fun twoFailedStartsInARowSetTheFileAside() {
        val f = dir.newFile("incidents.vjson").apply { writeText("damaged") }
        val s = Mem()
        assertEquals(Step.KEEP_AND_WAIT, StoreRecovery.afterOpen(false, f, s))
        assertEquals("damaged", f.readText())
        assertEquals(Step.START_FRESH, StoreRecovery.afterOpen(false, f, s))
        assertFalse(f.exists())
        assertEquals("damaged", java.io.File(dir.root, "incidents.vjson.bad").readText())
        assertEquals(0, s.n)
    }

    @Test fun aGoodStartInBetweenForgetsTheFailure() {
        val f = dir.newFile("a.vjson"); val s = Mem()
        StoreRecovery.afterOpen(false, f, s)
        assertEquals(Step.OPENED, StoreRecovery.afterOpen(true, f, s))
        assertEquals(Step.KEEP_AND_WAIT, StoreRecovery.afterOpen(false, f, s))
        assertTrue(f.exists())
    }

    @Test fun onlyOneBadFileIsKept() {
        java.io.File(dir.root, "a.vjson.bad").writeText("older")
        val f = dir.newFile("a.vjson").apply { writeText("newer") }
        assertEquals(Step.START_FRESH, StoreRecovery.afterOpen(false, f, Mem(1)))
        assertEquals("newer", java.io.File(dir.root, "a.vjson.bad").readText())
    }
}
