package app.vigil.security.guardian

import org.junit.Assert.*
import org.junit.Test

class SimRulesTest {
    private val a = SimLine(1, "Verizon"); private val b = SimLine(2, "T-Mobile"); private val min = 60_000L
    private fun look(vararg l: SimLine, at: Long, air: Boolean = false, service: Boolean? = true, wifi: Boolean = true, codes: Boolean = false) = SimLook(l.toList(), air, service, wifi, codes, at)
    private fun run(vararg looks: SimLook): List<SimNews> { var m = SimMemory(); val out = ArrayList<SimNews>(); for (l in looks) { val (n, x) = SimRules.look(m, l); out += n; m = x }; return out }

    @Test fun theFirstLookOnlyLearns() = assertEquals(emptyList<SimNews>(), run(look(a, at = 0), look(a, at = 15 * min)))
    @Test fun startingWithoutASimLearnsNothing() = assertEquals(emptyList<SimNews>(), run(look(at = 0), look(a, at = 15 * min)))
    @Test fun aNewSimIsToldOnce() = assertEquals(listOf(SimNews.Added(b)), run(look(a, at = 0), look(a, b, at = min), look(a, b, at = 2 * min)))
    @Test fun aSimThatRestartsIsNotGone() = assertEquals(emptyList<SimNews>(), run(look(a, at = 0), look(at = min), look(a, at = 2 * min)))
    @Test fun aSimThatStaysAwayIsToldOnce() = assertEquals(listOf(SimNews.Removed(a)), run(look(a, at = 0), look(at = min), look(at = 16 * min), look(at = 31 * min)))
    @Test fun airplaneModeIsNoLoss() = assertEquals(emptyList<SimNews>(), run(look(a, at = 0), look(at = min, air = true), look(at = 60 * min, air = true), look(a, at = 61 * min)))
    @Test fun aCellarIsNotASwap() = assertEquals(emptyList<SimNews>(), run(look(a, at = 0), look(a, at = min, service = false), look(a, at = 90 * min, service = false)))
    @Test fun silenceWithCodesIsToldOnce() = assertEquals(listOf(SimNews.Silent), run(look(a, at = 0), look(a, at = min, service = false, codes = true), look(a, at = 22 * min, service = false, codes = true), look(a, at = 40 * min, service = false, codes = true)))
    @Test fun whatAndroidDoesNotSayIsNotUsed() = assertEquals(emptyList<SimNews>(), run(look(a, at = 0), look(a, at = min, service = null, codes = true), look(a, at = 60 * min, service = null, codes = true)))
    @Test fun aRenamedCarrierIsTheSameSim() = assertEquals(emptyList<SimNews>(), run(look(a, at = 0), look(a.copy(carrier = "Verizon Wireless"), at = min)))
}
