package app.vigil.security.radar

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Cell Guard alerts only on what the readings prove, and stays quiet through normal phone life. */
class CellRulesTest {
    private fun lte(cid: Long, dbm: Int = -95, area: Int = 7001, mcc: String = "310", mnc: String = "260", reg: Boolean = true) =
        CellObs(CellId(Rat.LTE, mcc, mnc, area, cid), dbm, reg)
    private fun gsm(cid: Long, dbm: Int = -80, area: Int = 501, mcc: String = "310", mnc: String = "260") = CellObs(CellId(Rat.GSM, mcc, mnc, area, cid), dbm, true)
    private fun snap(t: Long, serving: CellObs?, vararg n: CellObs, inCall: Boolean = false, lat: Double? = null, lng: Double? = null, still: Long? = null) =
        Snapshot(t * 1000, serving, n.toList(), lat, lng, if (lat != null) 10f else null, inCall, still)
    private fun run(st: CellState, vararg s: Snapshot) = s.flatMap { CellRules.evaluate(st, it) }

    @Test fun normalDrivingAcrossTowersIsQuiet() {
        val st = CellState()
        val out = run(st, *Array(40) { i -> snap(i * 60L, lte(1000L + i, -90 - (i % 20), area = 7000 + i / 10), lat = 40.0 + i * 0.01, lng = -74.0) })
        assertTrue(out.toString(), out.none { it.level != CgLevel.INFO })
    }

    @Test fun testNetworkCodeIsAnAlert() {
        val out = run(CellState(), snap(0, lte(1, -70, mcc = "001", mnc = "01")))
        assertEquals(CgKind.TEST_NETWORK, out.single().kind); assertEquals(CgLevel.ALERT, out.single().level)
    }

    @Test fun lasting2gWithUsable4gIsAnAlertButNotDuringACall() {
        val st = CellState()
        val calm = run(st, snap(0, gsm(9), lte(5, -100, reg = false), inCall = true), snap(120, gsm(9), lte(5, -100, reg = false), inCall = true))
        assertTrue(calm.none { it.kind == CgKind.DOWNGRADE_2G })
        val out = run(st, snap(200, gsm(9), lte(5, -100, reg = false)), snap(260, gsm(9), lte(5, -100, reg = false)), snap(320, gsm(9), lte(5, -100, reg = false)))
        assertEquals(1, out.count { it.kind == CgKind.DOWNGRADE_2G && it.level == CgLevel.ALERT })
    }

    @Test fun twoGWhereNo4gExistsIsNotAnAlert() {
        val st = CellState()
        val out = run(st, *Array(6) { i -> snap(i * 60L, gsm(9), gsm(10, -95)) })
        assertTrue(out.none { it.kind == CgKind.DOWNGRADE_2G })
    }

    @Test fun clonedTowerFarAwayIsAnAlert() {
        val st = CellState()
        run(st, snap(0, lte(4242), lat = 40.71, lng = -74.00))
        val out = run(st, snap(3600, lte(4242), lat = 42.36, lng = -71.06))   // same ID ~300 km away
        assertTrue(out.any { it.kind == CgKind.CLONED_TOWER && it.level == CgLevel.ALERT })
    }

    @Test fun unknownStrongTowerAfterLearningIsFlaggedOnce() {
        val st = CellState()
        run(st, *Array(25) { i -> snap(i * 60L, lte(100L + i)) })
        val out = run(st, snap(2000, lte(999, -52)), snap(2060, lte(999, -52)))
        assertEquals(1, out.count { it.kind == CgKind.STRONG_UNKNOWN })
    }

    @Test fun areaJumpWhileStillNeedsAStrongSignalOr2gToAlert() {
        val st = CellState()
        run(st, snap(0, lte(1, area = 7001)), snap(60, lte(2, area = 7001)))
        val mild = run(st, snap(700, lte(3, -100, area = 9999), still = 10 * 60_000L))
        assertTrue(mild.all { it.level == CgLevel.INFO })
        val st2 = CellState()
        run(st2, snap(0, lte(1, area = 7001)))
        val hard = run(st2, snap(700, lte(3, -50, area = 8888), still = 10 * 60_000L))
        assertTrue(hard.any { it.kind == CgKind.AREA_JUMP && it.level == CgLevel.ALERT })
    }
}
