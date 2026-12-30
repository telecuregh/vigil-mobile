package app.vigil.security.safeshare

import app.vigil.security.safeshare.SafeRulesTest.Companion.page
import org.junit.Assert.*
import org.junit.Test

class SafeAreasTest {
    @Test fun neighborsJoinAndRowsStayApart() {
        val j = SafeAreas.join(listOf(Area(0f, 0f, 40f, 20f), Area(50f, 1f, 90f, 21f), Area(0f, 30f, 40f, 50f), Area(400f, 0f, 440f, 20f)))
        assertEquals(listOf(Area(0f, 0f, 90f, 21f), Area(400f, 0f, 440f, 20f), Area(0f, 30f, 40f, 50f)), j)
    }
    @Test fun boxesGetAMarginAndStayOnThePage() {
        val p = SafeAreas.toParts(Area(100f, 100f, 200f, 120f), 1000, 1000)
        assertTrue(p.left < .1f && p.top < .1f && p.right > .2f && p.bottom > .12f)
        assertEquals(Area(0f, 0f, 1f, 1f), SafeAreas.toParts(Area(0f, 0f, 1000f, 1000f), 1000, 1000))
    }
    @Test fun pixelsAreRoundedOutward() {
        assertArrayEquals(intArrayOf(10, 20, 31, 41), SafeAreas.pixels(Area(.105f, .205f, .301f, .401f), 100, 100))
        assertArrayEquals(intArrayOf(0, 0, 100, 50), SafeAreas.pixels(Area(0f, 0f, 1f, 1f), 100, 50))
        assertArrayEquals(intArrayOf(99, 99, 100, 100), SafeAreas.pixels(Area(1f, 1f, 1f, 1f), 100, 100))
    }
    @Test fun aSlipIsNotABox() { assertNull(SafeAreas.drawn(.5f, .5f, .501f, .6f)); assertEquals(Area(.2f, .3f, .5f, .6f), SafeAreas.drawn(.5f, .6f, .2f, .3f)); assertEquals(1f, SafeAreas.drawn(.5f, .5f, 3f, 3f)!!.right, 0f) }
    @Test fun screenAndPageAgree() {
        var v = PageView(400f, 800f, 1000f, 1000f)
        assertEquals(Area(0f, 200f, 400f, 600f), v.toView(Area(0f, 0f, 1f, 1f)))
        v = v.zoomed(3f, 100f, 300f).moved(25f, -40f)
        for ((x, y) in listOf(.1f to .2f, .5f to .5f, .9f to .95f)) { val s = v.toView(Area(x, y, x, y)); val (bx, by) = v.toPage(s.left, s.top); assertEquals(x, bx, 1e-4f); assertEquals(y, by, 1e-4f) }
    }
    @Test fun zoomKeepsTheSpotUnderTheFingers() {
        val v = PageView(400f, 400f, 1000f, 1000f); val before = v.toPage(150f, 250f); val after = v.zoomed(2f, 150f, 250f).toPage(150f, 250f)
        assertEquals(before.first, after.first, 1e-4f); assertEquals(before.second, after.second, 1e-4f)
    }
    @Test fun thePageCanNotBeLost() {
        val v = PageView(400f, 400f, 1000f, 1000f).zoomed(2f, 200f, 200f).moved(99_999f, -99_999f)
        assertEquals(0f, v.left, .01f); assertEquals(400f, v.top + v.shownH, .01f)
        assertEquals(0f, v.zoomed(.001f, 0f, 0f).dx, .01f); assertEquals(1f, v.zoomed(.001f, 0f, 0f).zoom, 0f)
        PageView(0f, 0f, 0f, 0f).toPage(1f, 1f)
    }
}

class SafeCheckTest {
    private val rows = arrayOf("Card 4111 1111 1111 1111", "Hello there", "SSN 123-45-6789")
    private fun marks() = SafeCheck.marks(SafeRules.find(page(*rows)), 600, 400, 1)
    /** The page as it reads after the boxes that are on were painted. */
    private fun painted(m: List<Mark>, words: List<SafeWord>) = words.filter { w -> m.none { k -> k.on && SafeAreas.covered(Area(w.area.left / 600, w.area.top / 400, w.area.right / 600, w.area.bottom / 400), k.areas) } }
    private fun left(words: List<SafeWord>, m: List<Mark>, codes: List<CodeSpot> = emptyList()) = SafeCheck.left(words, codes, m, SafeCheck.secrets(listOf(m)), 600, 400)

    @Test fun aGoodCopyPasses() { val m = marks(); assertEquals(2, m.size); assertEquals(emptyList<Finding>(), left(painted(m, page(*rows)), m)) }
    @Test fun aNumberThatStillReadsIsReported() { val m = marks(); val l = left(page(*rows), m.map { it.copy(areas = listOf(Area(.9f, .9f, .95f, .95f))) }); assertEquals(setOf(PrivateKind.CARD, PrivateKind.TAX), l.map { it.kind }.toSet()) }
    @Test fun theSameNumberElsewhereIsReported() {
        val m = marks(); val more = painted(m, page(*rows)) + page("", "", "", "", "", "ref l234S6789 or 123456789")
        assertTrue(left(more, m).any { it.text == "123-45-6789" })
    }
    @Test fun whatThePersonLeftOpenIsTheirChoice() { val m = marks().map { if (it.kind == PrivateKind.CARD) it.copy(on = false) else it }; assertEquals(emptyList<Finding>(), left(painted(m, page(*rows)), m)) }
    /** After covering, a label must not grab the next number below. */
    @Test fun aLabelNextToABoxFindsNothingNew() {
        val p = page("Account number: 000123456789", "Invoice 20240155"); val m = SafeCheck.marks(SafeRules.find(p), 600, 400, 1)
        assertEquals(1, m.count { it.on }); assertEquals(emptyList<Finding>(), left(painted(m, p), m))
    }
    @Test fun aCodeThatStillScansIsReported() {
        val m = listOf(Mark(1, PrivateKind.CODE, "", listOf(Area(.1f, .1f, .3f, .3f)), true, true))
        assertEquals(1, left(emptyList(), m, listOf(CodeSpot("https://example.com/", false, Area(60f, 40f, 200f, 200f)))).size)
        assertEquals(0, left(emptyList(), m.map { it.copy(on = false) }, listOf(CodeSpot("TICKET 1", false, Area(60f, 40f, 180f, 120f)))).size)
    }
    @Test fun handDrawnBoxesAreNotSearchedAsText() = assertEquals(emptySet<String>(), SafeCheck.secrets(listOf(listOf(Mark(1, PrivateKind.BY_HAND, "", emptyList(), true, true), Mark(2, PrivateKind.LINE, "Total", emptyList(), true, true)))).keys)
    @Test fun blackIsBlack() { assertTrue(SafeCheck.dark(intArrayOf(-0x1000000, -0xefefe0))); assertFalse(SafeCheck.dark(intArrayOf(-0x1000000, -0x7f7f80))); assertFalse(SafeCheck.dark(intArrayOf(-1))) }
    @Test fun shortCodesAreSearchedAsWholeWords() {
        assertEquals(1, SafeRules.stillThere(page("the pin 4821 again"), listOf("4821")).size); assertEquals(1, SafeRules.stillThere(page("PIN:4821."), listOf("4821")).size); assertEquals(1, SafeRules.stillThere(page("Hi Jane"), listOf("Jane")).size)
        assertEquals(0, SafeRules.stillThere(page("Order 448219 of Janet"), listOf("4821", "Jane")).size); assertEquals(0, SafeRules.stillThere(page("Room 123"), listOf("123")).size)
    }
    @Test fun aChosenLineAndALicenseNameAreSearchedElsewhere() {
        val m = listOf(Mark(1, PrivateKind.LINE, "Jane A. Doe", listOf(Area(.9f, .9f, 1f, 1f)), true, true), Mark(2, PrivateKind.NAME, "2 JANE MARIE", listOf(Area(.9f, .9f, 1f, 1f)), false, true))
        assertEquals(listOf(PrivateKind.LINE, PrivateKind.NAME), left(page("Dear Jane A Doe,", "for Jane Marie"), m).map { it.kind })
    }
    /** A find becomes a box, and then the check passes or the person uncovers it: no round comes back with the same thing. */
    @Test fun theRoundsEnd() {
        val p = page("PIN: 4821", "Room 4821", "year 4821"); val m = SafeCheck.marks(SafeRules.find(p), 600, 400, 1); val first = left(painted(m, p), m); assertEquals(2, first.size)
        val more = m + SafeCheck.marks(first.map { it.copy(on = true) }, 600, 400, 9); assertEquals(emptyList<Finding>(), left(painted(more, p), more))
        val open = more.map { if (it.id >= 9) it.copy(on = false) else it }; assertEquals(emptyList<Finding>(), left(painted(open, p), open))
    }
    @Test fun aLongerNumberIsNotTheCoveredOne() = assertEquals(0, SafeRules.stillThere(page("99123456789"), listOf("123-45-6789")).size)
}
