package app.vigil.security.guardian

import app.vigil.security.guardian.PauseDecision.None
import app.vigil.security.guardian.PauseDecision.Show
import org.junit.Assert.*
import org.junit.Test

class PauseRulesTest {
    private val t = 1_800_000_000_000L
    private val num = "+12025550123"
    private val bank = "com.chase.sig.android"
    private fun incoming(vararg who: Party, front: String? = "com.google.android.dialer") = CallTracker().apply {
        ringing("", t); for (p in who) { ringing(p.number, t); if (p.number.isBlank()) screened(p, t) else identified(p) }; offHook(t + 5_000, front)
    }
    private fun decide(c: CallTracker, tools: List<RemoteTool> = emptyList(), offHook: Boolean = true) = PauseRules.decide(c.now, offHook, tools, t + 60_000)

    @Test fun `unsaved caller gives an ordinary pause, not an alert`() {
        val d = decide(incoming(Party(num, Who.UNSAVED))) as Show
        assertFalse(d.alert); assertTrue(d.signs.isEmpty()); assertEquals(num, d.number)
        assertEquals("Take a moment before you pay", PauseRules.title(d.alert, d.strong))
    }
    @Test fun `never with a saved contact, an emergency number or an unknown`() {
        val old = RemoteTool("com.anydesk.anydeskandroid", "AnyDesk", t)
        for (w in listOf(Who.SAVED, Who.EMERGENCY, Who.UNKNOWN))
            assertEquals(w.name, None, decide(incoming(Party(num, w, "On the threat list")), listOf(old)))
        assertEquals("no caller known", None, decide(CallTracker().apply { ringing("", t); offHook(t, null) }))
    }
    @Test fun `a saved contact among two callers keeps it quiet`() {
        val c = incoming(Party(num, Who.UNSAVED))
        c.ringing("+12025550199", t + 9_000); assertEquals("not looked up yet", None, decide(c))
        c.identified(Party("+12025550199", Who.SAVED)); assertEquals(None, decide(c))
    }
    @Test fun `not while ringing, and not after the call`() {
        val c = CallTracker().apply { ringing(num, t); identified(Party(num, Who.UNSAVED)) }
        assertEquals(None, decide(c))
        val a = incoming(Party(num, Who.UNSAVED))
        assertEquals("the phone says the call is over", None, decide(a, offHook = false))
        a.idle(); assertEquals(None, decide(a))
    }
    @Test fun `hidden number counts as not saved`() {
        val c = CallTracker().apply { screened(Party("", Who.HIDDEN), t); ringing("", t + 500); offHook(t + 3_000, null) }
        assertTrue((decide(c) as Show).hidden)
    }
    @Test fun `screening of an earlier call does not stick to a later one`() {
        val c = CallTracker().apply { screened(Party(num, Who.UNSAVED), t); ringing("", t + 120_000); offHook(t + 125_000, null) }
        assertEquals(None, decide(c))
        val d = CallTracker().apply { screened(Party(num, Who.UNSAVED), t); ringing("+12025550199", t + 5_000) }
        assertEquals(listOf("+12025550199"), d.now.parties.map { it.number })
    }
    @Test fun `a second sign raises it to an alert`() {
        val c = incoming(Party(num, Who.UNSAVED))
        val fresh = decide(c, listOf(RemoteTool("com.anydesk.anydeskandroid", "AnyDesk", t - 3_600_000))) as Show
        assertTrue(fresh.alert); assertTrue(fresh.strong); assertTrue(fresh.signs.single().startsWith("AnyDesk"))
        val old = decide(c, listOf(RemoteTool("com.teamviewer.host", "TeamViewer", t - 400L * 86_400_000))) as Show
        assertTrue(old.alert); assertFalse("an old tool is probably their own", old.strong)
        val proven = decide(incoming(Party(num, Who.UNSAVED, "On your block list"))) as Show
        assertTrue(proven.alert); assertTrue(proven.strong); assertEquals("On your block list", proven.signs[0])
    }
    @Test fun `proof from screening is kept when the contacts lookup answers later`() {
        val c = CallTracker().apply {
            screened(Party(num, Who.UNKNOWN, "Your carrier says this caller ID is fake"), t); ringing(num, t + 500)
            identified(Party(num, Who.UNSAVED)); offHook(t + 3_000, null)
        }
        assertTrue((decide(c) as Show).strong)
    }
    @Test fun `calling your bank yourself is fine unless the number is proven bad`() {
        fun out(p: Party) = CallTracker().apply { offHook(t, null); screened(p.copy(who = Who.UNKNOWN, proof = null), t); identified(p) }
        assertEquals(None, decide(out(Party(num, Who.UNSAVED))))
        assertTrue((decide(out(Party(num, Who.UNSAVED, "Reported scam number"))) as Show).alert)
    }
    @Test fun `once per call, and again for the next`() {
        val c = incoming(Party(num, Who.UNSAVED))
        assertTrue(c.takePause()); assertFalse(c.takePause())
        c.offHook(t + 20_000, null); assertFalse(c.takePause())
        c.idle(); assertFalse(c.takePause()); c.ringing(num, t + 90_000); assertTrue(c.takePause())
    }
    @Test fun `a bank app already open when the call is answered did not come to the front`() {
        val c = incoming(Party(num, Who.UNSAVED), front = bank)
        assertFalse(c.cameToFront(bank)); assertTrue(c.cameToFront("com.whatsapp")); assertTrue(c.cameToFront(bank))
        assertTrue(incoming(Party(num, Who.UNSAVED)).cameToFront(bank))
    }
    @Test fun `password managers and authenticators are not money apps`() {
        val list = PauseRules.NOT_MONEY + bank + "my.credit.union"
        assertTrue(PauseRules.isMoneyApp(bank, list, "app.vigil.security")); assertTrue(PauseRules.isMoneyApp("my.credit.union", list, "app.vigil.security"))
        for (p in PauseRules.NOT_MONEY) assertFalse(p, PauseRules.isMoneyApp(p, list, "app.vigil.security"))
        assertFalse(PauseRules.isMoneyApp("com.whatsapp", list, "app.vigil.security"))
        assertFalse(PauseRules.isMoneyApp("app.vigil.security", list + "app.vigil.security", "app.vigil.security"))
    }
}
