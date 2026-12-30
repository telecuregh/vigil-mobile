package app.vigil.security.agent

import app.vigil.security.ai.Milestone
import app.vigil.security.ai.Subscription
import app.vigil.security.money.CancelRoutes
import app.vigil.security.money.MoneyHub
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

/** Holes found in the security review of 2.6.0, so they stay closed. */
class ReviewFixesTest {
    private fun node(id: Int, text: String, clickable: Boolean = true) = ScreenNode(id, "button", text, clickable, false, false, null)
    private fun screen(vararg texts: String) = ScreenState("com.example", "Example", texts.mapIndexed { i, s -> node(i, s) }, false)

    @Test fun trialsRenewalsAndCancellationsAsk() {
        for (l in listOf("Start free trial", "Try it free", "Renew", "Upgrade", "Rent", "Cancel subscription", "Cancel my order", "Move to bin")) {
            assertNotNull(l, ControlRules.confirm(AgentStep.Tap(0), screen(l)))
            assertNotNull(l, AgentSafety.confirm(AgentStep.Tap(0), screen(l), "look around"))
        }
        assertNull(ControlRules.confirm(AgentStep.Tap(0), screen("Cancel")))
    }

    @Test fun aChildOfARiskyButtonAsks() {
        val nodes = listOf(UiNode(0, -1, "", clickable = true), UiNode(1, 0, "Now"), UiNode(2, 0, "Place order"), UiNode(3, 0, "Delete", clickable = true))
        val state = ScreenState("com.example", "Example", listOf(node(0, ""), node(1, "Now", false), node(2, "Place order", false), node(3, "Delete")), false)
        assertNull(ControlRules.confirm(AgentStep.Tap(1), state))
        assertNotNull(ControlRules.confirmPress(AgentStep.Tap(1), state, nodes))
        assertEquals(listOf("Place order"), ControlRules.alsoPressed(nodes, 1))
    }

    @Test fun namingASwitchDoesNotFlipIt() {
        val off = AgentStep.Toggle("mobile_data", false)
        assertNotNull(AgentSafety.confirm(off, null, "check how much data I have left"))
        assertNotNull(AgentSafety.confirm(off, null, "turn on mobile data"))
        assertNull(AgentSafety.confirm(off, null, "turn off mobile data"))
        assertNull(AgentSafety.confirm(AgentStep.Toggle("dark_mode", true), null, "go dark"))
    }

    @Test fun aNewNameOrMessageCancelsAnApproval() {
        var now = screen("Mom", "Send")
        val done = ArrayList<AgentStep>()
        val driver = object : ScreenDriver {
            override fun ready() = true
            override suspend fun read() = now
            override suspend fun perform(step: AgentStep, state: ScreenState?) = StepResult(true, "").also { done += step }
            override fun needsConfirm(step: AgentStep, state: ScreenState?): String? = null
        }
        val host = object : LoopHost {
            override fun locked() = false
            override fun stopped() = false
            override suspend fun approve(text: String): Boolean { now = screen("Boss", "Send"); return true }
            override fun log(line: String) {}
            override suspend fun settle() {}
        }
        var i = 0
        val planner = object : Planner {
            override suspend fun next(goal: String, screen: ScreenState?, history: List<String>, memory: Memory): Planned =
                Planned.Next(if (i++ == 0) AgentStep.Tap(1) else AgentStep.Done("sent"))
        }
        val result = runBlocking { AgentLoop(driver, planner, host, true).run("message mom") }
        assertTrue(done.isEmpty())
        // And it is not reported as finished.
        assertEquals(End.FAILED, result.end)
    }

    @Test fun passwordsCodesAndKeysDoNotLeaveThePhone() {
        for (s in listOf("Password: hunter", "the password is swordfish", "Your code is 4821", "token ghp_abcdefghij0123456789ABCDEFGH")) {
            val r = Redactor.scrub(s)
            assertFalse(r, listOf("hunter", "swordfish", "4821", "abcdefghij").any { it in r })
        }
        assertFalse("Tr0ub4dor" in Redactor().goal("log in to the forum with password Tr0ub4dor"))
        assertEquals("open password settings", Redactor().goal("open password settings"))
        val sent = Redactor().screen(screen("Enter the code we texted you", "4821"))!!
        assertFalse(sent.nodes.any { "4821" in it.text })
    }

    @Test fun moreMoneyAppsAndSavedPasswordPagesStayClosed() {
        assertTrue(SensitiveRules.isMoneyOrSecretApp("com.mtn.example", "MTN MoMo", emptySet()))
        val page = UiScreen("com.android.chrome", "Chrome", listOf(UiNode(0, -1, "Password Manager")))
        assertNotNull(SensitiveRules.why(page, "app.vigil.security"))
    }

    @Test fun lookAlikeEndingsAreNotOffered() {
        val row = Subscription("Netflix", "", Milestone.RENEW, "Connected email", price = 999, currency = "USD", sender = "info@netflix.top")
        val item = MoneyHub.items(listOf(row), emptyList(), emptyList(), LocalDate.of(2027, 3, 1)).single()
        assertTrue(CancelRoutes.forItem(item).none { "netflix.top" in it.uri })
    }
}
