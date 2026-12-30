package app.vigil.security.agent

import org.junit.Assert.*
import org.junit.Test

class AsksTest {
    private val free = Asks(everyday = false, delete = false, send = false, call = false)
    private fun ok(label: String, goal: String, page: String = "", a: Asks = free, approved: Set<Asks.Kind> = emptySet()) = a.answered(AgentStep.Tap(1), listOf(label), page, goal, approved)

    @Test fun theOwnersWordsAreEnough() {
        assertTrue(ok("Save", "rename the note"))
        assertTrue(ok("Next", "set up the printer", page = "Printer name Next"))
        assertTrue(ok("Delete", "delete this email"))
        assertTrue(ok("OK", "delete this email", page = "Delete conversation? Cancel OK"))
        assertTrue(ok("Send", "reply to this email saying yes"))
        assertTrue(ok("Call", "call mom"))
    }

    @Test fun aScreenCannotAddWhatWasNotAsked() {
        assertFalse(ok("Send", "read my latest email"))
        assertFalse(ok("Delete", "summarize this email"))
        assertFalse(ok("Call now", "read this page"))
        assertFalse(ok("Send", "read this post and tell me what it says"))
        assertFalse(ok("Call", "show my last call on my phone"))
        assertFalse(ok("Delete", "tell me which emails to delete"))
        assertTrue(ok("Send", "open whatsapp and send hi to mom"))
    }

    @Test fun someThingsAreAlwaysAsked() {
        for (l in listOf("Pay now", "Buy", "Place order", "Allow", "Install", "Sign in", "Delete permanently", "Cancel order", "Send $20", "")) assertFalse(l, ok(l, "pay buy order allow install sign in delete send"))
        assertFalse(ok("Continue", "finish this", page = "Total $49.99 Continue"))
    }

    @Test fun manyAtOnceIsAskedOnce() {
        assertFalse(ok("Delete", "delete all emails from Amazon"))
        assertTrue(ok("Delete", "delete all emails from Amazon", approved = setOf(Asks.Kind.DELETE)))
    }

    @Test fun switchedOnMeansAsked() {
        assertFalse(ok("Send", "send it", a = Asks(everyday = false, delete = false, send = true, call = false)))
        assertFalse(Asks().answered(AgentStep.Tap(1), listOf("Save"), "", "save it"))
    }

    @Test fun deletingIsATask() {
        assertTrue(Understand.parse("delete the old screenshots")?.single() is Request.Goal)
        assertTrue(Understand.parse("pay my phone bill")?.single() is Request.Goal)
    }
}
