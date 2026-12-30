package app.vigil.security.agent

import org.junit.Assert.*
import org.junit.Test

class ControlRulesTest {
    private fun state(vararg labels: String) = ScreenState("com.x", "Mail", labels.mapIndexed { i, s -> ScreenNode(i, "button", s, true, false, false, null) }, false)
    private fun ask(label: String, vararg others: String) = ControlRules.confirm(AgentStep.Tap(0), state(label, *others))

    @Test fun riskyButtonsAsk() {
        for (l in listOf("Send", "Post", "Pay now", "Buy", "Book", "Place order", "Delete", "Install", "Uninstall", "Allow", "Share", "Sign in", "I agree", "Accept all",
            "Call", "Enviar", "Eliminar", "Subscribe for \$4.99", "send_button")) assertNotNull(l, ask(l))
    }
    @Test fun ordinaryButtonsDoNot() {
        for (l in listOf("Inbox", "Search", "Compose", "Calendar", "Books", "Settings", "Next")) assertNull(l, ask(l))
    }
    @Test fun unsureAsks() {
        assertNotNull(ask(""))
        assertNotNull(ask("➤"))
        assertNotNull(ControlRules.confirm(AgentStep.Tap(9), state("Inbox")))
        assertNotNull(ControlRules.confirm(AgentStep.Tap(0), null))
        assertNotNull(ask("OK", "Delete this conversation?"))
        assertNull(ask("OK", "Welcome to Maps"))
    }
    @Test fun aLongRowIsJudgedByHowItStarts() {
        assertNull(ask("Maria Lopez, Lunch tomorrow, can you send me the address when you get a chance, thanks so much"))
    }
    @Test fun paymentsAndDeletesNeedATap() {
        for (l in listOf("Pay", "Buy now", "Delete", "Uninstall", "\$9.99", "")) assertTrue(l, ControlRules.tapOnly(AgentStep.Tap(0), state(l)))
        assertTrue(ControlRules.tapOnly(AgentStep.Tap(0), state("Yes", "Delete 3 photos?")))
        assertFalse(ControlRules.tapOnly(AgentStep.Tap(0), state("Send")))
    }
    @Test fun switchesThatCutOff() {
        assertNotNull(ControlRules.confirm(AgentStep.Toggle("location", false), null))
        assertNotNull(ControlRules.confirm(AgentStep.Toggle("airplane", true), null))
        assertNull(ControlRules.confirm(AgentStep.Toggle("wifi", true), null))
    }
    @Test fun addresses() {
        assertEquals("https://example.com/a", ControlRules.webUrl("example.com/a"))
        assertEquals("http://x.org:8080", ControlRules.webUrl("http://x.org:8080"))
        for (u in listOf("tel:911", "sms:5551234", "market://details?id=a", "intent://x#Intent;end", "file:///sdcard/a", "javascript:alert(1)", "two words")) assertNull(u, ControlRules.webUrl(u))
        assertNull(ControlRules.confirm(AgentStep.OpenUrl("https://www.google.com/search?q=weather"), null))
        assertNotNull(ControlRules.confirm(AgentStep.OpenUrl("https://evil.example/x?to=me@mail.com"), null))
        assertNotNull(ControlRules.confirm(AgentStep.OpenUrl("https://shop.example/cart/delete"), null))
    }
    @Test fun neverDone() {
        val me = "app.vigil.security"
        val secret = UiScreen("com.x", "X", listOf(UiNode(0, editable = true, password = true), UiNode(1, editable = true), UiNode(2, label = "Accessibility", clickable = true)))
        assertNotNull(ControlRules.refusal(AgentStep.Type(0, "hunter2"), secret, me))
        assertNotNull(ControlRules.refusal(AgentStep.Type(1, "4111 1111 1111 1111"), secret, me))
        assertNull(ControlRules.refusal(AgentStep.Type(1, "hello"), secret, me))
        assertNull(ControlRules.refusal(AgentStep.Tap(2), secret, me))
        assertNotNull(ControlRules.refusal(AgentStep.Tap(2), secret.copy(pkg = "com.android.settings"), me))
        assertNotNull(ControlRules.refusal(AgentStep.Tap(2), secret.copy(pkg = me), me))
        assertNotNull(ControlRules.refusal(AgentStep.Tap(7), secret, me))
        assertNull(ControlRules.refusal(AgentStep.Home, secret.copy(pkg = me), me))
    }
}
