package app.vigil.security.ai.phone

import app.vigil.security.ai.ToolGate
import app.vigil.security.ai.ToolRequest
import org.junit.Assert.assertTrue
import org.junit.Test

/** The model gets no way to open, draft, call or read: only the person's words reach [PhoneCommands]. */
class ModelToolGateTest {
    @Test fun aModelCannotAskForAnAction() {
        for (name in listOf("open_app", "send_message", "read_email", "dial", "draft"))
            assertTrue(name, ToolGate.decide(ToolRequest(name, emptyMap()), "open my bank", false, 0) is ToolGate.Decision.Refuse)
    }
}
