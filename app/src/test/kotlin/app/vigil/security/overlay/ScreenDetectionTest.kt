package app.vigil.security.overlay

import app.vigil.security.agent.UiNode
import app.vigil.security.agent.UiScreen
import app.vigil.security.ml.FalseAlarmTest
import app.vigil.security.ml.ScamAnalyzer
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

class ScreenDetectionTest {
    companion object { @BeforeClass @JvmStatic fun load() = FalseAlarmTest.loadModels() }

    private fun finding(text: String): ScreenRules.Finding {
        val screen = UiScreen("org.example.reader","Reader",listOf(
            UiNode(0,label="Recent activity"), UiNode(1,label=text),
            UiNode(2,label="Type a reply",editable=true)))
        assertNull(ScreenRules.blocked(screen,"app.vigil.security",emptySet(),ScreenRules.Kind.OTHER))
        return ScreenRules.judge(ScreenRules.chunks(screen),oneSender=false) {
            ScamAnalyzer.analyze(null,it,wordingAt=if (it.length<90) 2f else .9f)
        }
    }

    @Test fun strongEvidenceOnVisibleText() {
        for (message in FalseAlarmTest.SCAMS.take(4)) {
            val result = finding(message)
            assertEquals(message,ScreenRules.Level.RISK,result.level)
            assertTrue(result.reasons.isNotEmpty())
        }
    }

    @Test fun ordinaryOffersAndRemindersDoNotTriggerAnAlert() {
        for (message in listOf("Weekend sale. Get 20% off shoes in store until Sunday.",
            "Your appointment is tomorrow at 2 pm. Please arrive ten minutes early.",
            "Free shipping on orders over 50 this week. Terms and conditions apply.",
            "Your package is out for delivery. No action is required."))
            assertNotEquals(message,ScreenRules.Level.RISK,finding(message).level)
    }
}
