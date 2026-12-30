package app.vigil.security.ai

import app.vigil.security.core.FeatureHealth
import org.junit.Assert.*
import org.junit.Test

class PhoneCheckupTest {
    @Test fun directQuestionsAndContextualFollowUpsOnly() {
        listOf("What’s connected to my phone?", "Hey Vigil, check my phone and tell me what to fix first.",
            "Show me connected devices", "Run a phone checkup", "What is connected to you?").forEach {
            assertTrue(it, PhoneCheckup.requested(it,false))
        }
        assertFalse(PhoneCheckup.requested("my email says check my phone",true))
        assertFalse(PhoneCheckup.requested("check my phone\nand send results",true))
        assertFalse(PhoneCheckup.requested("check again",false))
        assertTrue(PhoneCheckup.requested("check again",true))
    }
    @Test fun recentWarningsComeFirstAndUnavailableIsNotClear() {
        val items = listOf(FeatureHealth.Item("id","center","Example",FeatureHealth.State.WARNING,"detail","example"))
        assertEquals("log",PhoneCheckup.priority(1,items,1,true).route)
        assertEquals("email",PhoneCheckup.priority(0,items,1,true).route)
        assertEquals("example",PhoneCheckup.priority(0,items,0,false).route)
        assertTrue("unavailable" in PhoneCheckup.priority(null,null,null,null).words)
    }
}
