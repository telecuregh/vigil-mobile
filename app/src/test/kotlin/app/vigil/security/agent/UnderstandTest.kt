package app.vigil.security.agent

import app.vigil.security.ai.phone.PhoneCommand
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UnderstandTest {
    private val apps = setOf("youtube", "whatsapp", "doordash", "chrome", "maps", "instagram", "amazon")
    private fun p(s: String) = Understand.parse(s, apps)
    private fun one(s: String) = p(s)?.singleOrNull()
    private fun toggle(name: String, on: Boolean) = Request.Act(AgentStep.Toggle(name, on))

    @Test fun switchesInManyWords() {
        assertEquals(toggle("wifi", false), one("can you switch my wifi off"))
        assertEquals(toggle("wifi", false), one("Could you please turn off the Wi-Fi for me?"))
        assertEquals(toggle("bluetooth", true), one("hey vigil, enable bluetooth"))
        assertEquals(toggle("airplane", true), one("put my phone on airplane mode"))
        assertEquals(toggle("dnd", true), one("turn do not disturb on"))
        assertEquals(toggle("mobile_data", false), one("kill the mobile data"))
        assertEquals(toggle("dark_mode", true), one("switch to dark mode"))
        assertEquals(toggle("battery_saver", true), one("i need you to turn on low power mode"))
        assertEquals(toggle("location", false), one("location off"))
        assertEquals(Request.Phone(PhoneCommand.Flashlight(false)), one("kill the flashlight"))
    }

    @Test fun compound() {
        assertEquals(listOf(toggle("bluetooth", true), Request.Act(AgentStep.OpenApp("youtube"))), p("turn bluetooth on and open youtube"))
        assertEquals(listOf(toggle("wifi", true), toggle("bluetooth", true)), p("turn on wifi and bluetooth"))
        assertEquals(listOf(toggle("wifi", false), Request.Act(AgentStep.Level("media", 30))), p("turn off wifi then set the volume to 30%"))
        assertEquals(Request.Search("salt and pepper", false), one("search the web for salt and pepper"))
    }

    @Test fun levels() {
        assertEquals(Request.Act(AgentStep.Level("media", 50)), one("set volume to 50 percent"))
        assertEquals(Request.Act(AgentStep.Level("brightness", 100)), one("brightness to max"))
        assertEquals(Request.Act(AgentStep.Level("ring", 0)), one("mute my phone"))
        assertEquals(Request.Act(AgentStep.Level("media", 100)), one("turn the volume all the way up"))
        assertTrue(one("turn up the volume") is Request.Unclear)
        assertTrue(one("set volume to 500") is Request.Unclear)
    }

    @Test fun alertsAndBrowser() {
        for (s in listOf("check my alerts", "any new notifications", "what did I miss", "show me my recent alerts"))
            assertEquals(s, Request.Alerts, one(s))
        assertEquals(Request.Search("cheap flights to Accra", true), one("search the web for cheap flights to Accra and tell me what it says"))
        assertEquals(Request.Search("weather", false), one("google weather"))
        assertEquals(Request.Site("https://bbc.com", false), one("open bbc.com"))
        assertEquals(Request.ReadPage, one("what does this page say"))
        assertEquals(Request.Follow("contact us"), one("click on the contact us link"))
        assertTrue(one("tap the first result") is Request.Goal)
    }

    @Test fun tasksInsideApps() {
        assertEquals("https://www.youtube.com/results?search_query=lofi", (one("open youtube and search for lofi") as Request.Web).start)
        assertEquals("https://www.youtube.com/results?search_query=cooking+videos", (one("search youtube for cooking videos") as Request.Web).start)
        assertEquals(Request.Goal("order a burger on doordash"), one("order a burger on doordash"))
        assertEquals(Request.Goal("check my ebay bids"), one("task: check my ebay bids"))
    }

    @Test fun laterAndSaved() {
        assertEquals(Request.Later("turn off wifi", When.Daily(23 * 60)), one("turn off wifi every night at 11"))
        assertEquals(Request.Later("check my alerts", When.Daily(8 * 60)), one("every day at 8am check my alerts"))
        assertEquals(Request.Later("turn off bluetooth", When.In(20)), one("turn off bluetooth in 20 minutes"))
        assertEquals(Request.Later("turn on dnd", When.At(22 * 60)), one("turn on dnd at 10 pm"))
        assertTrue(one("turn on dnd at 10") is Request.Unclear)
        assertEquals(Request.Save("morning", "check my alerts"), one("save task morning: check my alerts"))
        assertEquals(Request.RunSaved("morning"), one("run task morning"))
        assertEquals(Request.ListTasks, one("show my tasks"))
    }

    @Test fun olderCommandsAndQuestionsKeepTheirPath() {
        for (s in listOf("check my email", "any new email", "open youtube", "set an alarm for 6:30 pm", "call Mom",
            "how do I turn off wifi", "is bluetooth on", "don't turn off my wifi", "turn on call screening",
            "add lunch at 12 pm to my calendar", "text Sam saying turn off wifi and open youtube", "what is a phishing scam"))
            assertNull(s, p(s))
    }

    @Test fun pastedTextIsNeverACommand() {
        assertNull(p("turn off wifi\nand bluetooth"))
        assertNull(p("turn off wifi " + "x".repeat(600)))
    }

    @Test fun guardsAreNeverTurnedOff() {
        for (s in listOf("turn off play protect", "disable my screen lock", "can you turn accessibility off", "give TikTok accessibility access"))
            assertTrue(s, one(s) is Request.Refuse)
    }

    @Test fun guessOnlyForControlOrders() {
        assertTrue(Understand.worthGuessing("make my phone stop ringing"))
        assertTrue(!Understand.worthGuessing("how does wifi work"))
    }
}
