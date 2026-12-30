package app.vigil.security.agent

import app.vigil.security.ai.phone.ScreenCommand
import app.vigil.security.ai.phone.ScreenCommands
import org.junit.Assert.*
import org.junit.Test

class WebTasksTest {
    private val apps = setOf("chrome", "gmail", "youtube", "samsung internet", "messages", "settings", "whatsapp", "amazon shopping", "maps", "google")
    private fun web(s: String) = Understand.parse(s, apps)?.singleOrNull() as? Request.Web

    @Test fun opensTheBrowser() {
        for (s in listOf("open the browser", "can you open my browser", "open browser", "open internet", "use the browser", "browse the web", "open a new tab"))
            assertEquals(s, "" to false, web(s)?.let { it.start to it.plan })
        assertNull(Understand.parse("open chrome", apps))
        assertNull(Understand.parse("open google chrome", apps))
    }

    @Test fun searchesASite() {
        assertEquals("https://www.amazon.com/s?k=headphones", web("go to amazon.com and search for headphones")?.start)
        assertEquals("https://www.amazon.com/s?k=iphone+cases", web("open chrome and find iphone cases on amazon")?.start)
        assertEquals("https://www.cnn.com/", web("visit cnn")?.start)
        web("search amazon for headphones and add the cheapest to my cart")!!.let { assertTrue(it.plan); assertEquals("https://www.amazon.com/s?k=headphones", it.start) }
    }

    @Test fun jobsStartOnResults() {
        for (s in listOf("find me a hotel in new york", "book a flight to accra", "order pizza", "use my browser to find cheap flights to accra", "surf the internet for jobs"))
            assertTrue(s, web(s)?.plan == true && web(s)!!.start.startsWith(AgentSafety.SEARCH_BASE))
        assertTrue(Understand.parse("log in to my email and read the newest one", apps)?.single() is Request.Goal)
    }

    @Test fun leavesOtherWordsAlone() {
        for (s in listOf("find my phone", "look for scams in my texts", "what is a browser", "how do i book a flight", "order of operations", "look for hidden cameras",
            "who are you", "tell me a joke", "find the password for netflix", "find me the photo from friday"))
            assertNull(s, web(s))
    }

    @Test fun signIn() {
        for (s in listOf("log in to my email", "login my emails", "sign me in to my email", "log into my gmail", "open the browser and login to my email"))
            assertTrue(s, ScreenCommands.parse(s) is ScreenCommand.SignIn)
    }

    @Test fun enterOnlyInSearchBoxes() {
        fun n(hint: String, id: String = "") = UiNode(0, hint = hint, viewId = id, editable = true)
        assertTrue(ControlRules.searchBox(n("", "com.android.chrome:id/url_bar")))
        assertTrue(ControlRules.searchBox(n("Search Amazon")))
        for (h in listOf("Message", "Add a comment", "Reply", "Search or send message", "")) assertFalse(h, ControlRules.searchBox(n(h)))
        assertFalse(ControlRules.searchBox(n("Search").copy(password = true)))
    }
}
