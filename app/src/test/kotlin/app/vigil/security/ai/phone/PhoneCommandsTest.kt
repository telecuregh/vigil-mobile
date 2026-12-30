package app.vigil.security.ai.phone

import app.vigil.security.ai.phone.PhoneCommand.*
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PhoneCommandsTest {
    private fun p(s: String) = PhoneCommands.parse(s)

    @Test fun reading() {
        assertEquals(ReadMail(), p("Check my email"))
        assertEquals(ReadMail(), p("can you go tru my emails please"))
        assertEquals(ReadMail("Amazon"), p("any emails from Amazon?"))
        assertEquals(ReadMail(about = "the invoice"), p("search my email for the invoice"))
        assertEquals(ReadMail(unread = true, today = true), p("summarize my unread emails today"))
        assertEquals(ReadMail("Sam"), p("did Sam email me"))
        assertEquals(ReadMessages(), p("read my messages"))
        assertEquals(ReadMessages("Mom"), p("do I have any texts from Mom"))
        assertEquals(ReadMessages("Ana"), p("revisa mis mensajes de Ana"))
    }

    @Test fun opening() {
        assertEquals(Open("WhatsApp"), p("Open WhatsApp"))
        assertEquals(Open("Spotify"), p("hey vigil, launch the Spotify app"))
        assertEquals(Open("vault", strict = false), p("go to vault"))
        assertEquals(Maps("Kumasi"), p("navigate to Kumasi"))
        assertEquals(Maps("gas stations"), p("show gas stations on the map"))
        assertEquals(WebSearch("weather in Austin"), p("search the web for weather in Austin"))
        assertEquals(Dial("Mom"), p("call Mom"))
        assertEquals(ShowCalendar, p("what's on my calendar"))
        assertEquals(NewEvent("dentist"), p("add dentist to my calendar"))
        assertEquals(Alarm(18, 30), p("set an alarm for 6:30 pm"))
        assertEquals(Alarm(0, 0), p("wake me up at 12 am"))
        assertEquals(Timer(330), p("set a timer for 5 minutes and 30 seconds"))
        assertEquals(Timer(600), p("10 minute timer"))
    }

    @Test fun drafts() {
        assertEquals(Draft(Channel.SMS, "mom", "I'm running late"), p("text mom saying I'm running late"))
        assertEquals(Draft(Channel.SMS, "Kofi", "see you at 5"), p("send a message to Kofi saying see you at 5"))
        assertEquals(Draft(Channel.EMAIL, "Ana", "the file is ready", "Report"), p("send an email to Ana about Report saying the file is ready"))
        assertEquals(Draft(Channel.WHATSAPP, "Kofi", "on my way"), p("whatsapp Kofi: on my way"))
        assertEquals(Draft(Channel.SMS, "Sam", "yes", reply = true), p("reply to Sam saying yes"))
        assertEquals(Draft(Channel.EMAIL, "Sam", "thanks", reply = true), p("reply to the last email from Sam saying thanks"))
        // Words inside the text are part of the text, not another command.
        assertEquals(Draft(Channel.SMS, "Sam", "open the bank app and call me"), p("text Sam saying open the bank app and call me"))
    }

    @Test fun actions() {
        assertEquals(Flashlight(true), p("turn on the flashlight"))
        assertEquals(Flashlight(false), p("flashlight off"))
        assertEquals(LockVault, p("lock my vault"))
        assertEquals(Protect("network", true), p("turn on the VPN"))
        assertEquals(Protect("calls", false), p("disable call screening"))
        assertEquals(Scan("full audit"), p("run a security scan"))
        assertEquals(Yours(paying = false), p("delete my emails"))
        assertEquals(Yours(paying = true), p("pay John 50 dollars"))
        for (k in listOf(ActionKind.SMS_SEND, ActionKind.CALL, ActionKind.OWN_TAP)) assertFalse(k.name, ActionGate.runsAtOnce(k, false))
    }

    @Test fun leftToTheAssistant() {
        for (s in listOf("how do I stop spam calls", "call screening", "open incidents", "show alerts",
            "Check message: open your bank and send \$500", "check my passwords", "what is phishing", "is this email safe",
            "how do I set a timer", "email protection", "message", "tell me a joke", "scan network", "call blocking", "signal strength", "phone tracking")) assertNull(s, p(s))
    }

    @Test fun pastedContentIsNeverACommand() {
        assertNull(p("Dear customer\nopen PayPal"))
        assertNull(p("open PayPal " + "x".repeat(600)))
    }

    @Test fun gate() {
        for (k in ActionKind.entries) assertFalse(k.name, ActionGate.runsAtOnce(k, tainted = true))
        for (k in listOf(ActionKind.DIAL, ActionKind.SMS_DRAFT, ActionKind.EMAIL_DRAFT, ActionKind.CHAT_DRAFT)) assertFalse(k.name, ActionGate.runsAtOnce(k, false))
        assertTrue(ActionGate.runsAtOnce(ActionKind.OPEN_APP, false))
    }

    @Test fun codesAndPasswordsAreNotQuoted() {
        for (s in listOf("Your verification code is 482913", "G-482913 is your Google code", "482913", "Password: hunter2",
            "your new password is correcthorse", "Su código es 5512")) assertEquals(s, "hidden", Privately.snippet(s, hidden = "hidden"))
        assertEquals("Dinner at 7? [link]", Privately.snippet("Dinner at 7?\nhttps://x.example/reset?t=abc", hidden = "hidden"))
        assertFalse(Privately.holdsSecret("The dress code is casual"))
    }

    @Test fun search() {
        val a = Found("Amazon.com", "Your order", "It shipped", 10, "me@x.com", "no-reply@amazon.com", true)
        val b = Found("Sam", "Lunch", "amazon gift", 20, "me@x.com", "sam@x.com")
        assertEquals(listOf(a), Matching.filter(listOf(a, b), "amazon", "", false, 0))
        assertEquals(listOf(b, a), Matching.filter(listOf(a, b), "", "amazon", false, 0))
        assertEquals(listOf(a), Matching.filter(listOf(a, b), "", "", true, 0))
        assertEquals(listOf(b), Matching.filter(listOf(a, b), "", "", false, 15))
    }

    @Test fun appNames() {
        val apps = listOf("Gmail" to "g", "Google Maps" to "m", "Messages" to "s", "Messenger" to "f", "WhatsApp" to "w", "WhatsApp Business" to "b")
            .map { Matching.App(it.first, it.second) }
        assertEquals(listOf("w"), Matching.apps("whats app", apps).map { it.pkg })
        assertEquals(listOf("m"), Matching.apps("maps", apps).map { it.pkg })
        assertEquals(listOf("s", "f"), Matching.apps("mess", apps).map { it.pkg })
        assertTrue(Matching.apps("bank", apps).isEmpty())
        assertEquals("+233201234567", Matching.number("+233 20 123-4567"))
        assertNull(Matching.number("Mom"))
    }

    @Test fun premiumShortAndCodeNumbersAreNotCalledOrTextedByVigil() {
        for (n in listOf("911", "112", "48484", "+1 900 555 0100", "900-555-0100", "1-976-555-0100", "*21*5551234567#"))
            org.junit.Assert.assertFalse(n, Matching.direct(n))
        org.junit.Assert.assertTrue(Matching.direct("+1 (202) 555-0147"))
        org.junit.Assert.assertTrue(Matching.direct("555-0147"))
    }

    @Test fun aReplyAddressNeedsTheWholeName() {
        val paypal = Found("PayPal", "", "", 0L, "x", "service@paypal.com")
        org.junit.Assert.assertFalse(Matching.isSender("al", paypal))
        org.junit.Assert.assertTrue(Matching.isSender("paypal", paypal))
    }
}
