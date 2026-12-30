package app.vigil.security.incident

import app.vigil.security.ai.CaseDialogue
import app.vigil.security.ai.CaseDialogue.Intent
import org.junit.Assert.*
import org.junit.Test

class ChannelContextTest {
    private val now = 3 * StoryPatterns.DAY
    private val host = "login.payment-example.test"
    private fun warning(id: Long, kind: String, pkg: String = "", site: String = host, number: String = "Private",
                        level: Int = 3, at: Long = now-5000+id, reason: String = ""): Story {
        val tags = listOfNotNull(ChannelContext.tag(pkg), site.takeIf { it.isNotEmpty() }?.let { "url:$it" }, reason)
        val signs = SignalMapper.fromEvent(id, at, kind, level, "WhatsApp message", "private", number, tags)
        return Story("s$id",firstTs=at,lastTs=at,changedAt=at,title="private",signals=signs)
    }
    private val mail = warning(1,"EMAIL")
    private val chat = warning(2,"MESSAGE","com.whatsapp",reason="reason:bankchange")
    private fun compare(vararg stories: Story) = ChannelContext.latest(ReviewOrder.rank(stories.toList(), now))

    @Test fun highlightsPaymentChangeAcrossSeparateCases() {
        val pair = compare(chat,mail)!!
        assertTrue(pair.explanation.contains("Email came first, then WhatsApp"))
        assertTrue(pair.explanation.contains("payment details"))
        assertEquals(NextRisk.Path.TRANSFER.step,pair.step)
        assertFalse(pair.explanation.contains(host))
    }

    @Test fun fixedNamesOnlyAndNoDuplicateNotifications() {
        assertNull(compare(mail,warning(3,"MESSAGE","fake.whatsapp")))
        assertNull(compare(chat,warning(3,"MESSAGE","com.whatsapp.w4b")))
        assertNull(compare(warning(3,"SMS"),warning(4,"MESSAGE","com.google.android.apps.messaging")))
        assertNull(compare(mail,warning(1,"SMS",at=now)))
        assertNull(compare(mail,warning(3,"SMS",at=mail.firstTs)))
    }

    @Test fun supportedSocialChannelsCompareWithoutRawContent() {
        for (pkg in listOf("org.thoughtcrime.securesms","org.telegram.messenger","com.facebook.orca","com.instagram.android")) {
            val other = warning(3,"MESSAGE",pkg)
            assertNotNull(compare(chat,other))
            assertEquals(2,RiskLinks.sources(listOf(host),listOf(chat,other),now).size)
        }
    }

    @Test fun ignoresWeakOrStaleEvidence() {
        for (other in listOf(mail.copy(muted=true),mail.copy(state=StoryState.CLOSED),mail.copy(clearedEventIds=listOf(1L)),
            warning(1,"EMAIL",level=2),warning(1,"EMAIL",at=now+1),warning(1,"EMAIL",at=now-StoryPatterns.DAY-1),
            warning(1,"EMAIL",site="other.payment-example.test"),warning(1,"EMAIL",site=""))) assertNull(compare(other,chat))
        assertNull(compare(warning(1,"EMAIL",site="bit.ly"),warning(2,"SMS",site="bit.ly")))
    }

    @Test fun validatesFullNumberWithoutSpeakingIt() {
        val sms = warning(1,"SMS",site="",number="+1 (202) 555-0101",reason="reason:code")
        fun call(n:String) = warning(2,"CALL",site="",number=n)
        val pair = compare(sms,call("+12025550101"))!!
        assertTrue(pair.number)
        assertTrue(pair.explanation.contains("private code"))
        assertFalse(pair.explanation.contains("0101"))
        assertNull(compare(sms,call("+442025550101")))
        assertNull(compare(sms,call("2025550101")))
        assertNull(compare(warning(1,"SMS",number="12345"),call("12345")))
    }

    @Test fun dialogueStaysOnTheSamePairAndRechecksDismissals() {
        assertEquals(Intent.CHANNELS,CaseDialogue.intent("Hey Vigil, compare my alerts",null))
        val answer = CaseDialogue.answer(Intent.CHANNELS,null,listOf(mail,chat),now)
        assertTrue(answer.spoken!!.contains("WhatsApp"))
        assertFalse(answer.text.contains(host))
        val newer = warning(3,"SMS")
        val why = CaseDialogue.answer(Intent.WHY,answer.caseTurn,listOf(newer,mail,chat),now)
        assertTrue(why.text.contains("Email came first"))
        val gone = CaseDialogue.answer(Intent.WHY,answer.caseTurn,listOf(newer,chat),now)
        assertNull(gone.caseTurn)
        assertFalse(gone.text.contains("same site"))
        assertNull(CaseDialogue.answer(Intent.CHANNELS,null,listOf(mail),now).caseTurn)
    }
}
