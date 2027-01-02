package app.vigil.security.email.memory

import org.junit.Assert.*
import org.junit.Test

class MailFollowUpTest {
    private val current = MailItem("new","me@example.org","Club","club@example.org","","Verify your email","Please complete registration", 4000000000L)
    private val prior = current.copy(id="old", at=current.at-86400000L,subject="Welcome",body="Registration started")
    private val sent = prior.copy(sent=true, providerSent=true, address=current.account, to="Club <club@example.org>")
    private fun note(vararg items: MailItem) = MailFollowUp.describe(current,items.toList())

    @Test fun exactAddressContextDoesNotNeedASubjectOrConferTrust() {
        assertTrue(MailFollowUp.addressHistory(current,listOf(sent)).contains("Sent history"))
        assertTrue(MailFollowUp.addressHistory(current,listOf(prior)).contains("Earlier mail"))
        for (unrelated in listOf(sent.copy(providerSent=false), sent.copy(account="work@example.org"),
            prior.copy(at=current.at),prior.copy(address="other@example.org"),prior.copy(at=1))) {
            assertEquals("",MailFollowUp.addressHistory(current,listOf(unrelated)))
        }
        assertEquals("",MailFollowUp.addressHistory(current,emptyList()))
    }

    @Test fun distinguishesSentFromReceived() {
        assertTrue(note(sent).contains("Sent folder"))
        assertTrue(note(prior).contains("from this address"))
        assertTrue(note(sent,prior).contains("Sent and received"))
        assertTrue(note(sent,prior).contains("does not confirm"))
    }

    @Test fun noInferenceFromUnrelatedOrUnverifiedHistory() {
        for (m in listOf(sent.copy(providerSent=false), sent.copy(account="work@example.org"),
            sent.copy(to="\"club@example.org\" <other@example.org>"), prior.copy(risk=1),
            prior.copy(at=current.at), prior.copy(at=1), prior.copy(address="new@example.org"),
            prior.copy(body="Sale tomorrow"), prior.copy(account="work@example.org"))) {
            assertTrue(note(m).contains("no matching"))
        }
    }

    @Test fun specificRequestMatchesReplySubjectOnly() {
        val request = current.copy(subject="Re: Renovation plans",body="Please review the changes")
        assertTrue(MailFollowUp.describe(request,listOf(sent.copy(subject="Renovation plans"))).contains("Sent folder"))
        assertEquals("", MailFollowUp.describe(request,listOf(sent)))
        assertEquals("", MailFollowUp.describe(request.copy(body="Monthly news"),listOf(sent.copy(subject="Renovation plans"))))
    }

    @Test fun providerFlagSurvivesStorage() {
        val codec=MailCodec(ByteArray(32))
        for (item in listOf(sent,prior,sent.copy(attached=false),prior.copy(attached=true)))
            assertEquals(item,codec.open(item.id,item.at,false,codec.seal(item)))
    }
}
