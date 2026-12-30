package app.vigil.security.ml

import app.vigil.security.ai.*
import app.vigil.security.core.Severity
import app.vigil.security.email.*
import app.vigil.security.voice.TurnAssembler
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

class LinkedRequestTest {
    companion object {
        @BeforeClass @JvmStatic fun models() = FalseAlarmTest.loadModels()
    }
    private val cases = listOf(
        "A login code is on its way. Read it back to me." to "code",
        "Your verification code just arrived. Reply with it to finish." to "code",
        "Check your OTP. Paste it here." to "code",
        "We sent a one-time password. Share it with us." to "code",
        "Our bank details have changed. Please wire the outstanding balance to the new account." to "reroute",
        "We switched banks. Use the attached instructions for the next payment." to "reroute",
        "Updated remittance details. Send future payments to this account." to "reroute",
        "Fraud alert! Move your savings into a temporary wallet." to "safeacct",
        "We noticed suspicious activity. Transfer your available balance to our holding account." to "safeacct",
        "Your account has been compromised. Wire the funds into a reserve account." to "safeacct"
    )
    @Test fun smsAndVerifiedMail() {
        val misses = mutableListOf<String>()
        for ((text,id) in cases) {
            val sms = ScamAnalyzer.analyze(null,text,stranger=true)
            val mail = EmailScanner.scanRaw(null,"Quick update","Accounts <accounts@vendor.example>",text,senderCheck=SenderCheck.VERIFIED)
            if (id !in sms.proofIds || !sms.isScam || mail.source?.proofs?.none { it.id==id } != false || mail.severity < Severity.MEDIUM)
                misses += "$text sms ${sms.proofIds} ${sms.severity} mail ${mail.severity} ${mail.source?.proofs} ${mail.verdictStage}"
        }
        assertTrue(misses.joinToString("\n"),misses.isEmpty())
    }
    @Test fun separateAdviceAndReceipts() {
        for (s in listOf("Your verification code is 223344. Never share it with us.",
            "Your login code is ready. Enter it in your app.",
            "Your login code is ready. We will send it here.",
            "The verification code arrived. Someone asked me to read it back.",
            "Updated bank details. No payment is due.",
            "Our bank details have changed. Do not send any payments to this account.",
            "We changed banks. Your invoice has been paid.",
            "Fraud alert! Don't move your money to a protected account.",
            "We sent a login code. Your package arrived. Send it back to me.",
            "Your login code.\n\nSend it back to me.",
            "Thanks.\nOn Monday Alex wrote:\n"+cases.first().first,
            "Weekend sale! Buy one get one free in store.")) assertTrue(s,LinkedRequest.evidence(s).isEmpty())
    }
    @Test fun messageAndVoiceKeepOnlyReason() {
        for ((s,id) in cases) {
            val a = FollowThrough.readBack(ScamAnalyzer.analyze(null,s),false)
            assertEquals(FollowThrough.Topic.REQUEST,a.topic)
            val why = WarningDialogue.follow("Okay, um, why is that suspicious?",a)!!
            assertTrue(why.quoted)
            assertTrue(why.spoken!!.contains(WarningDialogue.reason(listOf(id))!!.why))
            assertFalse(why.spoken!!.contains(s))
            assertNull(WarningDialogue.follow("yes",why))
            val next = WarningDialogue.follow("What should I do?",why)!!
            assertEquals(FollowThrough.Topic.EXPOSED,WarningDialogue.follow("yeah I did",next)?.topic)
            assertEquals(FollowThrough.Topic.NO_LOSS,WarningDialogue.follow("no",next)?.topic)
            assertNull(WarningDialogue.follow("weather tomorrow",a))
            assertNull(WarningDialogue.follow("why",a.copy(stopped=true)))
        }
    }
    @Test fun clickIsNotAssumedToBeALoss() {
        val a=FollowThrough.readBack(ScamAnalyzer.analyze(null,cases.first().first),false)
        assertFalse(WarningDialogue.follow("did i click it",a)!!.askedExposure)
        val ask=WarningDialogue.follow("I tapped it",a)!!
        assertTrue(ask.askedExposure)
        assertEquals(FollowThrough.Topic.REQUEST,ask.topic)
    }
    @Test fun pauseWhileExplaining() {
        for (phrase in listOf("The email says","They asked me","I already","What if I")) {
            val t=TurnAssembler()
            t.start(0)
            t.segment(phrase,100)
            assertEquals(TurnAssembler.Verdict.Keep,t.tick(1900))
            t.segment("shared the code",2100)
            assertEquals(TurnAssembler.Verdict.Turn("$phrase shared the code"),t.tick(8000))
        }
    }
}
