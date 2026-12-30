package app.vigil.security.ai.phone

import app.vigil.security.core.Severity
import app.vigil.security.ml.*
import org.junit.Assert.*
import org.junit.Test

class SmsHistoryTest {
    private fun sms(date:Long, body:String, number:String="12345") = Found("Sam","",body,date,"SMS",number)
    @Test fun historyIsScopedAndAmountsAreComparable() {
        val inbox = listOf(sms(1,"Your laundry is ready for collection."), sms(2,"Your laundry is ready. Amount GHS 40."),
            sms(3,"Hello, your clothes are ready. GHS 45."),sms(4,"Your laundry is ready. Amount GHS 80.","55555"))
        val now = sms(5,"Your laundry is ready. Amount GHS 50.")
        val summary = SmsHistory.describe(now,inbox,false)
        assertTrue(summary, "Up GHS 5.00" in summary && "inbox: 3" in summary)
        assertFalse(SmsHistory.describe(now,inbox,null).contains("saved contact"))
        val history = listOf(sms(1,"Your 5 GB bundle renewed for $10. Valid for 30 days."), sms(2,"5 GB renewed. $10 deducted. Valid for 30 days."))
        val next = sms(3,"Next renewal: $12 for 5 GB. Valid for 30 days.")
        assertTrue("+20.0%" in SmsHistory.describe(next,history,null))
        assertFalse("20.0%" in SmsHistory.describe(next.copy(body=next.body.replace("5 GB","6 GB")),history,null))
        assertEquals(PhoneCommand.ReadMessages("Daniel"),PhoneCommands.parse("Compare my texts from Daniel"))
    }
    @Test fun savedContactsAreNotExempt() {
        FreshMessagesTest.load()
        val wallet = listOf(sms(1,"Payment of $8 complete. Ref 201."),sms(2,"Payment of $12 complete. Ref 307."))
        val code = sms(3,"Reply with your verification code to cancel a pending payment.")
        assertTrue("private" in SmsHistory.describe(code,wallet,false))
        val past = listOf(sms(1,"Are you coming to work?"),sms(2,"Let's meet for lunch."),sms(3,"Have you finished the report?"))
        val urgent = sms(4,"Send me GHS 2,000 immediately. Don't call me.")
        assertTrue("Confirm independently" in SmsHistory.describe(urgent,past,true))
        val back = sms(1,"Hello, I mistakenly sent money to your account. Please send it back immediately.")
        for (m in listOf(urgent,code,back)) {
            val v = ScamAnalyzer.analyze(null,m.body,stranger=m!=urgent)
            assertTrue(m.body+" "+v.evidence,v.severity>=Severity.MEDIUM)
        }
    }
}
