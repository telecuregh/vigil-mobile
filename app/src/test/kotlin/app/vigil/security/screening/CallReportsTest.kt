package app.vigil.security.screening

import app.vigil.security.core.*
import app.vigil.security.knowledge.PhoneFactsText
import app.vigil.security.callerid.PublicCallReports
import java.io.File
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.time.LocalDate
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class CallReportsTest {
    private val number = "+12025550144"
    private val today = LocalDate.parse("2027-01-01")
    private val now = 1800000000000L
    private val quiet = NumberVerdict(number,Severity.INFO,listOf("Unknown number, no local red flags"),false,0f)
    private fun event(sev: Severity, title: String, n: String = number) =
        SecurityEvent(17L,now,EventKind.SMS,sev,title,"",n)
    private fun voice(count: Int) = VoiceReports(count,0,0,0,today.minusDays(2))
    private fun blob():ByteArray {
        val key = MessageDigest.getInstance("SHA-256").digest(number.toByteArray()).copyOf(12)
        return ByteBuffer.allocate(34).putInt(0x534c5631).putInt(today.toEpochDay().toInt()).putInt(1)
            .put(key).putShort(3).putShort(0).putShort(0).putShort(0)
            .putShort(today.minusDays(2).toEpochDay().toShort()).array()
    }
    @Test fun exactOnlyAndExpires() {
        val index = VoiceIndex(blob())
        assertEquals(voice(3),index.match(number,today))
        for (n in listOf("+12025550145","2025550144","+442025550144",number+"0","")) assertNull(index.match(n,today))
        assertNull(index.match(number,today.minusDays(1)))
        assertNull(index.match(number,today.plusDays(121)))
        assertTrue(runCatching { VoiceIndex(blob().copyOf(29)) }.isFailure)
        val actual = VoiceIndex(File("src/main/assets/fcc-voice.bin").readBytes())
        assertTrue(actual.size > 50000)
        assertNull(actual.match(number,today))
    }
    @Test fun categoriesStaySeparateFromFraudAndCannotAutoReject() {
        val single = CallReports.summarize(number,voice(1),emptyList(),now)!!
        assertEquals("Robocall reported",single.headline)
        assertFalse(single.caution)
        assertEquals(Severity.INFO, CallReports.apply(quiet,single).severity)
        val several = CallReports.summarize(number,voice(20),emptyList(),now)!!
        assertEquals(Severity.MEDIUM,CallReports.apply(quiet,several).severity)
        assertEquals(quiet.copy(inContacts=true),CallReports.apply(quiet.copy(inContacts=true),several))
        assertEquals(quiet.copy(severity=Severity.CRITICAL),CallReports.apply(quiet.copy(severity=Severity.CRITICAL),single))
        assertEquals("Unwanted call reported",CallReports.summarize(number,VoiceReports(0,0,0,4,today),emptyList(),now)?.headline)
        assertNull(CallReports.summarize(number,null,emptyList(),now))
        val answer = PhoneFactsText.number(number,0,emptyList(),false,false,null,emptyList(),now,{"now"},callReport=single)
        assertTrue("Robocall reported" in answer.text && "1 FCC complaint" in answer.text)
        assertFalse("Unknown caller" in answer.text || "No local warnings" in answer.text)
    }
    @Test fun onlyRecentMatchingScreenedTextsCanIdentifyMarketingAndWarningsWin() {
        val promo = event(Severity.INFO,"SMS appears promotional")
        val high = event(Severity.HIGH,"SMS flagged: prior warning")
        fun check(vararg events: SecurityEvent) = CallReports.summarize(number,null,events.toList(),now)
        assertEquals("Possible marketing",check(promo)?.headline)
        assertEquals("Possible scam",check(promo,high)?.headline)
        assertNull(check(promo.copy(source="+12025550145"),promo.copy(kind=EventKind.CALL),
            promo.copy(source="+442025550144"),promo.copy(ts=now-91L*86400000),high.copy(ts=now+1),
            promo.copy(tags=listOf(EventLog.TAG_READ_ON_SCREEN)),high.copy(title="SMS code received")))
        assertNull(CallReports.summarize("+442025550144",null,listOf(promo),now))
    }
    @Test fun noReportAndNoResponseAreDistinct() {
        fun lookup(category:String, web:Int, app:Int = 0, verified:Boolean = false) =
            PublicCallReports.parse(buildJsonObject {
                put("webCategory",category); put("webReports", web); put("appReports",app)
                put("callerReports",0); put("fcc",0); put("reviewed",verified)
            })
        val record = PublicCallReports.parse(buildJsonObject {
            put("webReports",0); put("appReports",0); put("callerReports",0); put("fcc",34); put("reviewed",false)
            put("voice",buildJsonObject { put("total",1); put("type","robocall") })
        })!!
        assertEquals("Robocall reported",record.headline)
        assertTrue(record.voiceOnly && !record.caution && !record.scam)
        assertFalse("34" in record.detail)
        assertNull(lookup("fraud",0))
        assertTrue(runCatching { PublicCallReports.parse(buildJsonObject {}) }.isFailure)
        assertEquals("Telemarketing reported",lookup("telemarketing",1)?.headline)
        assertEquals("Scam reported",lookup("fraud",1)?.headline)
        assertEquals("Scam reported",lookup("telemarketing",1,1)?.headline)
        assertEquals("Scam report verified",lookup("",0,1,true)?.headline)
    }
}
