package app.vigil.security.ai

import app.vigil.security.money.*
import app.vigil.security.voice.WakePhrase
import org.junit.Assert.*
import org.junit.Test
import java.time.LocalDate

class ForecastTest {
    private val today=LocalDate.of(2028,2,28)
    private fun item() = MoneyHub.items(listOf(Subscription("PrivateService",today.toString(),
        Milestone.BILL,"PrivateSource",price=1199,currency="GHS")),emptyList(),emptyList(),today).single()

    @Test fun voiceAndFollowUps() {
        val rest=WakePhrase.match("Hey Vigil, predict my security risks")!!.rest
        val risk=Forecast.intent(rest)!!
        assertEquals(Forecast.Topic.RISKS,risk.topic)
        assertEquals(Forecast.Topic.BOTH,Forecast.intent("Predict my security risks and upcoming payments")?.topic)
        val bills=Forecast.intent("what about payments",risk)!!
        assertEquals(Forecast.Topic.PAYMENTS,bills.topic)
        assertEquals(30,Forecast.intent("what about the next 30 days",bills)?.days)
        assertEquals(30,Forecast.intent("forecast my bills for the next thirty days")?.days)
        assertNull(Forecast.intent("what about payments"))
        assertNull(Forecast.intent("show me my subscriptions"))
        assertNull(Forecast.intent("what are scams"))
        assertNull(Forecast.intent("Pay my bills"))
        assertNull(Forecast.intent("check this email predict my bills"))
    }
    @Test fun separateAmountsAndNoPrivateSpeech() {
        val a=item()
        val answer=Forecast.payments(listOf(a,a.copy(currency="USD"),a.copy(price=null),
            a.copy(currency=""),a.copy(price=1)),today,7)
        assertTrue(answer.text.contains("GHS 12.00"))
        assertTrue(answer.text.contains("USD 11.99"))
        assertTrue(answer.text.contains("currency for 2"))
        assertFalse(answer.text.contains("Private"))
        assertFalse(answer.spoken!!.contains("USD"))
        assertTrue(answer.quoted)
    }
    @Test fun filterUnreliableDates() {
        val a=item()
        val due=a.next!!
        val others=Status.values().filter { it!=Status.ACTIVE }.map { a.copy(status=it) }+
            listOf(a.copy(next=null),a.copy(next=due.copy(kind=Milestone.END)),
                a.copy(next=due.copy(date=today.minusDays(1))),a.copy(next=due.copy(date=today.plusDays(7))))
        assertTrue(Forecast.payments(others,today,7).text.contains("no upcoming"))
        assertTrue(Forecast.payments(others,today,30).text.contains("1 possible payment"))
        assertTrue(Forecast.payments(emptyList(),today,7).text.contains("don't have"))
    }
    @Test fun actualRecurringRecordsForecastAcrossLeapDay() {
        val charges=listOf("2023-11-30","2023-12-30","2024-01-30").map { Charge("Service",800,"EUR",it,"receipt") }
        val at=LocalDate.of(2024,2,28)
        val items=MoneyHub.items(emptyList(),charges,emptyList(),at)
        val reply=Forecast.payments(items,at,7)
        assertTrue(reply.text,reply.text.contains("2024-02-29 (estimated)"))
        assertTrue(reply.text.contains("EUR 8.00"))
        assertTrue(MoneyHub.items(emptyList(),charges.take(1),emptyList(),at).isEmpty())
    }
}
