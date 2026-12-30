package app.vigil.security.ai

import android.content.Context
import app.vigil.security.incident.IncidentCorrelationEngine
import app.vigil.security.money.*
import app.vigil.security.voice.spokenWordsOf
import java.time.LocalDate

/** Forecast only from local warnings and subscription records. Never initiate payments. */
internal object Forecast {
    enum class Topic { RISKS, PAYMENTS, BOTH }
    data class Ask(val topic:Topic, val days:Int = 7)
    fun intent(text:String, prior:Ask? = null):Ask? {
        if (text.length > 110) return null
        val words = spokenWordsOf(text).removePrefix("hey vigil ").removePrefix("please ")
        if (prior != null) when(words) {
            "what about payments","what about my bills","and payments" -> return Ask(Topic.PAYMENTS,prior.days)
            "what about security","and security risks" -> return Ask(Topic.RISKS)
            "what about the next 30 days","and the next 30 days" ->
                return if (prior.topic == Topic.RISKS) null else prior.copy(days=30)
        }
        val match = Regex("""(?:(?:can you |could you )?(?:predict|forecast)|show me|what are|what is|whats) (?:my |the )?(?:upcoming |next )?(payments?|bills?|renewals?|subscriptions?|security risks?|scams?|fraud risks?|security risks and (?:upcoming )?payments|forecast|predictions?)(?: (?:for )?(?:the )?(next 30 days|next thirty days|next 7 days|next seven days|this week|coming week|due soon|coming up))?""").matchEntire(words)
        if (match == null) return when(words) {
            "predict my week","what can you predict","give me a forecast","give me my forecast",
            "predict things","predict my next week","whats coming up","what should i expect this week" -> Ask(Topic.BOTH)
            "what payments are coming up","what bills are coming up","what bills are due soon" -> Ask(Topic.PAYMENTS)
            "what security risks should i watch for","what scams should i expect" -> Ask(Topic.RISKS)
            else -> null
        }
        val what = match.groupValues[1]
        val topic = when {
            " and " in what || what in setOf("forecast","predictions","prediction") -> Topic.BOTH
            "risk" in what || "scam" in what -> Topic.RISKS
            else -> Topic.PAYMENTS
        }
        if (topic != Topic.BOTH && match.groupValues[2].isEmpty() &&
            !words.contains("predict") && !words.contains("forecast") && !words.contains("upcoming") && !words.contains("next")) return null
        return Ask(topic,if (match.groupValues[2] in setOf("next 30 days","next thirty days")) 30 else 7)
    }

    fun payments(items:List<Item>, today:LocalDate, days:Int):Answer {
        require(days==7 || days==30)
        fun answer(summary:String,detail:String="") = Answer("Payment forecast",summary+detail,
            "subscriptions",spoken=summary,quoted=true)
        if (items.isEmpty()) return answer("I don't have saved subscription records to forecast payments.")
        val end = today.plusDays(days.toLong())
        val due = items.filter { item ->
            val date = item.next ?: return@filter false
            item.status == Status.ACTIVE && date.kind in setOf(Milestone.BILL,Milestone.RENEW) &&
                date.date >= today && date.date < end
        }.sortedBy { it.next!!.date }
        val uncertain = items.count { it.status in setOf(Status.NOT_CONFIRMED,Status.TRIAL) ||
            (it.status==Status.ACTIVE && it.next==null) }
        val note = if (uncertain>0) "\n$uncertain records need review for trial terms, cancellation or missing dates." else ""
        if (due.isEmpty()) return answer("I found no upcoming bills in the next $days days in eligible records. Other charges are possible.",note)
        val estimated = due.count { it.next!!.estimated }
        val summary = "I see ${due.size} possible ${if (due.size==1) "payment" else "payments"} in the next $days days. " +
            "The earliest date is ${due.first().next!!.date}${if (due.first().next!!.estimated) " (estimated)" else ""}."
        val totals = due.filter { it.price != null && it.price >= 0 && it.currency.matches(Regex("[A-Z]{3}")) }
            .groupBy { it.currency }
        val amounts = totals.toSortedMap().map { (currency,rows) ->
            val total = rows.fold(java.math.BigInteger.ZERO) { sum,row -> sum + row.price!!.toBigInteger() }
            "$currency ${total.toBigDecimal(2).toPlainString()}"
        }
        val missing = due.size - totals.values.sumOf { it.size }
        return answer(summary,buildString {
            append("\nNext bill per active service only. $estimated estimated from cycles, ${due.size-estimated} from saved dates.")
            if (amounts.isNotEmpty()) append("\nAt recorded prices, ${amounts.joinToString(", ")}.")
            if (missing>0) append("\nMissing price or currency for $missing.")
            if (due.any { !it.checked }) append("\nSome records were detected automatically. Verify them in Subscriptions.")
            append(note)
        })
    }

    suspend fun answer(ctx:Context, ask:Ask):Answer {
        val risk = if (ask.topic==Topic.PAYMENTS) null else {
            val snapshot = IncidentCorrelationEngine.reviewSnapshot()
            if (snapshot==null || IncidentCorrelationEngine.storageError)
                Answer("Local alerts","I couldn't check all saved warnings. Open Attack stories.","incidents")
            else CaseDialogue.answer(CaseDialogue.Intent.FORECAST,null,snapshot,System.currentTimeMillis())
        }
        val bills = if (ask.topic==Topic.RISKS) null else if (!Money.allowed(ctx))
            Answer("Payment forecast","Turn on Subscriptions to forecast payments.","subscriptions")
        else LocalDate.now().let { payments(Money.items(ctx,it),it,ask.days) }
        val result = when {
            risk==null -> requireNotNull(bills)
            bills==null -> risk
            else -> risk.copy(source="Local forecast", text=risk.text+"\n\n"+bills.text, quoted=true,
                spoken=(risk.spoken ?: risk.text)+" "+(bills.spoken ?: bills.text))
        }
        return result.copy(forecast=ask)
    }
}
