package app.vigil.security.ai.phone

import java.util.Locale
import app.vigil.security.ml.MessageChanges

/** Uses only the inbox rows already read by PhoneSources. A displayed name never joins two numbers. */
internal object SmsHistory {
    private val money = Regex("""(?i)(GHS|USD|GBP|EUR|[$£€₵])\s*(\d{1,3}(?:,\d{3})+|\d{1,9})(?:\.(\d{1,2}))?(?!\d|[.,]\d)""")
    private val bundle = Regex("""(?i)\b\d+(?:\.\d+)?\s*(?:GB|MB|days?)\b""")
    private val code = Regex("""(?i)\b(?:reply with|send me|share|forward|tell me) (?:your |the )?(?:(?:login|verification|security) code|OTP)\b""")
    private val request = Regex("""(?i)\b(?:send|transfer|wire|pay) (?:me |us )?(?:GHS|USD|GBP|EUR|[$£€₵])\s*\d""")
    private fun price(body:String): Pair<String,Long>? {
        val m = money.findAll(body).take(2).toList().singleOrNull() ?: return null
        val (_,unit,whole,part) = m.groupValues
        val n = whole.replace(",","").toLongOrNull()?.takeIf { it in 0..999999999 } ?: return null
        return unit.uppercase() to (n*100 + part.padEnd(2,'0').toLong())
    }
    private fun service(body:String): String? {
        val terms = bundle.findAll(body).map { it.value.uppercase().replace(" ","") }.sorted().toList()
        return when {
            terms.any { it.endsWith("GB") || it.endsWith("MB") } -> terms.joinToString()
            body.contains("laundry",true) || body.contains("clothes are ready",true) -> "Laundry"
            else -> null
        }
    }
    fun describe(now: Found, inbox: List<Found>, contact: Boolean?): String {
        if (now.where != "SMS" || now.address.isBlank()) return ""
        val prior = inbox.filter { it.where == "SMS" && it.address == now.address && it.at in 1 until now.at }.sortedByDescending { it.at }
        val status = when (contact) { true -> "Saved contact"; false -> "No saved contact found"; null -> "Contact status unknown" }
        val count = if (prior.isEmpty()) "No earlier texts in the recent inbox." else "Earlier texts in the recent inbox: "+prior.size+"."
        val text = now.body.take(600)
        val note = when {
            code.containsMatchIn(text) && !Regex("""(?i)\b(?:never|don't|do not|not to|avoid)\b""").containsMatchIn(text) ->
                "Keep verification codes private, even with a familiar sender."
            request.containsMatchIn(text) && prior.none { request.containsMatchIn(it.body.take(600)) } ->
                "No similar money request found here. Confirm independently before paying."
            else -> change(text, prior)
        }
        val changes = MessageChanges.compare(MessageChanges.Entry(text,now.at),
            prior.take(2).map { MessageChanges.Entry(it.body.take(600),it.at) })
        return listOf("$status. $count",note,changes.take(2).joinToString(" ")).filter { it.isNotBlank() }.joinToString(" ")
    }
    private fun change(body:String, prior:List<Found>):String {
        val key = service(body) ?: return ""
        val (unit,amount) = price(body) ?: return ""
        val old = prior.asSequence().map { it.body.take(600) }.filter { service(it)==key }
            .mapNotNull { price(it) }.firstOrNull { it.first==unit }?.second ?: return ""
        if (old == amount) return ""
        fun fmt(n:Long) = unit + String.format(Locale.US," %.2f",n/100.0)
        val percent = if (old>0) String.format(Locale.US," (%+.1f%%)",100.0*(amount-old)/old) else ""
        return "$key amount changed from "+fmt(old)+" to "+fmt(amount)+". "+(if (amount>old) "Up " else "Down ")+fmt(kotlin.math.abs(amount-old))+percent+"."
    }
}
