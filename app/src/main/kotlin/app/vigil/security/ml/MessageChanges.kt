package app.vigil.security.ml

import java.time.Instant
import java.time.ZoneId
import java.util.Locale

/** Observations only. Callers establish sender and mailbox, then supply newest first. */
internal object MessageChanges {
    data class Entry(val body:String, val at:Long)
    private fun rx(pattern:String) = Regex(pattern,RegexOption.IGNORE_CASE)
    private val date = rx("""\b\d{1,2} (?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\b""")
    private val time = rx("""\b\d{1,2}(?::\d{2})? ?[ap]\.?m\b""")
    private val scheduled = rx("""\b(?:due|deadline|by|moved)\b""")
    private val unresolved = rx("""\b(?:pending|checking|reviewing|investigating)\b""")
    private val deadline = rx("""\bby \d{1,2}(?::\d{2})? ?[ap]\.?m\.? today\b""")
    private val destination = rx("""\baccount(?: ending(?: in)?|,)? (\d{4,18})\b""")
    private val sign = rx("""(?:\bbest, |\bregards, | - )([a-z ,]{3,60})$""")
    private val file = rx("""\.(pdf|docx?|xlsx?|zip|rar|exe|apk)\b""")
    private val link = rx("""(?<![@\w.-])(?:https?://)?([a-z0-9.-]+\.[a-z]{2,})/""")
    private val ext = rx("""\bext(?:ension)?\.? \d{1,6}\b""")
    private val casual = rx("""^(?:hi|hey|hello)\b""")
    private val tone = rx("""\b(?:frustrated|disappointed|unacceptable|angry)\b""")
    private val included = rx("""\b(?:included|including|includes|no extra cost)\b""")
    private val extra = rx("""\b(?:additional|extra) (?:[$£€₵]|per )|[$£€₵]\d+ extra\b""")
    private val send = rx("""\b(?:send|need|provide|submit)\b""")
    private val requested = rx("""\b(?:headshot|pin|photo|address|invoice|receipt|signature|form|report|document)\b""")
    private val commitment = rx("""\b(?:we will|i will|ready by|promised)\b""")
    private val pending = rx("""\b(?:still waiting|still in|no date yet|delayed|postponed)\b""")
    private val close = rx("""\bclose (?:this|the) (?:ticket|case)\b""")
    private val bill = rx("""\b(?:billing|duplicate charge)\b""")
    private val usage = rx("""\b(\d{1,7}) (units|kwh)\b""")
    private val total = rx("""(?:total due is|please pay|bill:) ([$£€₵])(\d{1,7}(?:\.\d{1,2})?)(?![\d,]|\.\d)""")
    private fun hour(t:Long) = Instant.ofEpochMilli(t).atZone(ZoneId.systemDefault()).hour
    private fun usageChange(old:String, body:String):String? {
        val a = usage.find(old)?.groupValues ?: return null
        val b = usage.find(body)?.groupValues ?: return null
        val x = total.find(old)?.groupValues ?: return null
        val y = total.find(body)?.groupValues ?: return null
        if (a[2]!=b[2] || x[1]!=y[1] || a[1]==b[1] || a[1]=="0" || b[1]=="0") return null
        val diff = y[2].toDouble()-x[2].toDouble()
        val rate = if (x[2].toBigDecimal()*b[1].toBigDecimal()==y[2].toBigDecimal()*a[1].toBigDecimal())
            " The cost per unit is unchanged." else ""
        return "Usage changed from "+a[1]+" to "+b[1]+" "+b[2]+". Bill change "+x[1]+String.format(Locale.US,"%+.2f",diff)+"."+rate
    }

    fun compare(now:Entry, history:List<Entry>):List<String> {
        val last = history.firstOrNull() ?: return emptyList()
        val body = now.body.take(1600)
        val old = last.body.take(1600)
        val earlier = history.getOrNull(1)
        fun changed(r:Regex,index:Int=0):Boolean {
            val a = r.find(old)?.groupValues?.get(index) ?: return false
            val b = r.find(body)?.groupValues?.get(index) ?: return false
            return !a.equals(b,true)
        }
        fun newly(r:Regex) = r.containsMatchIn(body) && !r.containsMatchIn(old)
        return buildList {
            if (changed(destination)) add("Payment instructions changed. Verify the account independently before paying.")
            if (body.contains("gift cards",true) && body.contains("send the codes",true) && !old.contains("gift cards",true))
                add("New gift card request. Do not send the codes.")
            if (changed(link,1)) add("The link domain changed to "+link.find(body)!!.groupValues[1]+". Verify it separately.")
            if (changed(file,1)) add("File type mentioned changed from "+file.find(old)!!.value+" to "+file.find(body)!!.value+". Check before opening.")
            usageChange(old,body)?.let { add(it) }
            if (changed(ext)) add("The phone extension changed from "+ext.find(old)!!.value+" to "+ext.find(body)!!.value+". Check which department it reaches.")
            if (changed(sign,1)) add("The sign-off changed. Check the name and role.")
            if (changed(date) && scheduled.containsMatchIn(body))
                add("Date mentioned changed from "+date.find(old)!!.value+" to "+date.find(body)!!.value+". Check the deadline.")
            if (changed(time) && date.find(old)?.value?.equals(date.find(body)?.value,true)==true)
                add("Time changed from "+time.find(old)!!.value+" to "+time.find(body)!!.value+". Check whether the new time is confirmed.")
            if (newly(deadline)) add("New time pressure. A response is requested "+deadline.find(body)!!.value+".")
            if (newly(tone)) add("The wording is more negative than before.")
            if (earlier!=null && casual.containsMatchIn(old) && casual.containsMatchIn(earlier.body) && body.startsWith("Please ",true))
                add("Writing style changed from a casual greeting to a direct request. This alone cannot identify the writer.")
            if (included.containsMatchIn(old) && newly(extra))
                add("An extra charge may conflict with what was included earlier. Check the terms.")
            if (send.containsMatchIn(old) && send.containsMatchIn(body) && requested.findAll(body).any { old.contains(it.value,true) })
                add("A similar request appeared before. Check whether you already replied.")
            if (commitment.containsMatchIn(old) && pending.containsMatchIn(body)) add("An earlier commitment may be delayed. Ask for an updated date.")
            if ("instead" in body.lowercase() && !old.contains("instead",true)) add("The sender gives different instructions. Confirm the new process.")
            if (close.containsMatchIn(body) && bill.containsMatchIn(old) && !bill.containsMatchIn(body) &&
                unresolved.containsMatchIn(old))
                add("Billing was still under review. Confirm the outcome before closing the case.")
            if (earlier!=null && now.at-last.at in 1..900000 && last.at-earlier.at>=86400000 && body==old && old==earlier.body)
                add("An identical update arrived again within 15 minutes. It may be a duplicate.")
            if (earlier!=null && hour(now.at) in 0..5 && hour(last.at) in 7..19 && hour(earlier.at) in 7..19)
                add("This arrived overnight, unlike the previous two messages.")
        }
    }
}
