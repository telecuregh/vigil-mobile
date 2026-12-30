package app.vigil.security.email.memory

import app.vigil.security.ml.MessageChanges

import java.util.Locale
import kotlin.math.abs

/** Local comparisons are observations. They never change a verdict or authenticate a sender. */
internal object SenderHistory {
    private val topics = listOf(
        "Security" to "security|sign[ -]?in|login|password|verification code|account alert|one.time code|two.factor|access code|account activity|verify your email|new device",
        "Government & legal" to "tax|government|legal|court|licen[cs]e renewal|passport|visa application|municipal|jury|council",
        "Education & news" to "school|course|assignment|research|webinar|exam|classroom|news alert|university|tuition|lecture",
        "Social & entertainment" to "friend request|connection request|mentioned you|tagged you|commented|streaming|gaming|episode|playlist|new follower|match request",
        "Orders & deliveries" to "order|shipped|delivery|package|tracking|dispatched|shipment|cart|product review|return label|parcel",
        "Bills & payments" to "invoice|receipt|bill|payment|refund|statement|renewal|subscription|charged|deposit|bank|credit|loan|insurance|investment|transaction|balance",
        "Appointments & travel" to "appointment|meeting|invitation|flight|booking|reservation|itinerary|hotel|boarding|support ticket|clinic|check.in",
        "Work & business" to "project|interview|job offer|payroll|report|team|proposal|client|deadline|contract|staff|quote|price|supplier",
        "Newsletters & promotions" to "newsletter|sale|discount|offer|promotion|promo|loyalty|deals?|clearance|rewards|coupon|shop now",
        "Personal" to "birthday|dinner|lunch|family|holiday|wedding|reunion|picnic|weekend|congratulations|catch up|party"
    ).map { (label, pattern) -> label to Regex("(?i)\\b(?:$pattern)\\b") }
    fun category(subject: String, body: String, bulk: Boolean): String {
        fun match(s: String) = topics.firstOrNull { it.second.containsMatchIn(s) }?.first
        return match(subject) ?: match(body.take(400)) ?: if (bulk) "Newsletters & promotions" else "Other mail"
    }

    private val prefix = Regex("""(?i)^(?:(?:re|fw|fwd):\s*)+""")
    private val variable = Regex("""(?i)\b(?:\d+|jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\b""")
    private fun topic(m: MailItem) = variable.replace(prefix.replace(m.subject.trim().lowercase(),""),"").replace(Regex("""\s+""")," ").trim()
    private val cash = Regex("""(?i)(USD|GBP|EUR|GHS|GH₵|[$£€₵])\s*(\d{1,3}(?:,\d{3})+|\d{1,10})(?:\.(\d{1,2}))?(?![\d.,]\d)""")
    private fun amount(m: MailItem): Pair<String,Long>? {
        val match = cash.findAll(m.body).take(2).toList().singleOrNull() ?: return null
        val (_,symbol,whole,fraction) = match.groupValues
        return symbol.uppercase() to (whole.replace(",","").toLongOrNull()?.takeIf { it < 10000000000L } ?: return null)*100L + fraction.padEnd(2,'0').toLong()
    }
    private val due = Regex("""(?i)\b(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday|\d{4}-\d{2}-\d{2}|\d{1,2}:\d{2}(?:\s?[ap]m)?)\b""")
    private val urgent = Regex("""(?i)\b(?:urgent(?:ly)?|immediately|asap|right away|final warning|within \d+ (?:hours?|minutes?))\b""")
    private val pay = Regex("""(?i)\b(?:bank|account|payment|transfer|wire)\b""")
    private val destination = Regex("""(?i)\baccount\s+(?:ending (?:in )?)?#?([A-Z]|\d{4,18})\b""")
    private val site = Regex("""(?i)(?:https?://|\[)([a-z0-9.-]+\.[a-z]{2,})\b""")
    private val contact = Regex("""(?i)\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b|\+?\d[ ()\d-]{7,18}\d""")
    private val signature = Regex("""(?im)^(?:regards|best regards|sincerely|thanks|cheers)[, ]*\n([^\n]{2,60})""")
    private val demand = Regex("""(?i)\b(?:please|could you|can you|kindly)\s+([^.!?\n]{4,120})""")
    private val instruction = Regex("""(?i)\b(?:instead|no longer|from now on|new instructions|use the new|change of plan)\b""")
    private val promise = Regex("""(?i)\b(?:we|i) (?:will|promise to)\b""")
    private val missing = Regex("""(?i)\b(?:still pending|not yet|not received|delayed|postponed|unable to|missed)\b""")
    private val pending = Regex("""(?i)\b(?:awaiting|waiting for|still waiting|following up|pending|unresolved|reminder)\b""")
    private val tone = Regex("""(?i)\b(?:angry|disappointed|unacceptable|frustrated|complaint|legal action)\b""")
    private val contradiction = listOf("approved" to "rejected", "confirmed" to "cancelled", "paid" to "unpaid", "accepted" to "declined")
    private fun sites(m: MailItem) = site.findAll(m.body).map { it.groupValues[1].lowercase() }.toSet()

    private const val DAY = 86400000L
    fun same(a: MailItem, b: MailItem) = a.account.isNotBlank() && '@' in a.address &&
        a.account.equals(b.account,true) && a.address.equals(b.address,true)

    fun compare(now: MailItem, history: List<MailItem>): List<String> {
        if (now.sent || now.at <= 0) return emptyList()
        val prior = history.asSequence().filter { it.at in 1 until now.at && it.id != now.id && !it.sent &&
            it.risk == 0 && same(now,it) }.distinctBy { Triple(it.at,it.subject,it.body) }.sortedByDescending { it.at }.take(60).toList()
        val last = prior.firstOrNull() ?: return emptyList()
        val key = topic(now)
        val related = prior.filter { key.isNotEmpty() && topic(it) == key }
        val old = related.firstOrNull()
        val body = now.body
        return buildList {
            if (old != null) {
                val before = old.body
                val a = destination.find(before)?.value
                val b = destination.find(body)?.value
                if (pay.containsMatchIn(body) && ((a != null && b != null && !a.equals(b,true)) ||
                    Regex("(?i)new (?:bank|payment|account) (?:details|instructions|number)").containsMatchIn(body)))
                    add("Payment instructions changed. Confirm by calling a number you already know before paying.")
                if (Regex("(?i)\\b(?:price|quote|bill|invoice|fee|rent|premium|subscription|payment)\\b").containsMatchIn(key)) {
                    val value = amount(now)
                    if (value != null) {
                        val amounts = related.take(3).mapNotNull { amount(it)?.takeIf { p -> p.first == value.first }?.second }
                        if (amounts.isNotEmpty()) {
                            val avg = amounts.average()
                            fun fmt(c: Double) = value.first + String.format(Locale.US,"%.2f",c/100)
                            val diff = value.second - avg
                            if (abs(diff) >= 0.5) {
                                val percent = if (avg > 0) String.format(Locale.US," (%.1f%%)",abs(diff)*100/avg) else ""
                                add("Amount now ${fmt(value.second.toDouble())}. Average of ${amounts.size} earlier messages ${fmt(avg)}. " +
                                    (if (diff > 0) "Up " else "Down ") + fmt(abs(diff)) + percent + ". Check the items and billing period.")
                            }
                        }
                    }
                }
                fun times(t: String) = due.findAll(t).map { it.value }.take(2).joinToString(" ")
                val previous = times(before)
                val current = times(body)
                if (previous.isNotEmpty() && current.isNotEmpty() && !previous.equals(current,true))
                    add("Schedule mentioned changed from $previous to $current. Confirm the date.")
                if (contradiction.any { (x,y) -> fun has(t:String,w:String) = Regex("(?i)\\b$w\\b").containsMatchIn(t)
                    (has(before,x) && has(body,y)) || (has(before,y) && has(body,x)) })
                    add("The reported status differs from the earlier message. Check which one applies.")
                if (instruction.containsMatchIn(body) && !instruction.containsMatchIn(before)) add("The sender gives different instructions.")
                if (promise.containsMatchIn(before) && missing.containsMatchIn(body)) add("An earlier commitment may be delayed. Ask for an updated date.")
                val ask = demand.find(body)?.groupValues?.get(1)
                if (ask != null && before.contains(ask,true)) add("The same request appeared before.")
                if (pending.containsMatchIn(body)) add("This may be an open follow-up. Check whether it was resolved.")
            }
            val baseline = related.ifEmpty { prior }.take(6)
            val newSites = sites(now) - baseline.flatMap(::sites).toSet()
            if (newSites.isNotEmpty() && baseline.any { sites(it).isNotEmpty() })
                add("New link domain compared with earlier mail: " + newSites.take(3).joinToString() + ". Check before opening.")
            if (urgent.containsMatchIn(body) && baseline.none { urgent.containsMatchIn(it.body) }) add("New time pressure. Urgency alone does not establish fraud.")
            if (tone.containsMatchIn(body) && baseline.none { tone.containsMatchIn(it.body) }) add("The wording is more negative than before.")
            if (body.count { it.isLetter() } >= 20 && body == body.uppercase() && baseline.none { it.body == it.body.uppercase() }) add("The sender switched to all capitals.")
            if (now.from.isNotBlank() && last.from.isNotBlank() && !now.from.equals(last.from,true)) add("The display name changed. The address alone cannot prove identity.")
            fun sign(t:String) = signature.find(t)?.groupValues?.get(1)?.trim()?.lowercase()
            if (sign(body) != null && sign(last.body) != null && sign(body) != sign(last.body)) add("The name in the sign-off changed.")
            if (now.attached != null && last.attached != null && now.attached != last.attached) add(if (now.attached) "This email adds an attachment." else "The previous email had an attachment.")
            fun contacts(t:String) = contact.findAll(t).map { it.value.lowercase() }.toSet()
            if (contacts(last.body).isNotEmpty() && (contacts(body) - contacts(last.body)).isNotEmpty()) add("A contact address or phone number changed. Verify it separately.")
            val observations = MessageChanges.compare(MessageChanges.Entry(body,now.at),
                prior.take(2).map { MessageChanges.Entry(it.body,it.at) })
            for (note in observations) if (none { it.substringBefore(".") == note.substringBefore(".") }) add(note)
            if (prior.size >= 4 && now.at - prior[2].at < DAY && prior[2].at - prior[3].at > 3*DAY) add("Four messages arrived within a day after a gap of several days.")
        }
    }
}
