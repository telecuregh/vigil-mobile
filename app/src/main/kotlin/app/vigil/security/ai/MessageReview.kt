package app.vigil.security.ai

import android.content.Context
import app.vigil.security.core.*
import app.vigil.security.email.memory.*
import app.vigil.security.incident.RiskLinks
import app.vigil.security.voice.spokenWordsOf
import java.time.Instant
import java.time.ZoneId

internal object MessageReview {
    enum class Ask { BANK, TEXT, DELIVERY, LATEST, SAME, OPENED }
    data class Focus(val id: Long?, val start: Long, val end: Long, val at: Long, val chooseLatest: Boolean = false, val bankMail: Boolean = false, val deliveryOnly:Boolean=false)
    // Only existing event IDs. No persistent browsing history or addresses.
    private val visible = LinkedHashMap<Long, Long>()
    private const val DAY = 86_400_000L
    private val bank = Regex("""\b(bank|banking|chase|barclays|ecobank|absa|stanbic|gcb|fidelity bank|wells fargo|hsbc|gtbank|zenith bank|boa|bankofamerica)\b""")
    private val leading = Regex("""^(?:(?:hey vigil|okay|ok|and|um+|uh+|erm|so|please) )+""")

    fun intent(text: String, prior: Focus?): Ask? {
        if (text.length > 140) return null
        val q = spokenWordsOf(text).replaceFirst(leading,"")
        return when {
            q in setOf("did i click it","did i open it","did i tap it","did i follow it","did i open that link","did i click the link","did i click that link") -> Ask.OPENED
            q in setOf("what about my bank emails yesterday","any bank emails yesterday","anything from the bank yesterday","did i get anything from the bank yesterday","did my bank email me yesterday","any emails from my bank yesterday","what about my bank emails today") -> Ask.BANK
            q in setOf("did i get anything from the bank today","anything from my bank today","anything from the bank today","did my bank email me today","did i get anything from my bank today","any bank emails today","any emails from my bank today") -> Ask.BANK
            q.matches(Regex("""(?:(?:what about|check|show me|did i get) )?(?:(?:that|the|my|a|any) )?(?:delivery )?(?:texts?|sms|text messages?) (?:from )?(?:today|yesterday)""")) ->
                if ("delivery" in q) Ask.DELIVERY else Ask.TEXT
            q in setOf("back to that text","what about that text","that text again","go back to that message") -> Ask.SAME
            prior == null -> null
            q.matches(Regex("""(?:(?:no |actually )?(?:i meant |i mean |what about |how about |for )?)?(?:yesterday|today)""")) ->
                if (prior.bankMail) Ask.BANK else if (prior.deliveryOnly) Ask.DELIVERY else Ask.TEXT
            q.matches(Regex("""(?:(?:no |actually )?(?:i meant|i mean|what about|how about) )(?:the |my |that )?(?:text|sms|texts|text message)(?: (?:from )?(?:yesterday|today))?""")) -> Ask.TEXT
            q.matches(Regex("""(?:no |actually )?(?:i meant|i mean|what about|how about) (?:the |my )?(?:bank email|bank emails|bank mail)(?: (?:from )?(?:yesterday|today))?""")) -> Ask.BANK
            q in setOf("no the delivery one","no i meant the delivery one","i meant the delivery one","no the parcel one") -> Ask.DELIVERY
            prior.chooseLatest && q in setOf("yes","yes please","yeah") -> Ask.LATEST
            prior.bankMail && q in setOf("that one","what about that one","is that a scam","why","was that a scam","is it real","tell me more") -> Ask.BANK
            q in setOf("the delivery one","the delivery text","delivery","the parcel one") -> Ask.DELIVERY
            q in setOf("the latest one","the last one","most recent") -> Ask.LATEST
            q in setOf("that one","what about that one","is that a scam","why","was that a scam","is it real","tell me more") -> Ask.SAME
            else -> null
        }
    }

    fun range(now: Long, yesterday: Boolean, zone: ZoneId): Pair<Long, Long> {
        val day = Instant.ofEpochMilli(now).atZone(zone).toLocalDate().minusDays(if (yesterday) 1L else 0L)
        return day.atStartOfDay(zone).toInstant().toEpochMilli() to day.plusDays(1).atStartOfDay(zone).toInstant().toEpochMilli()
    }

    private fun sites(e: SecurityEvent) = e.tags.filter { it.startsWith("url:") }.mapNotNull { RiskLinks.key(it.drop(4)) }

    @Synchronized fun pageVisible(url: String, events: List<SecurityEvent>, now: Long) {
        if (!url.startsWith("https://",true) && !url.startsWith("http://",true)) return
        val key = RiskLinks.key(url) ?: return
        visible.entries.removeAll { now - it.value !in 0..2*DAY }
        for (e in events) if (e.kind == EventKind.SMS && now - e.ts in 1..2*DAY && key in sites(e)) {
            visible[e.id] = now
            if (visible.size > 128) visible.remove(visible.keys.first())
        }
    }

    private fun say(s: String, f: Focus? = null) = Answer("Local message review",s,"screening",spoken=s,messageFocus=f)

    fun window(ask:Ask,q:String,prior:Focus?,now:Long,zone:ZoneId):Focus {
        val keep=prior!=null && now-prior.at in 0..300_000L && "today" !in q && "yesterday" !in q
        val (start,end)=if (keep && prior!=null) prior.start to prior.end else range(now,"yesterday" in q,zone)
        return Focus(null,start,end,now,bankMail=ask==Ask.BANK,deliveryOnly=ask==Ask.DELIVERY)
    }

    fun answer(ctx: Context, ask: Ask, text: String, prior: Focus?, now: Long): Answer {
        val q = spokenWordsOf(text).replaceFirst(leading,"")
        val sameBank = ask == Ask.BANK && prior?.bankMail == true && "today" !in q && "yesterday" !in q
        val selected=window(ask,q,prior,now,ZoneId.systemDefault())
        val start=selected.start
        val end=selected.end
        if (ask == Ask.BANK) {
            if (!MailSync.ready(ctx)) return say("I need a connected mailbox and email memory to check that.",selected).copy(route="email")
            val accounts = MailBoxes.accounts(ctx)
            val items = mutableListOf<MailItem>()
            MailStore.get(ctx).each(start,minOf(now+1,end)) { m ->
                if (!m.sent && accounts.any { it.equals(m.account,true) } && bankLike(m)) items += m
            }
            val note = if (sameBank && items.isNotEmpty()) " Sender names can be copied." else ""
            val single = items.distinctBy { it.account to it.id }.singleOrNull()?.takeIf { it.risk > 0 }
            val why = single?.let {
                WarningDialogue.reason(app.vigil.security.ml.LinkedRequest.evidence(it.subject + ". " + it.body).map { proof -> proof.id })
            }
            return say(bankSummary(items, start != range(now,false,ZoneId.systemDefault()).first) + note,
                Focus(null,start,end,now,bankMail=true)).copy(route="email",warning=why,
                topic=if (why != null) FollowThrough.Topic.REQUEST else null)
        }
        val window = if (ask == Ask.TEXT || ask == Ask.DELIVERY) selected else prior
        return review(ask,window,EventLog.current(),now)
    }

    private fun bankLike(m: MailItem) = bank.containsMatchIn(spokenWordsOf(m.from+" "+m.address+" "+m.subject))
    fun bankSummary(items: List<MailItem>, earlier:Boolean=false): String {
        val day = if (earlier) "that day’s" else "today's"
        val mail = items.filter { !it.sent && bankLike(it) }.distinctBy { it.account to it.id }
        if (mail.isEmpty()) return "I found no bank-related email in $day saved mail. Recent mail may still be syncing."
        val one = mail.singleOrNull()
        val intro = if (one == null) "I found ${mail.size} possible bank emails in $day saved mail."
            else if ("statement" in spokenWordsOf(one.subject).split(" ")) "One saved email looks like a bank statement."
            else "One saved email looks bank-related."
        return intro + when {
            mail.any { it.risk >= 2 } -> " I found a scam warning. Check your bank's app directly."
            mail.any { it.risk != 0 } -> " There's a warning to review. Check the bank's app."
            else -> " I found no scam warning, but I can't confirm the sender."
        }
    }

    fun review(ask: Ask, window: Focus?, events: List<SecurityEvent>, now: Long): Answer {
        if (window == null || window.bankMail || now-window.at !in 0..300_000L)
            return say("Which text? You can say ‘the text yesterday’ or ‘my texts today’.")
        val texts = events.filter { it.kind == EventKind.SMS && it.ts in window.start until window.end && it.ts <= now &&
            it.title != "SMS could not be screened" && "receipt" !in it.tags && it.tags.none { t -> t.startsWith("payee:") } }
            .sortedByDescending { it.ts }
        if (window.id != null && (ask == Ask.SAME || ask == Ask.OPENED) && texts.none { it.id == window.id })
            return say("I no longer have that text record. Ask me to check the day again.")
        val matches = when (ask) {
            Ask.DELIVERY -> texts.filter { "delivery" in it.tags }
            Ask.LATEST -> texts.filter { !window.deliveryOnly || "delivery" in it.tags }.take(1)
            Ask.SAME, Ask.OPENED -> texts.filter { it.id == window.id }
            else -> texts
        }
        if (matches.isEmpty()) return if (ask == Ask.OPENED || ask == Ask.SAME)
            say("I need one specific text to check that. Try ‘the latest one’.",window.copy(id=null))
            else say("I couldn't find a matching screened text for that day. I don't have the whole inbox.",window.copy(id=null))
        if (matches.size > 1) return say("I found ${matches.size} matching text records. Do you mean the latest one?",window.copy(id=null,chooseLatest=true,deliveryOnly=ask==Ask.DELIVERY || window.deliveryOnly))
        val e = matches.single()
        val f = window.copy(id=e.id,chooseLatest=false)
        if (ask == Ask.OPENED) {
            val shown = synchronized(this) { visible[e.id]?.let { it > e.ts && it <= now } == true }
            return say(when {
                sites(e).isEmpty() -> "I don't have a tracked link for that text. I can't tell if you opened it."
                shown -> "ShieldLark's browser showed the same site afterward. I can't tell if you tapped that exact link."
                else -> "I have no record of that site opening here. I can't see every browser or earlier app sessions."
            },f)
        }
        val reason = WarningDialogue.reason(e.tags.filter { it.startsWith("reason:") }.map { it.removePrefix("reason:") },
            link=sites(e).isNotEmpty()).takeIf { e.severity >= Severity.MEDIUM && "clean" !in e.tags && "ai-cleared" !in e.tags }
        val name = if ("delivery" in e.tags) "that delivery text" else "that text"
        val warning = when {
            "ai-cleared" in e.tags || "clean" in e.tags -> "The warning for $name was cleared. That doesn't verify the sender."
            e.severity >= Severity.MEDIUM && sites(e).isNotEmpty() -> "I flagged a risky link in $name. Leave it closed."
            e.severity >= Severity.HIGH -> "I flagged $name as a likely scam. Check with the sender separately."
            e.severity == Severity.MEDIUM -> "I'd double-check $name before acting."
            else -> "I found no scam warning for $name. I can't verify who sent it."
        }
        return say(warning,f).copy(warning=reason, topic=if (reason != null) FollowThrough.Topic.REQUEST else null)
    }
}
