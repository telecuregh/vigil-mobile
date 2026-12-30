package app.vigil.security.email.memory

import android.content.Context
import app.vigil.security.ai.Answer
import app.vigil.security.ai.Creator
import app.vigil.security.ai.LocalLlm
import app.vigil.security.ai.OwnPrompt
import app.vigil.security.ai.phone.Found
import app.vigil.security.core.CrashReporter
import app.vigil.security.i18n.I18n
import app.vigil.security.i18n.tr
import app.vigil.security.voice.speakable
import java.text.SimpleDateFormat
import java.util.Date

/** Answers questions from everything Vigil remembers of the person's mailboxes. The emails and the question stay on the phone. */
internal object MailAsk {
    private const val SOURCE = "Your email"
    private const val DAY = 86_400_000L

    fun parse(ctx: Context, said: String): MailQuestion? = if (!MailSync.ready(ctx)) null
        else runCatching { MailQuestions.parse(said, MailBoxes.accounts(ctx)) }.getOrNull()

    /** Null when mail has nothing to do with it after all, so the assistant answers as it would have. Blocking. */
    fun answer(ctx: Context, q: MailQuestion): Answer? = try { look(ctx, q) } catch (e: Exception) { CrashReporter.recordCaught("MailAsk", e); null }

    private fun look(ctx: Context, q: MailQuestion): Answer? {
        val store = MailStore.get(ctx)
        val late = MailSync.refresh(ctx, 8_000)
        if (store.count() == 0) return if (!q.sure) null else say(tr("I am still reading your mail for the first time. Ask me again in a few minutes.") + unread(late))
        val now = System.currentTimeMillis()
        val scope = "\n\n" + scope(ctx) + unread(late)
        fun fits(m: MailItem) = (q.account.isEmpty() || m.account.equals(q.account, true)) && (!q.unread || m.unread)
        val picked: List<MailItem>
        var left = 0
        var ads = 0
        when (q.kind) {
            MailQuestion.Kind.COMPARE -> {
                val recent = ArrayList<MailItem>()
                val needle = q.words.trim()
                store.each(now - 366 * DAY, now + 1) { m ->
                    if (fits(m) && !m.sent && '@' in m.address && recent.size < 600 &&
                        (needle.isEmpty() || if ('@' in needle) m.address.equals(needle,true)
                        else m.from.contains(needle,true) || m.address.contains(needle,true) || m.subject.contains(needle,true))) recent += m
                }
                val latest = recent.distinctBy { it.account.lowercase() to it.address.lowercase() }.take(12)
                if (latest.isEmpty()) return say("No matching sender in the last year of remembered mail." + scope)
                val view = MailPresentation("Sender history · latest email per address", latest.map { m ->
                    val prior = recent.filter { SenderHistory.same(m,it) && it.at < m.at && it.risk == 0 }.distinctBy { Triple(it.at,it.subject,it.body) }.take(60)
                    val changes = SenderHistory.compare(m,prior)
                    val result = if (prior.isEmpty()) "No earlier unflagged email available for comparison."
                        else "Compared with ${prior.size} earlier emails. Latest on ${day(prior.first().at)}. " +
                            changes.joinToString(" ").ifEmpty { "No supported change found in the saved text." }
                    row(m,result)
                }, "Uses saved excerpts from up to 600 matches over the last year. A matching address does not confirm identity. Changes alone do not establish fraud." + scope)
                return say(view.text(), spoken = "I compared mail by sender and receiving account. " + view.rows.first().preview.take(320)).copy(mailView = view)
            }
            MailQuestion.Kind.COUNT -> {
                val search = MailSearch(q.words)
                val per = LinkedHashMap<String, Int>()
                val copies = HashSet<String>()
                store.each(q.since, q.until) { m -> if (fits(m) && copies.add(m.account + m.address + m.at / 60_000 + m.subject) && !m.sent && (search.empty || search.all(m))) per[m.account] = (per[m.account] ?: 0) + 1 }
                val text = tr("Emails found:") + " " + per.values.sum() + per.entries.joinToString("") { "\n• ${it.key}: ${it.value}" }
                return say(text + scope, spoken = tr("Emails found:") + " " + per.values.sum() + ".")
            }
            MailQuestion.Kind.SUMMARY -> {
                val all = ArrayList<MailItem>()
                store.each(if (q.since > 0) q.since else now - (if (q.unread) 14 else 2) * DAY, q.until) { if (fits(it) && !it.sent && all.size < 400) all += it }
                left = all.count { it.risk == 2 }
                val good = MailAnswer.threads(MailAnswer.safe(all))
                picked = good.filter(MailAnswer::matters).sortedBy { it.bulk }.take(24)
                ads = good.count { !MailAnswer.matters(it) }
                if (picked.isEmpty() && ads > 0) return say(tr("Only ads and newsletters:") + " " + ads + scope)
            }
            MailQuestion.Kind.REPLIES -> {
                val all = ArrayList<MailItem>()
                store.each(if (q.since > 0) q.since else now - 21 * DAY, q.until) { if (it.sent || fits(it)) all += it }
                picked = MailAnswer.waiting(MailAnswer.threads(all) + all.filter { it.sent }).take(12)
            }
            MailQuestion.Kind.ASK -> {
                val search = MailSearch(q.words)
                store.each(q.since, q.until) { if (fits(it)) { if (it.risk == 2 && search.all(it)) left++ else if (it.risk < 2) search.offer(it) } }
                val top = search.top(12, now)
                // "When is my flight" with nothing about a flight in the mail is a question for the assistant.
                if (!q.sure && (top.firstOrNull()?.share ?: 0.0) < 0.5) return null
                val best = top.firstOrNull()?.score ?: 0.0
                picked = MailAnswer.threads(top.filter { it.score >= best * 0.25 }.map { it.mail })
            }
        }
        val scams = (if (ads > 0) "\n\n" + tr("Ads and newsletters:") + " " + ads else "") + if (left > 0) "\n\n" + tr("Left out because they look like scams:") + " " + left else ""
        if (picked.isEmpty()) return say(tr("Not found in your mail.") + scams + scope)
        // A second, shorter try when the first reply was not usable.
        var reply: String? = null
        for (share in listOf(1, 2)) {
            reply = MailAnswer.parse(LocalLlm.plan(ctx, MailAnswer.SYSTEM + OwnPrompt.forSystem(ctx), MailAnswer.SCHEMA) { context ->
                // About 3 characters a token, after the instructions and the answer.
                val room = ((context - 1_000) * 3).coerceIn(1_600, 9_000) / share
                listOf(room, room / 2, room / 4).map { MailAnswer.prompt(q, picked.take(if (it < 2_500) 5 else picked.size), it, now) }
            })
            if (reply != null || !LocalLlm.strongPlanner(ctx)) break
        }
        if (reply == null) {
            val why = if (LocalLlm.strongPlanner(ctx)) tr("The AI could not answer just now. These fit best:") else tr("These emails fit best. With Smart or Max downloaded in AI settings, I can read them and answer in words.")
            val view = MailPresentation(why, compared(store,picked.take(6)), scams.trim()+scope)
            return say(view.text(), spoken = tr("The senders and receiving accounts are on your screen.")).copy(mailView = view)
        }
        val text = Creator.correct(reply)
        val used = MailAnswer.sources(text, picked, if (q.kind == MailQuestion.Kind.ASK) 3 else 8)
        val wrong = MailAnswer.unproven(text, picked, now)
        val note = if (wrong.isEmpty()) "" else tr("Not found word for word in the emails, so check it:") + " " + wrong.joinToString()
        val matches = if (q.kind == MailQuestion.Kind.ASK) used.ifEmpty { picked.take(3) } else picked
        val view = MailPresentation(text + "\n\n" + tr("Matching emails"), compared(store,matches), (scams + scope).trim())
        return say(view.text(), spoken = speakable(text + ". " + note, limit = 700)).copy(note = note, mailView = view)
    }

    private fun say(text: String, spoken: String = text.substringBefore("\n\n")) = Answer(SOURCE, text, route = "email", quoted = true, verbatim = true, spoken = spoken)
    private fun day(at: Long) = SimpleDateFormat("MMM d, yyyy", I18n.locale()).format(Date(at))

    private fun row(m: MailItem, comparison: String) = MailRow.create(m.subject, if (m.sent) m.to else m.from,
        m.address,m.account,day(m.at),m.unread,m.sent,m.risk,m.bulk,comparison,m.body)
    private fun rows(mails: List<MailItem>) = mails.map { row(it, "") }
    private fun compared(store: MailStore, mails: List<MailItem>): List<MailRow> {
        val keys = mails.map { it.account.lowercase() to it.address.lowercase() }.toSet()
        val history = ArrayList<MailItem>()
        store.each(System.currentTimeMillis() - 366 * DAY) {
            if (!it.sent && it.risk == 0 && history.size < 600 && (it.account.lowercase() to it.address.lowercase()) in keys) history += it
        }
        return mails.map { row(it, SenderHistory.compare(it,history).take(3).joinToString(" ")) }
    }

    fun list(mails: List<MailItem>) = MailPresentation("", rows(mails)).text()

    /** How much was looked through, so "nothing found" is not read as "never". */
    fun scope(ctx: Context): String {
        val known = MailBoxes.accounts(ctx).map { MailStore.get(ctx).known(it) }
        val from = known.filter { it.count > 0 }.minOfOrNull { it.oldest } ?: return ""
        return tr("Looked through:") + " " + known.sumOf { it.count } + " " + tr("emails") + ", " + known.count { it.count > 0 } + " " + tr("mailboxes, back to") + " " + day(from) + "." +
            if (known.all { it.complete }) "" else " " + tr("Older mail is still being read, on Wi-Fi.")
    }

    private fun unread(late: List<String>) = if (late.isEmpty()) "" else "\n" + tr("Could not check for new mail:") + " " + late.joinToString()

    /** For "check my email": what is remembered, after a look for new mail. Null when nothing is remembered yet. */
    fun newest(ctx: Context): Pair<List<Found>, List<String>>? {
        if (!MailSync.ready(ctx)) return null
        val late = MailSync.refresh(ctx, 8_000)
        val store = MailStore.get(ctx)
        if (store.count() == 0) return null
        val out = ArrayList<Found>()
        store.each { if (!it.sent) out += Found(it.from, it.subject, it.body, it.at, it.account, it.address, it.unread, it.risk, it.bulk) }
        val recent = out.take(600).mapIndexed { index, m ->
            MailItem(index.toString(),m.where,m.from,m.address,"",m.subject,m.body,m.at,risk=m.risk)
        }
        for ((i,m) in recent.take(8).withIndex()) {
            val changes = SenderHistory.compare(m,recent).take(2).joinToString(" ")
            if (changes.isNotEmpty()) out[i] = out[i].copy(history = changes)
        }
        return out to late
    }
}
