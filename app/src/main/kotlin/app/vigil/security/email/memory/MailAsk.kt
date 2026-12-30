package app.vigil.security.email.memory

import android.content.Context
import app.vigil.security.core.NewMessages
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
        fun fits(m: MailItem) = NewMessages.fresh(m.at, NewMessages.since(m.account, now), now) && (q.account.isEmpty() || m.account.equals(q.account, true)) && (!q.unread || m.unread)
        val picked: List<MailItem>
        var left = 0
        var ads = 0
        when (q.kind) {
            MailQuestion.Kind.REQUESTS -> {
                val accounts = MailBoxes.accounts(ctx).map { it.lowercase() }.toSet()
                val recent = ArrayList<MailItem>()
                store.each(now - DAY, now + 1) { m ->
                    if (!m.sent && fits(m) && m.account.lowercase() in accounts && recent.size < 100) recent += m
                }
                val requests = recent.sortedByDescending { it.risk }.filter { reading(it) != null }.take(8)
                if (requests.isEmpty()) return say("I found no clear requests in the ${recent.size} recent emails checked. I may only have part of each message." + scope)
                val view = MailPresentation("Requests in new mail", compared(store,requests,true),
                    "Showing up to eight requests from ${recent.size} recent emails. Some messages may be incomplete." + scope)
                return say(view.text(), spoken = spoken(view,"Here’s one request to check.")).copy(mailView = view)
            }
            MailQuestion.Kind.COMPARE -> {
                val recent = ArrayList<MailItem>()
                val needle = q.words.trim()
                store.each(now - DAY, now + 1) { m ->
                    if (fits(m) && !m.sent && '@' in m.address && recent.size < 600 &&
                        (needle.isEmpty() || if ('@' in needle) m.address.equals(needle,true)
                        else m.from.contains(needle,true) || m.address.contains(needle,true) || m.subject.contains(needle,true))) recent += m
                }
                val latest = recent.distinctBy { it.account.lowercase() to it.address.lowercase() }.take(12)
                if (latest.isEmpty()) return say("No new email from that sender." + scope)
                val view = MailPresentation("New mail compared by sender", compared(store, latest, true),
                    "A matching address does not confirm identity. Changes alone do not establish fraud." + scope)
                return say(view.text(), spoken = spoken(view, "I compared your new mail by sender.")).copy(mailView = view)
            }
            MailQuestion.Kind.COUNT -> {
                val search = MailSearch(q.words)
                val per = LinkedHashMap<String, Int>()
                val copies = HashSet<String>()
                store.each(maxOf(now - DAY, q.since), q.until) { m -> if (fits(m) && copies.add(m.account + m.address + m.at / 60_000 + m.subject) && !m.sent && (search.empty || search.all(m))) per[m.account] = (per[m.account] ?: 0) + 1 }
                val text = tr("Emails found:") + " " + per.values.sum() + per.entries.joinToString("") { "\n• ${it.key}: ${it.value}" }
                return say(text + scope, spoken = tr("Emails found:") + " " + per.values.sum() + ".")
            }
            MailQuestion.Kind.SUMMARY -> {
                val all = ArrayList<MailItem>()
                store.each(maxOf(now - DAY, q.since), q.until) { if (fits(it) && !it.sent && all.size < 400) all += it }
                left = all.count { it.risk == 2 }
                val good = MailAnswer.threads(MailAnswer.safe(all))
                picked = good.filter(MailAnswer::matters).sortedBy { it.bulk }.take(24)
                ads = good.count { !MailAnswer.matters(it) }
                if (picked.isEmpty() && ads > 0) return say(tr("Only ads and newsletters:") + " " + ads + scope)
            }
            MailQuestion.Kind.REPLIES -> {
                val all = ArrayList<MailItem>()
                store.each(maxOf(now - DAY, q.since), q.until) { if (fits(it) || (it.sent && NewMessages.fresh(it.at, NewMessages.since(it.account, now), now))) all += it }
                picked = MailAnswer.waiting(MailAnswer.threads(all) + all.filter { it.sent }).take(12)
            }
            MailQuestion.Kind.ASK -> {
                val search = MailSearch(q.words)
                store.each(maxOf(now - DAY, q.since), q.until) { if (fits(it)) { if (it.risk == 2 && search.all(it)) left++ else if (it.risk < 2) search.offer(it) } }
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
            return say(view.text(), spoken = spoken(view, tr("The senders and receiving accounts are on your screen."))).copy(mailView = view)
        }
        val text = Creator.correct(reply)
        val used = MailAnswer.sources(text, picked, if (q.kind == MailQuestion.Kind.ASK) 3 else 8)
        val wrong = MailAnswer.unproven(text, picked, now)
        val note = if (wrong.isEmpty()) "" else tr("Not found word for word in the emails, so check it:") + " " + wrong.joinToString()
        val matches = if (q.kind == MailQuestion.Kind.ASK) used.ifEmpty { picked.take(3) } else picked
        val view = MailPresentation(text + "\n\n" + tr("Matching emails"), compared(store,matches), (scams + scope).trim())
        return say(view.text(), spoken = spoken(view, speakable(text + ". " + note, limit = 700))).copy(note = note, mailView = view)
    }

    private fun say(text: String, spoken: String = text.substringBefore("\n\n")) = Answer(SOURCE, text, route = "email", quoted = true, verbatim = true, spoken = spoken)
    private fun day(at: Long) = SimpleDateFormat("MMM d, yyyy", I18n.locale()).format(Date(at))

    private fun row(m: MailItem, comparison: String) = MailRow.create(m.subject, if (m.sent) m.to else m.from,
        m.address,m.account,day(m.at),m.unread,m.sent,m.risk,m.bulk,content=m.body,comparison=comparison)
    private fun rows(mails: List<MailItem>) = mails.map { row(it, "") }
    private fun reading(m: MailItem) = if (m.sent) null else
        app.vigil.security.email.MailIntent.read(m.subject + "\n" + m.body).takeIf {
            it.verify.isNotBlank() && it.purpose != "Advertisement or promotion"
        }

    internal fun contextRow(m: MailItem, history: List<MailItem>, outgoing: List<MailItem>, explicit: Boolean): MailRow {
        val request = reading(m)
        val followUp = MailFollowUp.describe(m, history + outgoing)
        val changes = (SenderHistory.compare(m, history).take(3) + followUp).joinToString(" ").trim()
        val status = if (changes.isNotBlank() || m.sent || (!explicit && request == null)) ""
            else if (history.any { it.at < m.at && SenderHistory.same(m,it) })
                "Earlier mail from this address is available. I couldn't link this request to a specific exchange."
            else "No matching earlier exchange found in the mail checked."
        return row(m,changes.ifBlank { status }).copy(request=request, spokenHistory=followUp.ifBlank { status })
    }

    private fun compared(store: MailStore, mails: List<MailItem>, explicit: Boolean = false): List<MailRow> {
        if (mails.isEmpty()) return emptyList()
        val keys = mails.map { it.account.lowercase() to it.address.lowercase() }.toSet()
        val history = ArrayList<MailItem>()
        val outgoing = ArrayList<MailItem>()
        val cutoff = System.currentTimeMillis() - 31 * DAY
        store.each(System.currentTimeMillis() - 366 * DAY) {
            if (it.sent && it.at >= cutoff && outgoing.size < 600 && it.risk == 0 &&
                MailFollowUp.recipients(it).any { to -> (it.account.lowercase() to to) in keys }) outgoing += it
            if (!it.sent && it.risk == 0 && history.size < 600 && (it.account.lowercase() to it.address.lowercase()) in keys) history += it
        }
        return mails.map { contextRow(it,history,outgoing,explicit) }
    }

    /** A read-only report of local checks. No mailbox refresh, network call or model training. */
    fun review(ctx: Context): MailPresentation {
        check(MailSync.ready(ctx))
        val store = MailStore.get(ctx)
        val now = System.currentTimeMillis()
        val accounts = MailBoxes.accounts(ctx).map { it.lowercase() }.toSet()
        val items = ArrayList<MailItem>()
        store.each(now - DAY, now + 1) { items += it }
        val incoming = InboxReview.select(items, accounts, now)
        val selected = incoming.take(12)
        val rows = compared(store, selected).zip(selected) { row, mail ->
            row.copy(preview = mail.review.ifBlank { "Only the earlier scan result is available." })
        }
        val flags = incoming.count { it.risk > 0 }
        val intro = if (incoming.isEmpty()) "No new incoming messages in local mail memory."
            else "${incoming.size} incoming · $flags flagged · Showing ${rows.size}, highest risk first"
        return MailPresentation(intro, rows, "Local scan results for the last 24 hours. Flag counts do not measure accuracy.")
    }

    fun list(mails: List<MailItem>) = MailPresentation("", rows(mails)).text()

    /** How much was looked through, so "nothing found" is not read as "never". */
    fun scope(@Suppress("UNUSED_PARAMETER") ctx: Context): String = tr("Showing new mail from the last 24 hours. Older mail is used only for comparison.")

    fun spoken(view: MailPresentation, fallback: String): String {
        val row = view.rows.firstOrNull { it.request != null } ?: view.rows.firstOrNull { it.comparison.isNotBlank() } ?: return fallback
        row.request?.let { request ->
            // Never read the original message, button text, link or reference aloud.
            return listOf(fallback, request.action, request.reason, row.spokenHistory, request.verify,
                "The sender and receiving mailbox are on screen.").filter { it.isNotBlank() }.joinToString(" ")
        }
        return "$fallback " + "For ${row.mailbox}, ${row.sender}. ${row.comparison}".take(400)
    }

    private fun unread(late: List<String>) = if (late.isEmpty()) "" else "\n" + tr("Could not check for new mail:") + " " + late.joinToString()

    /** For "check my email": what is remembered, after a look for new mail. Null when nothing is remembered yet. */
    fun newest(ctx: Context): Pair<List<Found>, List<String>>? {
        if (!MailSync.ready(ctx)) return null
        val late = MailSync.refresh(ctx, 8_000)
        val store = MailStore.get(ctx)
        if (store.count() == 0) return null
        val now = System.currentTimeMillis()
        val incoming = ArrayList<MailItem>()
        store.each(now - DAY, now + 1) { m ->
            if (!m.sent && m.at >= NewMessages.since(m.account, now)) incoming += m
        }
        val notes = compared(store, incoming.take(40))
        val out = incoming.mapIndexed { index, m ->
            Found(m.from, m.subject, m.body, m.at, m.account, m.address, m.unread, m.risk, m.bulk,
                history = notes.getOrNull(index)?.comparison.orEmpty())
        }
        return out to late
    }
}
