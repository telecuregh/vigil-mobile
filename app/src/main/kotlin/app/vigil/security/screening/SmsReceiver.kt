package app.vigil.security.screening

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.knowledge.PackVerdict
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.ScamReasoner
import app.vigil.security.ml.ScamJudge
import app.vigil.security.ml.TextVerdict
import app.vigil.security.ai.AiScamCheck

/** Feature 1 (SMS). Every incoming SMS is scored on-device before the user even opens it. */
class SmsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION || !Prefs.smsScreening) return
        val msgs = Telephony.Sms.Intents.getMessagesFromIntent(intent) ?: return
        val now = System.currentTimeMillis()
        if (msgs.any { it.timestampMillis > 0L && it.timestampMillis < app.vigil.security.core.NewMessages.since(null, now) }) return
        val body = msgs.joinToString("") { it.messageBody ?: "" }
        val sender = msgs.firstOrNull()?.displayOriginatingAddress ?: ""
        // The texting app shows this same text as a notification: mark it so it is screened (and counted) once, here.
        app.vigil.security.core.ScreenDedup.mark(body)
        val pending = goAsync()
        val appCtx = context.applicationContext
        Thread {
            try {
                MessageScreener.screen(appCtx, "SMS", sender, body)
                val sent = msgs.firstOrNull()?.timestampMillis?.takeIf { it > 0L }
                app.vigil.security.ai.Subscriptions.observe(appCtx, body, "SMS",
                    sent?.let { java.time.Instant.ofEpochMilli(it).atZone(java.time.ZoneId.systemDefault()).toLocalDate() }, sender)
                app.vigil.security.money.Money.payment(appCtx, body, "SMS")
                if (!NumberIntel.assess(appCtx, sender).inContacts)
                    app.vigil.security.receipt.ReceiptScanner.scanMessageText(appCtx, body, sender, "SMS", "SMS")
            } catch (t: Throwable) {
                // A scoring failure must never crash the receiver: record it and log that the SMS could not be screened.
                app.vigil.security.core.CrashReporter.recordCaught("SmsReceiver.screen", t)
                runCatching { EventLog.add(EventKind.SMS, Severity.LOW, "SMS could not be screened", t.message ?: t.javaClass.simpleName, sender) }
            } finally {
                pending.finish()
            }
        }.start()
    }
}

/**
 * Enterprise-grade message screening with sender intelligence.
 *
 * Design principles:
 * 1. Every message's content is read the same way, whoever sent it: a saved contact's number can be spoofed and
 *    their phone or chat account hacked, so contacts are checked too.
 * 2. Proof, not wording: an alert needs something concrete (see ScamAnalyzer / ScamReasoner).
 * 3. From a saved contact, a bare request a real friend could send ("send me the code for the gate", twenty dollars back) is
 *    left alone or only listed. What a stolen account asks for (gift card numbers, a code for a bank or a messenger, crypto,
 *    money in secret or in a hurry) and proof no real person sends (a fake IRS demand, a phishing link) still alert.
 * 4. A scam split over several texts from one sender is read together (kept in memory for 10 minutes only).
 * 5. Confidence-gated alerting: only alert on HIGH confidence verdicts
 */
object MessageScreener {
    internal fun senderAdjustedSeverity(level: Severity, senderRisk: Severity, contact: Boolean, confidence: Float, forced: Boolean) =
        if (!forced && senderRisk <= Severity.LOW && !contact && confidence < 0.5f) minOf(level, Severity.LOW) else level

    /**
     * What counts as proof beside a knowledge-pack pattern: the rules rated the message MEDIUM or higher on their own,
     * which they only do when they found something decisive, or the sender is known to be bad ([forced]). That the rules
     * noted something is not enough. "This is my new number" is a note, and the analyzer itself says it proves nothing.
     */
    internal fun provenWithoutPack(ruleSeverity: Severity, forced: Boolean) = forced || ruleSeverity >= Severity.MEDIUM

    /** The rating once the pack has been heard: never below what it was, and never above [cap] when there is one. */
    internal fun joinPack(level: PackVerdict.Level, severity: Severity, confidence: Float, cap: Severity?): Pair<Severity, Float> {
        val (sev, conf) = when (level) {
            PackVerdict.Level.ALERT -> maxOf(severity, Severity.HIGH) to maxOf(confidence, 0.8f)
            PackVerdict.Level.CHECK -> maxOf(severity, Severity.MEDIUM) to confidence
            PackVerdict.Level.NONE -> severity to confidence
        }
        return (if (cap != null) minOf(sev, cap) else sev) to conf
    }

    /** The highest rating a message from a saved contact can get, or null for no limit. In a [chat] only for the smallest requests. */
    internal fun contactCap(fromContact: Boolean, forced: Boolean, proofIds: List<String>, text: String, chat: Boolean = false): Severity? =
        if (fromContact && !forced && ScamReasoner.personalOnly(proofIds) && (!chat || proofIds.all { it in SMALL }) && !app.vigil.security.ml.Household.hijacked(text)) Severity.MEDIUM else null
    private val SMALL = setOf("code", "reversal", "secret")

    private const val WINDOW_MS = 10 * 60_000L
    private class Recent(val at: Long, val body: String, val alerted: Boolean)
    private val recent = object : LinkedHashMap<String, ArrayDeque<Recent>>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, ArrayDeque<Recent>>?) = size > 100
    }

    private fun earlier(sender: String, now: Long): List<Recent> = synchronized(recent) {
        if (sender.isBlank()) return emptyList()
        val q = recent[sender] ?: return emptyList()
        while (q.isNotEmpty() && now - q.first().at > WINDOW_MS) q.removeFirst()
        q.toList()
    }

    private fun remember(sender: String, r: Recent) {
        if (sender.isBlank()) return
        synchronized(recent) {
            val q = recent.getOrPut(sender) { ArrayDeque() }
            q.addLast(r)
            while (q.size > 4) q.removeFirst()
        }
    }

    /**
     * Screen an incoming message.
     *
     * @param ctx Android context
     * @param channel Source channel ("SMS", "WhatsApp message", etc.)
     * @param sender Sender identifier (phone number, name, etc.)
     * @param body Message body text
     * @param minAlertSeverity Minimum severity to trigger a user-facing alert.
     *                         Default MEDIUM, but NotificationListener may raise this
     *                         for high-frequency apps (group chats).
     */
    fun screen(ctx: Context, channel: String, sender: String, body: String, minAlertSeverity: Severity = Severity.MEDIUM,
               /** The second look, after its links were looked up ([LinkFollowUp]). */
               followed: Boolean = false,
               /** What Android says about who wrote it in a chat app ([NoticePreview.identities]). The name alone is not proof. */
               ids: List<String> = emptyList(), originPackage: String = "") {
        if (NoticePreview.placeholder(body)) return
        val now = System.currentTimeMillis()
        val kind = if (channel == "SMS") EventKind.SMS else EventKind.MESSAGE
        if (channel == "SMS" && !followed) runCatching { app.vigil.security.guardian.CallStoryWatch.onWords(ctx, body) }
        if (!followed && CodeFlood.isCode(body)) runCatching { CodeFlood.seen(ctx, body, sender) }

        // --- Stage 1: Sender intelligence (number + name / alpha ID) ---
        val numberV = if (channel == "SMS") NumberIntel.assess(ctx, sender) else null
        // A chat app can show an unsaved sender as a number, and give the number or address book entry of the others.
        val fromContact = if (channel == "SMS") numberV?.inContacts == true
            else runCatching { NumberIntel.savedContact(ctx, ids + NoticePreview.identities(listOf("tel:$sender").filter { sender.none(Char::isLetter) })) }.getOrDefault(false)
        // Only a number says anything here. Chat accounts are taken over every day, so there the name excuses nothing but small requests.
        val vouched = fromContact && channel == "SMS"
        // Alphanumeric IDs and spoofed brand names (IRS, PayPal, Amazon, bank names, …)
        val nameV = NameAndSpamDetector.assessName(sender)

        // --- Stage 2: Content analysis (the same for every sender, saved contacts included) ---
        // Friends write about money and hurry too, so for people the person knows only real demands count, not the tone.
        val known = fromContact || (channel != "SMS" && sender.any { it.isLetter() })
        val hijacked = app.vigil.security.ml.Household.hijacked(body)
        // How a text reads does not count for a contact, unless it asks for what a stolen account asks for. Chat accounts are taken over
        // far more often than numbers, so there it always counts.
        val at = if (vouched && !hijacked) 2f else if (known) 0.95f else app.vigil.security.ml.MessageModel.SCAM
        val stranger = !fromContact && sender.count { it.isDigit() } >= 10 && sender.none { it.isLetter() }
        // A call from a scammer, then a text: what just happened on this phone counts too.
        val before = if (vouched) "" else Recently.trouble(now, sender)
        var v = ScamAnalyzer.analyze(ctx, body, wordingAt = at, stranger = stranger, around = before.isNotEmpty(), contact = fromContact)
        var detail = body
        // "I am from IRS" then "you owe $1500" as two texts: read the sender's recent texts together.
        val historyKey = if (sender.isBlank()) "" else "${originPackage.ifBlank { channel }}\u0000$sender"
        val prior = earlier(historyKey, now)
        if (v.evidence.isEmpty() && prior.isNotEmpty() && prior.none { it.alerted }) {
            val joined = (prior.map { it.body } + body).joinToString("\n")
            val jv = ScamAnalyzer.analyze(ctx, joined, wordingAt = at, stranger = stranger, around = before.isNotEmpty(), contact = fromContact)
            if (jv.evidence.isNotEmpty()) { v = jv; detail = joined }
        }
        // Category classification + detection history (Scam Intelligence screen); never allowed to break screening
        if (!followed) app.vigil.security.scamintel.ScamIntelligence.observe(sender, body)
        if (v.severity >= Severity.HIGH && v.evidence.isNotEmpty() && !vouched) runCatching { app.vigil.security.guardian.CallStoryWatch.note(ctx, app.vigil.security.guardian.Sign.SCAM_MESSAGE) }

        // --- Stage 3: Verdict fusion ---
        var sev = v.severity
        var confidence = v.confidence
        var reason: String? = null
        var forced = false // user said "scam", enterprise block list, or a number reported as a scammer

        // Apply user feedback overrides
        val userSaid = app.vigil.security.core.Feedback.override(sender, body)?.takeUnless {
            it == 0 && (v.overridesSender || v.urls.any { u -> u.severity >= Severity.MEDIUM } ||
                v.proofs.any { p -> p.strong && p.id != app.vigil.security.ml.ScamAnalyzer.WORDING })
        }
        when (userSaid) {
            1 -> { sev = maxOf(sev, Severity.HIGH); confidence = 0.95f; forced = true; reason = "Previously reported as a scam" }
            0 -> { sev = Severity.INFO; confidence = 0.95f }
        }

        // Trusted payees: "my number changed" / "pay somewhere new" get a call-back check. Runs after the person's own
        // "not a scam" mark is known, so a sender they cleared is left alone. It never throws.
        if (!followed) app.vigil.security.payment.PaymentGuard.screen(ctx, channel, sender, body, fromContact, userSaid)

        // Enterprise blocklist
        if (app.vigil.security.enterprise.EnterpriseClient.isBlockedSender(sender) ||
            v.urls.any { app.vigil.security.enterprise.EnterpriseClient.isBlockedHost(it.host) }) {
            sev = maxOf(sev, Severity.HIGH)
            reason = "Sender or link blocked by your organization"
            confidence = 0.9f
            forced = true
        }

        // Number intelligence adjustments
        if (numberV != null) {
            // High-risk number boosts severity
            if (numberV.severity >= Severity.HIGH && sev < Severity.HIGH) {
                reason = numberV.reasons.firstOrNull() ?: "High-risk sender"
                sev = Severity.HIGH
                confidence = maxOf(confidence, 0.7f)
                forced = true
            }
            sev = senderAdjustedSeverity(sev, numberV.severity, numberV.inContacts, v.confidence, forced)
        }

        // Name / alphanumeric sender impersonation (IRS, bank, Apple, PayPal, …)
        if (NameAndSpamDetector.warnForMessage(nameV, v.verdictStage)) {
            sev = maxOf(sev, nameV.severity)
            confidence = maxOf(confidence, nameV.score)
            if (nameV.score >= 0.55f) { forced = true; reason = reason ?: nameV.reasons.firstOrNull() ?: "Suspicious sender name" }
        }
        // Brand-name sender + scam content language = strong combined signal
        if (nameV.impersonates != null && v.severity >= Severity.MEDIUM) {
            sev = maxOf(sev, Severity.HIGH)
            reason = reason ?: "Possible impersonation of ${nameV.impersonates}"
            confidence = maxOf(confidence, 0.8f)
            forced = true
        }

        // --- Knowledge pack wording patterns. They can raise attention, never lower it, and never alert alone:
        // a pattern by itself only lists the message to check; it takes an "alert" pattern plus proof from the rules
        // (or a forced sender) to alert. A message the person marked safe is left alone.
        val pack = runCatching { app.vigil.security.knowledge.KnowledgeHub.matchMessage(detail) }
            .getOrDefault(app.vigil.security.knowledge.PatternMatch.NONE)
        val packLevel = if (userSaid == 0) PackVerdict.Level.NONE
            else PackVerdict.level(pack, otherSignal = provenWithoutPack(v.severity, forced))
        val packNote = pack.hits.firstOrNull()?.takeIf { packLevel != PackVerdict.Level.NONE }
            ?.let { "Matches a newly reported scam wording: ${it.label}" }
        // A saved contact asking for a small favor may really be them: list it to check, don't sound the alarm. Not for what a
        // stolen account asks for. This is the last word on the rating, so a pack pattern can't turn it back into an alarm.
        val cap = contactCap(fromContact, forced, v.proofIds, detail, chat = channel != "SMS")
        joinPack(packLevel, sev, confidence, cap).let { (s, c) -> sev = s; confidence = c }

        // --- Stage 4: Confidence-gated alerting ---
        val tags = listOfNotNull(app.vigil.security.incident.ChannelContext.tag(originPackage)) + v.patterns.map { it.id } + v.proofIds.filter { it == "delivery" } +
            app.vigil.security.incident.NextRisk.tags(v.proofs.filter { it.strong }.map { it.id }) + v.urls.filter { !it.safe }.map { "url:" + it.host } +
            if (packNote != null) pack.tags() else emptyList()

        val threshold = maxOf(Severity.HIGH, minAlertSeverity)
        // Unchanged: the pack's own note is not counted as proof here, so a pack can never be the only reason for an alert.
        val shouldAlert = sev >= threshold && confidence >= 0.7f && (v.evidence.isNotEmpty() || forced)
        val base = if (reason != null && v.evidence.isEmpty()) v.copy(summary = reason, evidence = listOf(reason)) else v
        val result = if (packNote == null) base
            else base.copy(evidence = base.evidence + packNote, summary = if (base.evidence.isEmpty()) packNote else base.summary)

        // --- Stage 4b: nothing to alert about yet, and there is a link nobody looked behind: a short link, or a site Vigil does not know.
        if (!followed && !shouldAlert && !forced && userSaid != 0 && !vouched && LinkFollowUp.needed(body)) {
            Thread { runCatching { LinkFollowUp.look(ctx, body); screen(ctx, channel, sender, body, minAlertSeverity, followed = true, ids = ids, originPackage = originPackage) }.onFailure { app.vigil.security.core.CrashReporter.recordCaught("SmsReceiver.followed", it) } }.start()
            return
        }

        // --- Stage 5: Vigil's AI reads what the rules didn't flag, however it's worded, spelled or in whatever language.
        // It runs on its own thread (the on-device AI takes a few seconds) and alerts only when it can quote the scam
        // words that are really in the message (see ScamJudge). Messages the person marked safe are left alone.
        if (threshold == Severity.HIGH && !shouldAlert && !forced && userSaid != 0 && AiScamCheck.available(ctx) && AiScamCheck.worth(ctx, detail, fromContact)) {
            remember(historyKey, Recent(now, body, false))
            AiScamCheck.later {
                val ruleSays = if (sev >= Severity.MEDIUM && result.evidence.isNotEmpty()) "suspicious" else "safe"
                val ai = AiScamCheck.ask(ctx, detail, channel, fromContact, ruleSays)?.let { ScamJudge.decide(it.verdict, detail, fromContact).copy(unread = it.unread) }
                report(ctx, kind, channel, sender, fromContact, detail, result, sev, tags, false, ai, body, prior.any { it.body != body })
            }
            return
        }
        val alerted = report(ctx, kind, channel, sender, fromContact, detail, result, sev, tags, shouldAlert, null, body, prior.any { it.body != body })
        remember(historyKey, Recent(now, body, alerted))
    }

    /**
     * Records what the rules ([rulesAlert]) or Vigil's AI ([ai]) found, and notifies about it; otherwise logs the message
     * as screened. True when the message was found to be a scam. When another check already notified about the same text
     * (a trusted-payee call-back check, say) there is no second notification, but the record is the same as without it.
     */
    internal fun report(ctx: Context, kind: EventKind, channel: String, sender: String, fromContact: Boolean, detail: String,
                        v: TextVerdict, sev: Severity, tags: List<String>, rulesAlert: Boolean, ai: ScamJudge.Decision?, current: String = detail, recent: Boolean = false): Boolean {
        val aiAlert = ai?.outcome == ScamJudge.Outcome.ALERT
        val flagged = rulesAlert || aiAlert
        val who = sender.ifBlank { "unknown" }
        fun keep(e: app.vigil.security.core.SecurityEvent) = app.vigil.security.proof.ProofStore.keep(ctx, e) {
            val said = v.proofs.map { it.text }.toSet()
            val file = app.vigil.security.proof.Proofs.message(ctx, detail, v, sender, fromContact, v.evidence.filter { it !in said }, if (ai != null && ai.outcome != ScamJudge.Outcome.NONE) ai.evidence else "",
                before = Recently.trouble(e.ts, sender, e.id), note = if (channel == "SMS") "" else "Read from the notification. The app may have cut a long message short there.")
            val request = app.vigil.security.email.MailIntent.read(detail, sms = true)
            val context = buildList {
                if (recent && request.verify.isNotBlank()) {
                    val note = if (current != detail) "Vigil read this with earlier messages under the same sender label in the past ten minutes."
                        else "Another message used this sender label in the past ten minutes."
                    add(app.vigil.security.proof.Row("Recent conversation", "$note This does not confirm identity."))
                }
                addAll(request.rows())
            }
            file.copy(smsContext = context)
        }
        if (flagged) {
            val level = if (rulesAlert) sev else Severity.HIGH
            val e = EventLog.add(kind, level, "$channel flagged: ${if (rulesAlert) v.summary else "scam found by Vigil's AI"}", detail.take(500), sender, v.score,
                if (rulesAlert) tags else tags + "ai" + ai!!.tags)
            keep(e)
            if (app.vigil.security.core.AlertDedup.first(detail)) Notifier.alert(ctx,
                if (fromContact) "Suspicious $channel from your contact $who" else "Suspicious $channel from $who",
                (if (rulesAlert) app.vigil.security.proof.Proofs.short(detail, v.evidence, v.urls).ifBlank { v.summary } else ai!!.evidence) +
                    (app.vigil.security.incident.NextRisk.path(tags)?.let { " " + app.vigil.security.i18n.tr(it.watch) } ?: "") +
                    if (fromContact) " It came from a saved contact, whose number can be faked or phone hacked: call them on a number you know first." else "",
                level, route = app.vigil.security.proof.ProofStore.route(e))
        } else {
            // Log everything for audit trail, but don't bother the user
            // Only something concrete is listed as a warning; a message with ordinary wording is just "screened".
            val aiCheck = ai?.outcome == ScamJudge.Outcome.CHECK
            val worthALook = aiCheck || (sev >= Severity.MEDIUM && v.evidence.isNotEmpty())
            val twice = !worthALook && v.lookTwice; val partly = !worthALook && !twice && (v.unread || ai?.unread == true)
            keep(EventLog.add(kind, if (worthALook) Severity.MEDIUM else Severity.INFO,
                when {
                    aiCheck -> "Check this $channel from $who: ${ai!!.evidence}"
                    worthALook -> "Check this $channel from $who: ${v.evidence.first()}"
                    twice -> "Look twice at this $channel from $who"
                    partly -> "$channel from $who is too long and was read only in part"
                    v.verdictStage == app.vigil.security.ml.PromotionContext.STAGE -> "$channel appears promotional"
                    fromContact -> "$channel from saved contact: looks normal"
                    else -> "$channel screened: looks normal"
                },
                v.summary, sender, v.score, (if (aiCheck) tags + "ai" + ai!!.tags else tags) + (if (twice) listOf(ScamAnalyzer.TAG_TWICE) else if (partly) listOf(ScamAnalyzer.TAG_PART) else emptyList())))
        }
        return flagged
    }
}
