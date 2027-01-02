package app.vigil.security.core

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.provider.Telephony
import app.vigil.security.edition.Edition
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.screening.NoticePreview
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/** Used by the IO worker only. Never retain the returned body in the review report. */
internal class ReviewSources(ctx: Context, events: List<SecurityEvent>) {
    private val app = ctx.applicationContext
    private val sms = ReviewSms(events)

    // Older quiet email events have no provider ID or mailbox. A display name
    // and an arrival time cannot establish which email was originally scanned.
    suspend fun original(e: SecurityEvent): String? {
        if (!Edition.FULL || e.kind != EventKind.SMS) return null
        return sms.read(e, allowed = {
            Prefs.smsScreening &&
                app.checkSelfPermission(Manifest.permission.READ_SMS) == PackageManager.PERMISSION_GRANTED &&
                app.checkSelfPermission(Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED &&
                sms.isolated(EventLog.events.value, e)
        }) { address, start, end ->
            // Parameterized exact address, no contact lookup, provider writes or inbox-wide scan.
            app.contentResolver.query(
                Telephony.Sms.Inbox.CONTENT_URI, arrayOf("address", "date", "body"),
                "address = ? AND date BETWEEN ? AND ?",
                arrayOf(address, start.toString(), end.toString()), null
            )?.use { cursor ->
                if (!cursor.moveToFirst() || !cursor.isLast) return@use null
                ReviewSms.Incoming(cursor.getString(0).orEmpty(), cursor.getLong(1), cursor.getString(2).orEmpty())
            }
        }
    }
}

/** A possible correspondence for a previously quiet text, never a reason to lower a warning.
 * The receiver logs after screening. Require an isolated pair in both the log and the inbox. */
internal class ReviewSms(events: List<SecurityEvent>) {
    // Do not synthesize a toString() containing message bodies.
    class Incoming(val address: String, val received: Long, val body: String)

    private val candidates = events.asSequence().filter { it.kind == EventKind.SMS && eligible(it) }
        .sortedByDescending { it.ts }.take(300).filter { isolated(events, it) }.toSet()

    // Check the snapshot and the live log. A dismissal or another text arriving
    // while the provider is open can invalidate a previously unique pair.
    fun isolated(log: List<SecurityEvent>, event: SecurityEvent): Boolean =
        log.asSequence().filter { other ->
            other.id == event.id || (other.kind == EventKind.SMS && other.source == event.source &&
                other.ts in (event.ts - ISOLATION)..(event.ts + ISOLATION))
        }.singleOrNull() == event

    suspend fun read(
        event: SecurityEvent,
        allowed: () -> Boolean,
        now: () -> Long = System::currentTimeMillis,
        since: (Long) -> Long = { NewMessages.since(null, it) },
        single: (String, Long, Long) -> Incoming?
    ): String? {
        if (event !in candidates) return null
        currentCoroutineContext().ensureActive()
        try {
            if (!allowed()) return null
            val at = now()
            val floor = since(at)
            if (!NewMessages.fresh(event.ts, floor, at)) return null
            val row = single(event.source, maxOf(floor, event.ts - ISOLATION), minOf(at, event.ts + ISOLATION))
                ?: return null
            currentCoroutineContext().ensureActive()
            if (!allowed() || row.address != event.source ||
                row.received !in (event.ts - 10_000L)..(event.ts + 2_000L) ||
                row.received !in floor..at) return null
            // A permission or screening reset, or crossing the rolling day boundary,
            // can invalidate an otherwise unique result while the provider was busy.
            val end = now()
            val latest = since(end)
            if (!NewMessages.fresh(event.ts, latest, end) || !NewMessages.fresh(row.received, latest, end)) return null
            return row.body.takeIf { it.length in 1..20_000 && !NoticePreview.placeholder(it) }
        } catch (cancel: CancellationException) {
            throw cancel
        } catch (_: Exception) {
            // Unavailable provider, permissions or incomplete records leave this entry unchecked.
            return null
        }
    }

    private companion object {
        const val ISOLATION = 30_000L

        fun eligible(e: SecurityEvent): Boolean {
            if (e.ts !in 1L..(Long.MAX_VALUE - ISOLATION) || e.source.isBlank() ||
                e.source.length > 64 || e.source.trim() != e.source || e.source.any { it.isISOControl() } ||
                EventLog.TAG_READ_ON_SCREEN in e.tags || ScamAnalyzer.TAG_PART in e.tags) return false
            return when (e.severity) {
                Severity.INFO -> e.title == "SMS screened: looks normal" ||
                    e.title == "SMS from saved contact: looks normal" || e.title == "SMS appears promotional" ||
                    (e.title == "Look twice at this SMS from ${e.source}" && ScamAnalyzer.TAG_TWICE in e.tags)
                Severity.LOW -> e.title == "SMS could not be screened"
                else -> false
            }
        }
    }
}
