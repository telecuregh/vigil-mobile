package app.vigil.security.core

import app.vigil.security.ml.UrlFeaturizer
import java.util.Calendar
import java.util.TimeZone

/**
 * The connected picture: what Vigil's tools found when their results are read together. A call screener sees one call and
 * a mail filter sees one email; only an app that runs all of them can see that the same number called and texted, that
 * the scam attempts began after a breach, or that the same fake site arrived by text and by email.
 *
 * Rules, to keep this accurate:
 *  - Only proven alerts count (HIGH or CRITICAL). Screened-and-normal items and "check this" notes never do.
 *  - Every finding needs at least two separate alerts, and says exactly which ones it is built on.
 *  - It reports what happened and in what order. It never claims to know who is behind it.
 * Everything is worked out on the phone from the history already stored there.
 */
object Insights {
    data class Insight(
        val id: String,
        val severity: Severity,
        val title: String,
        val body: String,
        /** What to do about it. */
        val action: String,
        /** "2 calls, 1 text": the alerts this finding is built on. */
        val basedOn: String,
        val eventIds: List<Long>,
    )

    private const val DAY = 86_400_000L
    private val COMM = setOf(EventKind.CALL, EventKind.SMS, EventKind.MESSAGE, EventKind.EMAIL, EventKind.LINK, EventKind.DEEPFAKE)
    private val HOST = Regex("\\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,24})\\b", RegexOption.IGNORE_CASE)

    private fun word(k: EventKind, n: Int): String {
        val (one, many) = when (k) {
            EventKind.CALL -> "call" to "calls"; EventKind.SMS -> "text" to "texts"; EventKind.MESSAGE -> "message" to "messages"
            EventKind.EMAIL -> "email" to "emails"; EventKind.LINK -> "link" to "links"; EventKind.DEEPFAKE -> "voice alert" to "voice alerts"
            EventKind.IDENTITY -> "breach alert" to "breach alerts"; EventKind.RADAR -> "tracker alert" to "tracker alerts"
            EventKind.NETWORK -> "network alert" to "network alerts"; else -> "alert" to "alerts"
        }
        return "$n ${if (n == 1) one else many}"
    }
    private fun based(evs: List<SecurityEvent>) = evs.groupBy { it.kind }.entries.sortedBy { it.key.ordinal }.joinToString(", ") { word(it.key, it.value.size) }
    private fun digits(s: String) = s.filter { it.isDigit() }.takeLast(10).takeIf { it.length >= 7 }
    private fun sites(e: SecurityEvent): Set<String> {
        val text = if (e.kind == EventKind.LINK) e.source else "${e.title}\n${e.detail}"
        return HOST.findAll(text).map { UrlFeaturizer.registeredDomain(it.groupValues[1].lowercase()) }
            .filter { it.isNotBlank() && it !in UrlFeaturizer.KNOWN_GOOD }.toSet()
    }
    private fun hour(h: Int) = when { h == 0 -> "12 AM"; h < 12 -> "$h AM"; h == 12 -> "12 PM"; else -> "${h - 12} PM" }

    /** Newest history first or in any order. [zone] only matters for the time-of-day finding. */
    fun build(events: List<SecurityEvent>, now: Long = System.currentTimeMillis(), zone: TimeZone = TimeZone.getDefault()): List<Insight> {
        val proven = events.filter { it.severity >= Severity.HIGH && it.isThreat && now - it.ts in 0..90 * DAY && "ai-cleared" !in it.tags }
        val comm = proven.filter { it.kind in COMM }
        val month = comm.filter { now - it.ts <= 30 * DAY }
        val out = ArrayList<Insight>()

        // 1. One number, more than one way in.
        month.filter { it.kind == EventKind.CALL || it.kind == EventKind.SMS || it.kind == EventKind.DEEPFAKE }
            .mapNotNull { e -> digits(e.source)?.let { it to e } }.groupBy({ it.first }, { it.second })
            .filter { it.value.map { e -> e.kind }.toSet().size >= 2 }.entries.sortedByDescending { it.value.size }.take(2).forEach { (num, evs) ->
                out += Insight("number-$num", Severity.HIGH, "The same number reached you more than one way",
                    "A number ending in ${num.takeLast(4)} set off ${based(evs)}. One number trying a call and then a text is a planned attempt, not a wrong number.",
                    "Block the number, and don't call back or reply. If it claims to be a company you use, call the number on your card or statement instead.",
                    based(evs), evs.map { it.id })
            }

        // 2. One scam site, more than one channel.
        month.flatMap { e -> sites(e).map { it to e } }.groupBy({ it.first }, { it.second })
            .mapValues { it.value.distinctBy { e -> e.id } }.filter { it.value.map { e -> e.kind }.toSet().size >= 2 }
            .entries.sortedByDescending { it.value.size }.take(2).forEach { (site, evs) ->
                out += Insight("site-$site", Severity.HIGH, "The same scam site came at you from different directions",
                    "$site showed up in ${based(evs)}. Whoever runs it has more than one of your contact details.",
                    "Don't open it from any of them. If you already typed a password there, change that password now, wherever you use it.",
                    based(evs), evs.map { it.id })
            }

        // 3. A wave: several proven attempts, across tools, in three days.
        val recent = comm.filter { now - it.ts <= 7 * DAY }.sortedBy { it.ts }
        var best: List<SecurityEvent> = emptyList()
        for (i in recent.indices) {
            val w = recent.drop(i).takeWhile { it.ts - recent[i].ts <= 3 * DAY }
            if (w.size > best.size) best = w
        }
        if (best.size >= 3 && best.map { it.kind }.toSet().size >= 2) {
            out += Insight("wave", if (best.size >= 5) Severity.CRITICAL else Severity.HIGH, "You are being targeted this week",
                "${best.size} scam attempts reached you within three days, through ${best.map { it.kind }.toSet().size} different routes. Attempts that arrive together are usually one group working from one list.",
                "Be extra careful for the next few days: no codes, payments or passwords to anyone who contacts you first, however real it sounds.",
                based(best), best.map { it.id })
        }

        // 4. Attempts that began after a breach alert.
        proven.filter { it.kind == EventKind.IDENTITY && now - it.ts >= 3 * DAY }.maxByOrNull { it.ts }?.let { b ->
            val after = comm.filter { it.ts > b.ts && it.ts - b.ts <= 14 * DAY }
            val before = comm.count { it.ts < b.ts && b.ts - it.ts <= 14 * DAY }
            if (after.size >= 3 && after.size >= 2 * before + 1) {
                out += Insight("after-breach", Severity.HIGH, "Scam attempts rose after your details were found in a breach",
                    "In the two weeks before the breach alert ShieldLark caught $before; in the two weeks after it caught ${after.size}. Leaked addresses and numbers are sold in lists, and this is what being on one looks like.",
                    "Change the password for the breached account and anywhere else you used it, turn on two-step sign-in, and expect messages that mention that company by name.",
                    based(listOf(b) + after), listOf(b.id) + after.map { it.id })
            }
        }

        // 5. A cloned-voice call beside a message asking for something: the "family emergency" setup.
        month.filter { it.kind == EventKind.DEEPFAKE }.maxByOrNull { it.ts }?.let { v ->
            val near = month.filter { it.kind != EventKind.DEEPFAKE && kotlin.math.abs(it.ts - v.ts) <= 2 * DAY }
            if (near.isNotEmpty()) {
                out += Insight("voice", Severity.CRITICAL, "A possible cloned voice and a scam message arrived together",
                    "Within two days of a call that sounded computer-made, ShieldLark also caught ${based(near)}. Scammers pair a familiar-sounding voice with a message asking for money.",
                    "Agree a family code word that only you and your relatives know. If a relative calls in trouble, hang up and call them back on the number you already have.",
                    based(listOf(v) + near), listOf(v.id) + near.map { it.id })
            }
        }

        // 6. Two different tools each found a sign that this phone's location is being followed.
        val trackers = proven.filter { it.kind == EventKind.RADAR && "tracker" in it.tags && now - it.ts <= 30 * DAY }
        val towers = proven.filter { it.kind == EventKind.NETWORK && it.severity == Severity.CRITICAL && "cell" in it.tags && now - it.ts <= 30 * DAY }
        if (trackers.isNotEmpty() && towers.isNotEmpty()) {
            val evs = trackers + towers
            out += Insight("location", Severity.CRITICAL, "Two separate signs that your location may be followed",
                "The tracker radar found a tracker moving with you, and the cell tower check found a suspicious tower, both in the last 30 days. Either one alone can be chance; together they are worth acting on.",
                "Search your bag and car for a tracker, review who can see your location, and if you feel unsafe, speak to the police or a domestic violence hotline from a different phone.",
                based(evs), evs.map { it.id })
        }

        // 7. When the attempts come.
        if (month.size >= 6) {
            val cal = Calendar.getInstance(zone)
            val hours = month.map { cal.timeInMillis = it.ts; cal.get(Calendar.HOUR_OF_DAY) }
            val start = (0..23).maxByOrNull { s -> hours.count { (it - s + 24) % 24 < 4 } }!!
            val inWindow = hours.count { (it - start + 24) % 24 < 4 }
            if (inWindow * 10 >= month.size * 6) {
                out += Insight("hours", Severity.MEDIUM, "Most attempts reach you between ${hour(start)} and ${hour((start + 4) % 24)}",
                    "$inWindow of the ${month.size} scam attempts in the last 30 days arrived in that four-hour window.",
                    "Treat unexpected calls and messages in those hours with extra doubt, and let unknown callers go to voicemail.",
                    based(month), month.map { it.id })
            }
        }
        return out.sortedByDescending { it.severity }
    }
}
