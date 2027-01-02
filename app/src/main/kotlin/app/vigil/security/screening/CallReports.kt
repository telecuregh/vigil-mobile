package app.vigil.security.screening

import android.content.Context
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.time.LocalDate
import java.time.ZoneOffset

/** Exact displayed numbers, never a claim about who placed the call. */
internal data class VoiceReports(val recorded: Int, val dialed: Int, val abandoned: Int, val live: Int, val latest: LocalDate) {
    val total get() = recorded + dialed + abandoned + live
    val automated get() = recorded + dialed
}

/** Fixed-width, sorted FCC aggregates. No subscriber information, raw digits or live API call. */
internal class VoiceIndex(private val bytes: ByteArray) {
    private val data = ByteBuffer.wrap(bytes)
    private val day = LocalDate.ofEpochDay(data.getInt(4).toLong())
    val size = data.getInt(8)
    init {
        require(data.getInt(0) == 0x534c5631 && size in 1..220000 && bytes.size == 12 + 22 * size)
    }

    fun match(number: String, today: LocalDate): VoiceReports? {
        if (!US.matches(number) || today.isBefore(day) || today.isAfter(day.plusDays(120))) return null
        val hash = MessageDigest.getInstance("SHA-256").digest(number.toByteArray(Charsets.US_ASCII))
        var low = 0
        var high = size - 1
        while (low <= high) {
            val mid = (low + high) ushr 1
            val offset = 12 + mid * 22
            var cmp = 0
            for (i in 0 until 12) {
                cmp = (bytes[offset+i].toInt() and 255) - (hash[i].toInt() and 255)
                if (cmp != 0) break
            }
            when {
                cmp < 0 -> low = mid + 1
                cmp > 0 -> high = mid - 1
                else -> {
                    fun read(i: Int) = data.getShort(offset + 12 + 2*i).toInt() and 65535
                    val last = LocalDate.ofEpochDay(read(4).toLong())
                    if (last >= day || last < today.minusDays(365)) return null
                    return VoiceReports(read(0),read(1),read(2),read(3),last).takeIf { it.total > 0 }
                }
            }
        }
        return null
    }

    companion object { val US = Regex("""\+1[2-9][0-9]{2}[2-9][0-9]{6}""") }
}

data class CallReport(
    val headline: String, val detail: String, val caution: Boolean = false,
    val scam: Boolean = false, val voiceOnly: Boolean = false
)

internal object CallReports {
    @Volatile private var index: VoiceIndex? = null
    private const val DAY = 86400000L

    private fun lookup(ctx: Context, number: String): VoiceReports? {
        if (!VoiceIndex.US.matches(number)) return null
        return runCatching {
            val loaded = index ?: synchronized(this) {
                index ?: ctx.assets.open("fcc-voice.bin").use { VoiceIndex(it.readBytes()) }.also { index = it }
            }
            loaded.match(number, LocalDate.now(ZoneOffset.UTC))
        }.getOrNull()
    }

    fun forNumber(ctx: Context, number: String): CallReport? {
        if (!VoiceIndex.US.matches(number)) return null
        return summarize(number, lookup(ctx,number), EventLog.loadedForCalls(), System.currentTimeMillis())
    }

    fun summarize(number: String, fcc: VoiceReports?, history: List<SecurityEvent>, now: Long): CallReport? {
        if (!VoiceIndex.US.matches(number)) return null
        var promotions = 0
        var flagged = 0
        for (event in history) {
            if (event.kind != EventKind.SMS || event.ts !in now - 90*DAY..now || EventLog.TAG_READ_ON_SCREEN in event.tags) continue
            if (event.source.length !in 10..32 || event.source.any { it !in "+0123456789 ().-" }) continue
            if (event.source != number && (event.source.filter(Char::isDigit).takeLast(10) != number.drop(2) ||
                    NumberIntel.normalize(event.source) != number)) continue
            if (event.severity >= Severity.HIGH && event.title.startsWith("SMS flagged:")) flagged++
            if (event.severity == Severity.INFO && event.title == "SMS appears promotional") promotions++
        }
        val details = buildList {
            if (flagged > 0) add("A text from this number triggered a high-risk warning.")
            if (fcc != null) {
                val count = if (fcc.total == 1) "1 FCC complaint" else "${fcc.total} FCC complaints"
                add("$count · ${fcc.latest}")
            }
            if (promotions > 0 && flagged == 0) add("Promotional texts from this number in the last 90 days.")
        }.joinToString("\n")
        val label = when {
            flagged > 0 -> "Possible scam"
            fcc != null && fcc.automated > 0 && fcc.automated * 2 >= fcc.total -> "Robocall reported"
            fcc != null && fcc.abandoned > 0 && fcc.abandoned * 2 >= fcc.total -> "Hang-up call reported"
            promotions > 0 -> "Possible marketing"
            fcc != null -> "Unwanted call reported"
            else -> return null
        }
        return CallReport(label, details, flagged > 0 || (fcc?.total ?: 0) >= 3,
            scam = flagged > 0, voiceOnly = fcc != null && flagged == 0 && promotions == 0)
    }

    fun apply(v: NumberVerdict, report: CallReport): NumberVerdict {
        if (v.inContacts || v.warning != null || v.severity >= Severity.HIGH) return v
        val reason = report.headline + " · " + report.detail.lineSequence().first()
        val prior = v.reasons.filterNot { it == "Unknown number, no local red flags" }
        return v.copy(
            callReport = report,
            reasons = if (v.severity >= Severity.MEDIUM) prior + reason else listOf(reason) + prior,
            severity = if (report.caution) maxOf(v.severity,Severity.MEDIUM) else v.severity,
            score = if (report.caution) maxOf(v.score,0.35f) else v.score
        )
    }
}
