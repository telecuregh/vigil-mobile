package app.vigil.security.deepfake

import app.vigil.security.core.Severity
import app.vigil.security.ml.TextVerdict

/**
 * What is said in a call, judged while it is said. Pure logic, so it is tested without a phone. The words live in memory
 * only, and only the last [KEEP] of them.
 *
 * A call is read again and again as it goes on, so one odd moment must not set it off: the wording has to read like a scam
 * twice in a row. A demand no real company makes (gift cards, the code, remote access) counts at once.
 */
internal class CallWords(private val analyze: (String) -> TextVerdict) {
    private val words = ArrayDeque<String>()
    private var inRow = 0
    var analyses = 0; private set
    var heard = 0; private set

    /** Returns why this call sounds like a scam, or null. */
    fun add(said: String): String? {
        val new = said.trim().split(Regex("\\s+")).filter { it.isNotBlank() }
        if (new.isEmpty()) return null
        heard += new.size
        words.addAll(new)
        while (words.size > KEEP) words.removeFirst()
        FamilyPressure.reason(words.joinToString(" "))?.let { return it }
        if (words.size < ENOUGH) return null
        val v = analyze(words.joinToString(" "))
        analyses++
        val rule = v.proofIds.zip(v.evidence).firstOrNull { it.first in AT_ONCE && v.severity >= Severity.HIGH }
        if (rule != null) return rule.second
        inRow = if (v.severity >= Severity.HIGH && v.evidence.isNotEmpty()) inRow + 1 else 0
        return if (inRow >= 2) v.evidence.first() else null
    }

    fun clear() { words.clear(); inRow = 0 }

    companion object {
        const val KEEP = 150
        const val ENOUGH = 18
        val AT_ONCE = setOf("giftpay", "code", "remote", "safeacct", "cashcourier", "seed", "blackmail", "ssn", "digitalarrest", "never-move", "never-collect", "never-gift", "never-crypto", "never-hostage")
    }
}


/** Main-thread progress. A completed check covers only the segment it received. */
internal class SpeechCoverage(start: Long) {
    private var last = start
    var warning: String? = null
    fun received(at: Long) { last = at }
    fun display(message: String): String {
        val prior = warning ?: return message
        return if (message == SILENCE || message == FAILURE) "$prior $message" else prior
    }
    fun status(now: Long, checked: Boolean = false, failed: Boolean = false): String = when {
        now - last >= 30_000L -> SILENCE
        failed -> FAILURE
        checked -> "Listening. The latest speech segment was checked."
        else -> "Listening. Waiting for enough words to check."
    }
    companion object {
        const val FAILURE = "Speech analysis failed. This part of the call was not checked."
        const val SILENCE = "No recent speech detected. This part of the call is not being checked."
    }
}
