package app.vigil.security.agent

import kotlinx.serialization.Serializable

/** What became of one text the person approved. */
enum class SendState { QUEUED, SENDING, SENT, FAILED, UNKNOWN, EXPIRED, CHANGED, CANCELLED }

/**
 * One text the person approved. [text] is emptied once nothing more can happen to it; [key] stays, so a repeat is noticed.
 * @property parts how many pieces Android has not answered for yet
 */
@Serializable data class Sending(val id: Long, val to: String, val name: String, val text: String, val key: String, val approvedAt: Long,
    val state: SendState, val changedAt: Long, val parts: Int = 0)

/** The rules of the outbox. Pure Kotlin. */
object OutboxRules {
    /** An approval is good for this long. After that the person is asked again. */
    const val GOOD_FOR = 2 * 60 * 60_000L
    /** The same words to the same number inside this time are pointed out before they go again. */
    const val SAME = 24 * 60 * 60_000L
    /** Android normally answers in seconds. */
    const val ANSWER = 10 * 60_000L
    private const val KEEP = 30L * 24 * 60 * 60_000L
    private const val MAX = 200

    private val over = setOf(SendState.SENT, SendState.FAILED, SendState.EXPIRED, SendState.CHANGED, SendState.CANCELLED, SendState.UNKNOWN)

    /** The last ten digits, so "+1 413 555 0100" and "(413) 555-0100" are one person. */
    fun number(n: String) = n.filter(Char::isDigit).let { if (it.length > 10) it.takeLast(10) else it }

    fun key(to: String, text: String): String = java.security.MessageDigest.getInstance("SHA-256")
        .digest((number(to) + "\n" + text.trim().replace(Regex("\\s+"), " ").lowercase()).toByteArray()).joinToString("") { "%02x".format(it) }

    /** The earlier text this one repeats, when it went out, may have gone out, or still waits. */
    fun repeat(all: List<Sending>, to: String, text: String, now: Long): Sending? = key(to, text).let { k ->
        all.lastOrNull { it.key == k && now - it.approvedAt < SAME && it.state in setOf(SendState.SENT, SendState.SENDING, SendState.QUEUED, SendState.UNKNOWN) } }

    fun move(s: Sending, to: SendState, now: Long, parts: Int = s.parts) = s.copy(state = to, changedAt = now, parts = parts, text = if (to in over) "" else s.text)

    /** Android's answer for one piece. One piece that failed means the whole text did not arrive. */
    fun answered(s: Sending, ok: Boolean, now: Long): Sending = when {
        // A late "no" still counts: it is the only true news about that text.
        !ok && s.state in setOf(SendState.SENDING, SendState.UNKNOWN, SendState.SENT) -> move(s, SendState.FAILED, now, 0)
        s.state != SendState.SENDING && s.state != SendState.UNKNOWN -> s
        s.parts > 1 -> s.copy(parts = s.parts - 1, changedAt = now)
        else -> move(s, SendState.SENT, now, 0)
    }

    /** What to do with a waiting text now that there may be a line again. [wroteAt]: when that person last wrote to this phone. */
    fun next(s: Sending, now: Long, line: Boolean, wroteAt: Long): SendState = when {
        s.state != SendState.QUEUED -> s.state
        now - s.approvedAt !in 0..GOOD_FOR -> SendState.EXPIRED
        // They wrote in the meantime, so the words may not fit any more.
        wroteAt > s.approvedAt -> SendState.CHANGED
        line -> SendState.SENDING
        else -> SendState.QUEUED
    }

    /** After a restart: a text that was being handed over may or may not have gone. It is never sent again by itself. */
    fun settle(all: List<Sending>, now: Long): List<Sending> = all.map { if (it.state == SendState.SENDING && now - it.changedAt !in 0..ANSWER) move(it, SendState.UNKNOWN, now) else it }
        .filter { it.state !in over || now - it.changedAt < KEEP }.let { l -> if (l.size <= MAX) l else l.filter { it.state !in over } + l.filter { it.state in over }.takeLast(MAX - l.count { it.state !in over }.coerceAtMost(MAX)) }
}
