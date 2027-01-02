package app.vigil.security.enterprise

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/**
 * The phone's own brake on commands from the console.
 *
 * The server already limits how many phones an admin can lock or wipe in a short time. This is the second line, on the
 * phone itself, for the day the server or an admin login is the thing that was taken over. Before any command runs,
 * the phone checks six things and refuses when one fails:
 *
 *  0. May this phone be controlled at all? Only if its own record says the person enrolled it with an organization's
 *     code ([Enrollment]). A personal phone refuses everything but a check-in and an update check, signed or not.
 *  1. Seen before? A command id is carried out once. If it arrives again, the phone repeats its earlier answer and does
 *     nothing (the console re-sends a command until it has the answer, so this is normal after a lost connection).
 *  2. Signed? Everything that does something to the person or their phone ([SIGNED]) must carry the Vigil server's signature for exactly this phone, this command id
 *     and these times. A check-in and an update check may be unsigned, so a console that has not been updated yet can
 *     still ask for them.
 *  3. Still fresh? Not past its expiry, not issued more than 24 hours ago (7 days for harmless ones), not from the future.
 *  4. Is the phone's own record of earlier commands readable? If not, lock, wipe and unenroll wait an hour.
 *  5. Under the hourly limit for its type, and under the hourly limit for disruptive commands as a whole?
 *
 * Only a command that actually did something counts toward those limits. A lock or wipe that answered "device admin
 * not activated" changed nothing on the phone, so it must not use up the hour and block the real one that follows.
 * Attempts that do nothing have a separate, small limit of their own, so they cannot be used to flood the phone either.
 *
 * Deciding and noting "this command is being carried out" is one step ([claim]), so two check-ins that arrive at the
 * same moment cannot both run the same command. The step after the command is [finish].
 *
 * Every decision is remembered in a small file ([load]/[save]), so restarting the app does not reset the limits or let a
 * command run twice. A refusal's text starts with "refused:"; it goes back to the console as the command's answer,
 * where it is written to the audit log.
 *
 * This file has no Android imports on purpose: it is unit-tested on a plain JVM (CommandBrakeTest).
 */
class CommandBrake(private val load: () -> String?, private val save: (String) -> Unit) {

    /** One command as it arrived. [signed]: null = no signature was sent, otherwise whether the signature checked out. */
    data class Incoming(val id: Long, val type: String, val issuedAt: Long?, val expiresAt: Long?, val signed: Boolean?, val enrollment: Enrollment)

    sealed interface Verdict {
        /** Carry it out. */
        data object Run : Verdict
        /** Do not carry it out. [result] is sent to the console and starts with "refused:". */
        data class Refuse(val result: String) : Verdict
        /** Already handled: do nothing, send the earlier [result] again. */
        data class Replay(val result: String) : Verdict
        /** Another check-in in this app is carrying this very command out right now: do nothing and send no answer; it will. */
        data object Busy : Verdict
    }

    /**
     * [issuedAt] is the console's time stamp on the command (null when it sent none). It is part of what identifies a
     * command, because the console's database can hand out an id again after old rows were deleted: a new command
     * that happens to reuse an id must not be mistaken for a repeat of the old one.
     */
    @Serializable
    internal data class Handled(
        val id: Long, val type: String, val at: Long, val result: String, val ran: Boolean, val issuedAt: Long? = null,
        /**
         * Whether the command counts toward the hourly limits. A command that is still being carried out counts (so a
         * second one cannot start beside it); once it is finished it counts only if it took effect. Null in records
         * written before this field existed, where [ran] decides.
         */
        val counted: Boolean? = null,
    ) {
        val counts: Boolean get() = counted ?: ran
        /** Carried out, and it did nothing (for example "device admin not activated"). */
        val idle: Boolean get() = ran && counted == false
    }

    /**
     * The same command, not merely the same id. A signed command is identified by id, type and issue time, all of which
     * are covered by the signature, so a replay matches and a different command with a reused id does not. When either
     * side has no issue time (an older console), id and type are all there is to go by.
     */
    private fun same(h: Handled, id: Long, type: String, issuedAt: Long?): Boolean =
        h.id == id && h.type == type && (h.issuedAt == null || issuedAt == null || h.issuedAt == issuedAt)

    @Serializable
    internal data class State(val handled: List<Handled> = emptyList(), val lockedUntil: Long = 0)

    private var cached: State? = null
    /** Commands claimed in this run of the app and not finished yet. Not saved: after a restart nothing is in flight. */
    private val inFlight = ArrayList<Handled>()

    /**
     * Decides what to do with [c]. [phoneNow] is this phone's clock (used for the hourly limits). [serverNow] is the
     * console's clock from the same reply that carried the command (used for age and expiry, so a phone whose clock is
     * wrong does not refuse a real lock or accept a stale one); without it the phone's clock is used.
     */
    @Synchronized
    fun check(c: Incoming, phoneNow: Long, serverNow: Long? = null): Verdict {
        c.enrollment.refusal(c.type)?.let { return Verdict.Refuse(it) }
        val st = state(phoneNow)
        st.handled.firstOrNull { same(it, c.id, c.type, c.issuedAt) }?.let { return Verdict.Replay(it.result) }

        if (c.type in SIGNED) {
            if (c.issuedAt == null || c.expiresAt == null || c.signed == null) return Verdict.Refuse("refused: not signed by the ShieldLark server")
            if (!c.signed) return Verdict.Refuse("refused: the signature does not match")
        } else if (c.signed == false) {
            return Verdict.Refuse("refused: the signature does not match")
        }

        val now = serverNow ?: phoneNow
        if (c.expiresAt != null && now > c.expiresAt) return Verdict.Refuse("refused: expired before it reached this phone")
        if (c.issuedAt != null) {
            val age = now - c.issuedAt
            if (age > maxAgeMs(c.type)) return Verdict.Refuse("refused: too old (issued ${age / HOUR_MS} hours ago)")
            if (age < -FUTURE_TOLERANCE_MS) return Verdict.Refuse("refused: dated in the future")
        }

        if (c.type in DISRUPTIVE && phoneNow < st.lockedUntil)
            return Verdict.Refuse("refused: this phone's record of earlier commands could not be read, so lock, wipe and unenroll wait an hour")

        // Entries stamped later than "now" (the clock was set back) still count: moving the clock must not free the budget.
        val recent = st.handled.filter { it.at > phoneNow - HOUR_MS }
        val lastHour = recent.filter { it.counts }
        HOURLY_LIMIT[c.type]?.let { limit ->
            if (lastHour.count { it.type == c.type } >= limit) return Verdict.Refuse("refused: too many ${c.type} commands in an hour (limit $limit)")
            // Tried and did nothing: these leave the limit above alone, but they are not free either.
            if (recent.count { it.idle && it.type == c.type } >= IDLE_ATTEMPTS_PER_HOUR)
                return Verdict.Refuse("refused: ${c.type} was tried $IDLE_ATTEMPTS_PER_HOUR times in an hour without doing anything, so this phone stopped trying")
        }
        if (c.type in DISRUPTIVE && lastHour.count { it.type in DISRUPTIVE } >= TOTAL_DISRUPTIVE_PER_HOUR)
            return Verdict.Refuse("refused: too many lock, wipe and unenroll commands in an hour (limit $TOTAL_DISRUPTIVE_PER_HOUR)")
        return Verdict.Run
    }

    /**
     * [check], and in the same step the note of what was decided. This is what the app calls: because deciding and
     * noting cannot be separated, two check-ins that arrive together cannot both be told to run the same command.
     *
     *  - [Verdict.Run]: the command is now noted as being carried out (it counts toward the limits from this moment).
     *    Carry it out, then call [finish].
     *  - [Verdict.Refuse]: the refusal is noted, so the same command sent again gets the same answer.
     *  - [Verdict.Replay]: answered before; send that answer again.
     *  - [Verdict.Busy]: another check-in is carrying it out right now; do nothing and send no answer.
     */
    @Synchronized
    fun claim(c: Incoming, phoneNow: Long, serverNow: Long? = null): Verdict {
        if (inFlight.any { same(it, c.id, c.type, c.issuedAt) }) return Verdict.Busy
        val verdict = check(c, phoneNow, serverNow)
        when (verdict) {
            Verdict.Run -> {
                // Written before the command starts: if the app dies halfway, the command still counts as handled and
                // is not carried out a second time.
                val entry = Handled(c.id, c.type, phoneNow, INTERRUPTED, ran = true, issuedAt = c.issuedAt, counted = true)
                put(entry, phoneNow)
                inFlight += entry
            }
            is Verdict.Refuse -> put(Handled(c.id, c.type, phoneNow, verdict.result.take(MAX_RESULT_CHARS), ran = false, issuedAt = c.issuedAt, counted = false), phoneNow)
            is Verdict.Replay, Verdict.Busy -> Unit
        }
        return verdict
    }

    /**
     * The command claimed with [claim] is done. [tookEffect] says whether it changed anything on the phone (see
     * [tookEffect]); only then does it keep counting toward the hourly limits.
     */
    @Synchronized
    fun finish(id: Long, type: String, phoneNow: Long, result: String, tookEffect: Boolean, issuedAt: Long? = null) {
        inFlight.removeAll { same(it, id, type, issuedAt) }
        val st = state(phoneNow)
        val earlier = st.handled.firstOrNull { same(it, id, type, issuedAt) }
        put(Handled(id, type, earlier?.at ?: phoneNow, result.take(MAX_RESULT_CHARS), ran = true, issuedAt = issuedAt ?: earlier?.issuedAt, counted = tookEffect), phoneNow)
    }

    /** Replaces the record of the same command, or adds one, and saves. */
    private fun put(entry: Handled, phoneNow: Long) {
        val st = state(phoneNow)
        val earlier = st.handled.firstOrNull { same(it, entry.id, entry.type, entry.issuedAt) }
        val rest = st.handled.filter { it !== earlier }
        // Everything from the last hour is kept (the limits need it); older entries only up to REMEMBERED in total.
        val recent = rest.filter { it.at > phoneNow - HOUR_MS }
        val older = rest.filter { it.at <= phoneNow - HOUR_MS }.takeLast((REMEMBERED - recent.size - 1).coerceAtLeast(0))
        persist(st.copy(handled = older + recent + entry))
    }

    /**
     * Remembers what was done with a command. Call it BEFORE carrying out a command (with [ran] = true and a placeholder
     * result) and again afterwards with the real result: if the app dies in between, the command still counts as handled
     * and is not carried out a second time. Refusals are remembered too ([ran] = false), so a refused command that is
     * sent again gets the same refusal instead of running later.
     */
    @Synchronized
    fun record(id: Long, type: String, phoneNow: Long, result: String, ran: Boolean, issuedAt: Long? = null) {
        val st = state(phoneNow)
        val earlier = st.handled.firstOrNull { same(it, id, type, issuedAt) }
        val entry = Handled(id, type, earlier?.at ?: phoneNow, result.take(MAX_RESULT_CHARS), ran, issuedAt ?: earlier?.issuedAt)
        val rest = st.handled.filter { it !== earlier }
        // Everything from the last hour is kept (the limits need it); older entries only up to REMEMBERED in total.
        val recent = rest.filter { it.at > phoneNow - HOUR_MS }
        val older = rest.filter { it.at <= phoneNow - HOUR_MS }.takeLast((REMEMBERED - recent.size - 1).coerceAtLeast(0))
        persist(st.copy(handled = older + recent + entry))
    }

    /** How many commands of [type] count toward this hour's limit: carried out with an effect, or being carried out now. */
    @Synchronized
    fun ranInLastHour(type: String, phoneNow: Long): Int = state(phoneNow).handled.count { it.counts && it.type == type && it.at > phoneNow - HOUR_MS }

    private fun state(phoneNow: Long): State {
        cached?.let { return it }
        val text = runCatching { load() }.getOrElse { UNREADABLE }
        val st = when {
            text == null || text.isBlank() -> State()
            else -> runCatching { json.decodeFromString<State>(text) }.getOrNull()
                // Unreadable history: the limits can't be trusted, so the dangerous commands pause for an hour.
                ?: State(lockedUntil = phoneNow + HOUR_MS).also { persist(it) }
        }
        cached = st
        return st
    }

    private fun persist(st: State) {
        cached = st
        runCatching { save(json.encodeToString(st)) }
    }

    companion object {
        const val HOUR_MS = 3_600_000L
        private const val UNREADABLE = "\u0000unreadable"
        private val json = Json { ignoreUnknownKeys = true }

        /** Commands that lock people out of their phone or data, or erase it. */
        val DISRUPTIVE = setOf("WIPE_DEVICE", "WIPE_VAULT", "UNENROLL", "LOCK_DEVICE", "LOCK_VAULT")
        /** Must carry the server's signature. MESSAGE and RING carry a second one, over what they say or how long they ring ([signedValue]). */
        val SIGNED = DISRUPTIVE + setOf("LOCATE", "RING", "MESSAGE")

        /**
         * At most this many of each command per rolling hour on one phone.
         * A wipe or unenroll is done once: a second one inside an hour is never a real need. A lock can be repeated by a
         * worried admin while a phone is being recovered, so six. Locate and ring are limited so the console cannot be
         * used to track or harass one person minute by minute; messages so it cannot flood the screen.
         */
        val HOURLY_LIMIT = mapOf(
            "WIPE_DEVICE" to 1, "WIPE_VAULT" to 1, "UNENROLL" to 1,
            "LOCK_DEVICE" to 6, "LOCK_VAULT" to 6,
            "LOCATE" to 12, "RING" to 6, "MESSAGE" to 20, "FORCE_UPDATE" to 6,
        )

        /** All disruptive commands together, per rolling hour: enough for a real recovery of one phone, far below a scripted flood. */
        const val TOTAL_DISRUPTIVE_PER_HOUR = 10

        /**
         * A command that was carried out and did nothing does not use up its type's limit. So that such attempts cannot
         * be repeated without end (each one still tells the person something arrived), this many per type per hour.
         */
        const val IDLE_ATTEMPTS_PER_HOUR = 5

        /** The answer on record while a command is being carried out; what the console hears if the app died halfway. */
        const val INTERRUPTED = "interrupted before it finished"

        /**
         * Whether a command's answer says it changed something on this phone. The answers are the ones
         * EnterpriseClient.runCommand, DeviceAdmin and LostPhoneAlarm give. An answer this does not recognize as a
         * failure counts as an effect, so a new kind of answer can never make the limits looser by accident.
         */
        fun tookEffect(result: String): Boolean {
            val r = result.trim().lowercase()
            return !(r.isEmpty() || r.startsWith("error") || r.startsWith("refused") || r.startsWith("unknown command") ||
                r.startsWith("could not") || "not activated" in r || r.startsWith("lock failed") || r.startsWith("wipe failed"))
        }

        /** A disruptive command older than this is refused: the console's own limit is the same 24 hours. */
        const val MAX_AGE_DISRUPTIVE_MS = 24 * HOUR_MS
        const val MAX_AGE_OTHER_MS = 7 * 24 * HOUR_MS
        /** Small allowance for the console stamping a command a moment after it answered. */
        const val FUTURE_TOLERANCE_MS = 10 * 60_000L
        /** How many handled command ids are remembered (beyond everything from the last hour, which is always kept). */
        const val REMEMBERED = 300
        private const val MAX_RESULT_CHARS = 300

        fun maxAgeMs(type: String) = if (type in DISRUPTIVE || type == "LOCATE" || type == "RING") MAX_AGE_DISRUPTIVE_MS else MAX_AGE_OTHER_MS

        /** What a command carries that the signature above has no room for: a message's words, how long to ring. Null: nothing. */
        fun signedValue(type: String, payload: JsonObject): String? = when (type) {
            "MESSAGE" -> (payload["text"] as? JsonPrimitive)?.contentOrNull.orEmpty()
            "RING" -> (payload["seconds"] as? JsonPrimitive)?.contentOrNull.orEmpty()
            else -> null
        }
        /** The text of that second signature (server/src/brakes.ts, payloadSignedText). [value] comes last, so nothing in it can pass for another part. */
        fun payloadText(deviceUid: String, id: Long, type: String, issuedAt: Long, expiresAt: Long, value: String): String =
            "vigil-command-payload-v1|$deviceUid|$id|$type|$issuedAt|$expiresAt|$value"

        /**
         * The exact text the server signs (server/src/brakes.ts, commandSignedText). It names this phone, the command id,
         * its type and its issue and expiry times, so a signature cannot be moved to another phone, another command or
         * another time. The "vigil-command-v1" prefix keeps it from ever being valid as a license or a caller-ID statement,
         * which are signed with the same key.
         */
        fun signedText(deviceUid: String, id: Long, type: String, issuedAt: Long, expiresAt: Long): String =
            "vigil-command-v1|$deviceUid|$id|$type|$issuedAt|$expiresAt"
    }
}
