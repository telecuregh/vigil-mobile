package app.vigil.security.agent

import kotlinx.serialization.Serializable
import java.time.ZonedDateTime

/** A task the person saved or set for later. [text] is their own words. */
@Serializable
data class SavedTask(
    val id: Long,
    val name: String,
    val text: String,
    /** Minutes after midnight for a daily task, or -1. */
    val daily: Int = -1,
    /** The one time it runs, or 0. */
    val at: Long = 0,
    /** Its time has come and it waits for the person's tap. */
    val waiting: Boolean = false,
)

object Schedule {
    private fun at(day: ZonedDateTime, minute: Int) = day.withHour(minute / 60).withMinute(minute % 60).withSecond(0).withNano(0)

    /** The next time after [now], in milliseconds. */
    fun next(time: When, now: ZonedDateTime): Long = when (time) {
        is When.In -> now.plusMinutes(time.minutes.toLong())
        is When.Daily -> at(now, time.minuteOfDay).let { if (it.isAfter(now)) it else at(now.plusDays(1), time.minuteOfDay) }
        is When.At -> if (time.tomorrow) at(now.plusDays(1), time.minuteOfDay)
            else at(now, time.minuteOfDay).let { if (it.isAfter(now)) it else at(now.plusDays(1), time.minuteOfDay) }
    }.toInstant().toEpochMilli()

    /** When a saved task next comes up, or null when it has no time. */
    fun next(task: SavedTask, now: ZonedDateTime): Long? = when {
        task.daily >= 0 -> next(When.Daily(task.daily), now)
        task.at > 0 -> task.at
        else -> null
    }

    /** Only switches and levels the person asked for by name may run with nobody touching the phone. */
    fun unattended(requests: List<Request>?): Boolean = !requests.isNullOrEmpty() && requests.all {
        it is Request.Act && (it.step is AgentStep.Toggle || it.step is AgentStep.Level)
    }
}
