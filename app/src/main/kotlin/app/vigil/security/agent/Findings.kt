package app.vigil.security.agent

/**
 * What Vigil's own detectors found that the person has not looked at yet, for the home screen. Nothing is detected here:
 * it only picks from what is already recorded, and each one offers a single tap to the screen that deals with it.
 */
object Findings {
    data class Event(val title: String, val time: Long, val serious: Boolean, val route: String)
    data class Due(val service: String, val date: String)
    /** [times] is how often it happened; [date] is set for a payment or end date. */
    data class Finding(val title: String, val times: Int, val date: String, val route: String)

    private const val DAY = 86_400_000L

    /**
     * [events] are recorded threats; [serious] ones only (medium or worse), so one weak sign raises nothing here.
     * Anything at or before [seen] was already dismissed. [dismissed] holds the dates the person has put away.
     */
    fun pick(events: List<Event>, due: List<Due>, seen: Long, dismissed: Set<String>, now: Long): List<Finding> {
        val found = events.filter { it.serious && it.time > seen && it.time in (now - DAY)..now }
            .sortedByDescending { it.time }.groupBy { it.title to it.route }
            .map { (k, v) -> Finding(k.first, v.size, "", k.second) }.take(3)
        val dates = due.filter { key(it.service, it.date) !in dismissed }.sortedBy { it.date }.take(2)
            .map { Finding(it.service, 1, it.date, "assistant") }
        return found + dates
    }

    fun key(service: String, date: String) = "$service|$date"
}
