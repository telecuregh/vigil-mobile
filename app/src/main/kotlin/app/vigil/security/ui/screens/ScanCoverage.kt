package app.vigil.security.ui.screens

internal enum class TrackerSummary(val title: String) {
    ALERT("⚠ Signs you are being tracked"),
    REVIEW("Some things to check"),
    OFF("Tracker detection is off"),
    LIMITED("Tracker check incomplete"),
    CHECKING("Checking…"),
    WATCHING("No tracking alerts so far")
}

internal fun trackerSummary(
    alert: Boolean, review: Boolean, monitoring: Boolean, hasLocation: Boolean,
    checking: Boolean, appsChecked: Boolean, locationAppsChecked: Boolean
) = when {
    alert -> TrackerSummary.ALERT
    review -> TrackerSummary.REVIEW
    !monitoring -> TrackerSummary.OFF
    checking -> TrackerSummary.CHECKING
    !hasLocation || !appsChecked || !locationAppsChecked -> TrackerSummary.LIMITED
    else -> TrackerSummary.WATCHING
}

internal fun scanResultText(count: Int, completed: Boolean, limited: Boolean = false) = when {
    count > 0 -> "$count found"
    !completed -> "Not checked"
    limited -> "Limited check"
    else -> "None found"
}
