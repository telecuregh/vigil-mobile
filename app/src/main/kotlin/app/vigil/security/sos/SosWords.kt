package app.vigil.security.sos

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** The words of an emergency text, and what the person is told about it. Pure. */
object SosWords {
    private fun clock(at: Long, form: String) = SimpleDateFormat(form, Locale.US).format(Date(at))

    fun age(ms: Long): String = (ms / 60_000L).coerceAtLeast(1).let { m -> when { m < 60 -> "$m min"; m < 48 * 60 -> "${m / 60} h"; else -> "${m / 1440} days" } }

    private fun map(p: SosPlace) = "https://maps.google.com/?q=" + String.format(Locale.US, "%.5f,%.5f", p.lat, p.lon)

    /** Never calls an old place the current one. */
    fun place(p: SosPlace, now: Long): String =
        (if (SosRules.fresh(p, now)) "My location: " else "My last known location, from ${age(now - p.at)} ago: ") + map(p) + (if (p.near.isBlank()) "" else "\nNear ${p.near}")

    /** Curly quotes and long dashes force the text into an alphabet with less than half the room, so it takes twice the pieces. */
    fun plain(s: String): String = buildString { for (c in s) when (c) {
        '\u2018', '\u2019' -> append('\''); '\u201C', '\u201D' -> append('"'); '\u2013', '\u2014' -> append('-'); '\u2026' -> append("..."); '\u00A0' -> append(' ')
        '\u2068', '\u2069' -> Unit; else -> append(c) } }

    /** Written at the moment it is handed over, so the age of the place is right on a late try too. */
    fun text(a: SosAlert, follow: Boolean, now: Long): String = plain(buildString {
        val p = a.place
        if (follow && p != null) {
            append("Update to the emergency text").append(if (a.from.isBlank()) "" else " from ${a.from}").append(", sent by ShieldLark.\n").append(place(p, now))
            append("\n").append(clock(now, "h:mm a, MMM d"))
            return@buildString
        }
        if (a.from.isNotBlank()) append("EMERGENCY SOS from ${a.from}, sent by ShieldLark.\n")
        append((if (p == null) SosText.withoutLocation(a.message) else a.message).trim())
        if (p != null) append("\n").append(place(p, now)) else if (a.wantsPlace) append("\nMy location is not known yet.")
        if (a.battery in 0..100) append("\nBattery: ${a.battery}%")
        if (now - a.at >= 5 * 60_000L) append("\nThis alert is from ${clock(a.at, "h:mm a, MMM d")}. The phone could not send it sooner.")
        else append("\n").append(clock(now, "h:mm a, MMM d"))
    }.trim())

    // ---- what the person is told ----

    private fun why(p: SosProblem?): String = when (p) {
        SosProblem.NO_PERMISSION -> "ShieldLark may not send texts. Allow SMS for ShieldLark in Android settings."
        SosProblem.NO_CONTACTS -> "There is no emergency contact. Add one on the SOS screen."
        SosProblem.NO_SMS -> "This device cannot send text messages."
        SosProblem.BAD_NUMBER -> "A saved number is not valid. Check it on the SOS screen."
        SosProblem.BLOCKED -> "This phone does not allow texts to that number."
        SosProblem.NO_SIGNAL -> "There is no phone signal."
        SosProblem.RADIO_OFF -> "Airplane mode is on, or the phone radio is off."
        SosProblem.NO_SIM -> "There is no working SIM card."
        SosProblem.LIMIT -> "Android limits how many texts an app may send."
        SosProblem.REFUSED -> "The phone network refused it."
        SosProblem.NO_ANSWER -> "The phone network did not answer."
        null -> ""
    }

    private const val CALL = "If you are in danger, call your local emergency number."

    fun title(r: SosResult): String = when {
        r.sent > 0 && r.sent == r.total -> "SOS text sent"
        r.sent > 0 -> "SOS text sent to some contacts"
        r.waiting > 0 && !r.answered -> "Sending your SOS text"
        r.waiting > 0 -> "SOS text not sent yet"
        r.stopped > 0 && r.failed == 0 -> "SOS ended"
        else -> "SOS text NOT sent"
    }

    /** The whole truth in one text. "Sent" is said only when Android says the text left the phone. */
    fun status(r: SosResult): String = words(r).replace("  ", " ")
    private fun words(r: SosResult): String = when {
        r.total == 0 || r.failed == r.total -> "NO ONE was texted. ${why(r.problem)} $CALL"
        r.sent == r.total -> "SOS text sent to ${r.sent} of ${r.total} contact(s). Android does not say if they read it."
        r.waiting > 0 && !r.answered && r.sent == 0 -> "Sending your SOS text to ${r.total} contact(s). It is not sent yet."
        r.waiting > 0 && r.sent == 0 -> "NOT sent yet. ${why(r.problem)} ShieldLark keeps trying for 2 hours. $CALL"
        r.waiting > 0 && !r.answered -> "SOS text sent to ${r.sent} of ${r.total} contact(s). The others are still being sent."
        r.waiting > 0 -> "SOS text sent to ${r.sent} of ${r.total} contact(s). Still waiting: ${r.waiting}. ${why(r.problem)} ShieldLark keeps trying."
        r.sent > 0 && r.failed > 0 -> "SOS text sent to ${r.sent} of ${r.total} contact(s). Not sent: ${r.failed}. ${why(r.problem)}"
        r.sent > 0 -> "SOS text sent to ${r.sent} of ${r.total} contact(s). You stopped the rest."
        else -> "NO ONE was texted. You stopped the texts before they were sent."
    }

    /** It needs the person, so it makes a sound. A text that went, or is on its way, stays silent: somebody may be listening. */
    fun loud(r: SosResult) = r.sent == 0 && r.answered && (r.total == 0 || r.failed > 0 || r.waiting > 0)

    /** "sent", "waiting" or "failed", for a watch that knows these words. An older watch looks only at ok. */
    fun wire(r: SosResult): String = when { r.sent > 0 -> "sent"; r.waiting > 0 -> "waiting"; else -> "failed" }
}
