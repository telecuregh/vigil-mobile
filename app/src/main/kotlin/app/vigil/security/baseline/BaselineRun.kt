package app.vigil.security.baseline

import app.vigil.security.core.Severity

/*
 * The parts of running a check that need no Android: how a finding is written to the activity log, and how requests
 * for a check are folded together. Kept pure so the event contract and the timing rules are unit-tested.
 */

/** How a finding appears in the activity log. Other engines (incident correlation, attack stories) match on these. */
object DriftEvents {
    private const val MAX_GROUP_TAGS = 10
    /** Extra tag on the note for a value that went back to what it was (only ever logged if the person says "Not me"). */
    const val REVERTED_TAG = "drift:reverted"

    /**
     * "drift", "drift:<facet>", "drift:<change>", and "package:<pkg>" when the finding concerns an app. A grouped
     * entry names the apps in it that are worth a look, so they can still be tied to other events.
     */
    fun tags(d: Drift): List<String> {
        val tags = ArrayList<String>()
        tags += "drift"
        tags += "drift:${d.facet}"
        tags += "drift:${d.change.tag}"
        // An undone change is not a step in anything; the tag lets other engines tell it from a new change.
        if (d.why == Policy.WHY_REVERTED) tags += REVERTED_TAG
        if (d.pkg.isNotEmpty()) tags += "package:${d.pkg}"
        d.members.filter { it.pkg.isNotEmpty() && !it.gone && it.severity >= Severity.MEDIUM }.take(MAX_GROUP_TAGS).forEach { tags += "package:${it.pkg}" }
        return tags.distinct()
    }

    /** The package for an app, the facet key for a plain setting. */
    fun source(d: Drift): String = d.pkg.ifEmpty { d.facet }

    /** Only undecided findings rated HIGH or above notify, and each only once. */
    fun shouldAlert(d: Drift): Boolean = d.status == DriftStatus.OPEN && d.severity >= Severity.HIGH && !d.alerted
}

/** The small decisions the collector makes that need no Android, so they are tested too. */
object Readings {
    /**
     * Android stores enabled services as "package/class" entries joined by ":"; the class may be written short
     * (".Service"). Returns (package, full class) pairs, each once, in the stored order. Anything malformed is skipped.
     */
    fun components(raw: String?): List<Pair<String, String>> {
        val out = LinkedHashSet<Pair<String, String>>()
        for (part in raw.orEmpty().split(':')) {
            val entry = part.trim()
            val slash = entry.indexOf('/')
            if (slash <= 0 || slash == entry.length - 1) continue
            val pkg = entry.substring(0, slash)
            val cls = entry.substring(slash + 1)
            out += pkg to (if (cls.startsWith(".")) pkg + cls else cls)
        }
        return out.toList()
    }

    /** The stored key for a component: the same text Android's ComponentName.flattenToString() gives. */
    fun componentKey(pkg: String, cls: String): String = "$pkg/$cls"

    /**
     * Private DNS as one value: "off", "automatic", or "host:<name>". Android's setting is "off", "opportunistic"
     * (shown as Automatic) or "hostname" plus a server name; unset means the phone's default, which is Automatic.
     * A "hostname" mode without a name behaves as Automatic.
     */
    fun privateDns(mode: String?, host: String?): String {
        val name = host.orEmpty().trim().lowercase()
        return when {
            mode == "off" -> "off"
            mode == "hostname" && name.isNotEmpty() -> Policy.DNS_HOST + name
            else -> "automatic"
        }
    }

    fun privateDnsLabel(value: String): String = when {
        value.startsWith(Policy.DNS_HOST) -> value.removePrefix(Policy.DNS_HOST)
        value == "off" -> "Off"
        else -> "Automatic"
    }

    /**
     * The name a person would recognize from a certificate's subject (RFC 2253 text): the common name, else the
     * organization, else the unit, else the whole subject.
     */
    fun certificateName(dn: String): String {
        for (field in listOf("CN", "O", "OU")) {
            val m = Regex("(?:^|,)$field=((?:\\\\.|[^,\\\\])+)", RegexOption.IGNORE_CASE).find(dn) ?: continue
            val value = m.groupValues[1].replace(Regex("\\\\(.)"), "$1").trim()
            if (value.isNotEmpty()) return value
        }
        return dn.trim()
    }
}

/**
 * Folds requests for a check into as few checks as possible. A request starts (or restarts) a short timer; requests that
 * arrive while it runs join it and keep the most telling reason. A steady stream of requests (a phone being restored)
 * cannot push the check back forever. Times are milliseconds from any steady clock.
 */
class CheckPlanner(
    private val coalesceMs: Long = COALESCE_MS,
    private val maxWaitMs: Long = MAX_WAIT_MS,
    private val appOpenGapMs: Long = APP_OPEN_MIN_GAP_MS,
) {
    sealed class Plan {
        /** Nothing to do: a check is already on its way, or one just ran. */
        object Skip : Plan()
        /** Schedule the debounced check. [restart] false means "leave a check that is already queued alone". */
        data class Schedule(val reason: String, val restart: Boolean) : Plan()
    }

    private var pendingSince = 0L
    private var pendingReason: String? = null
    private var lastRequestAt = 0L
    private var lastFinishedAt = 0L

    @Synchronized fun request(reason: String, now: Long): Plan {
        val idle = pendingReason == null
        // Opening the app again and again must not re-read the phone each time.
        if (reason == Trigger.APP_OPENED && idle && lastFinishedAt != 0L && now - lastFinishedAt < appOpenGapMs) return Plan.Skip
        val folded = Trigger.stronger(pendingReason ?: reason, reason)
        val reasonChanged = folded != pendingReason
        pendingReason = folded
        // The check scheduled a moment ago covers this request too, unless the reason it carries just got stronger.
        if (!idle && !reasonChanged && now - lastRequestAt < coalesceMs) return Plan.Skip
        if (idle) pendingSince = now
        lastRequestAt = now
        return Plan.Schedule(folded, restart = reason != Trigger.STARTUP && now - pendingSince < maxWaitMs)
    }

    /** The debounced check is starting. Returns the reason to run it with and clears what was pending. */
    @Synchronized fun begin(reason: String): String {
        val why = Trigger.stronger(reason, pendingReason ?: reason)
        pendingReason = null
        pendingSince = 0L
        return why
    }

    @Synchronized fun finished(now: Long) { lastFinishedAt = now }

    companion object {
        /** Requests are folded together for this long before the phone is read. */
        const val DEBOUNCE_MS = 20_000L
        /** A steady stream of requests cannot push the check back further than this. */
        const val MAX_WAIT_MS = 90_000L
        /** Requests this close together reuse the check that was just scheduled. */
        const val COALESCE_MS = 5_000L
        /** Opening the app again within this time does not re-read the phone. */
        const val APP_OPEN_MIN_GAP_MS = 2 * 60_000L
        /** The full app list is read at most this often for the lighter triggers. */
        const val APPS_MIN_GAP_MS = 15 * 60_000L
        /** A process start this soon after the last check asks for no check of its own. */
        const val STARTUP_MIN_GAP_MS = 5 * 60_000L

        /** Whether a process start should ask for a check. Wall-clock times; [lastCheckAt] is 0 when there was none. */
        fun startupDue(lastCheckAt: Long, now: Long): Boolean = lastCheckAt <= 0L || now < lastCheckAt || now - lastCheckAt >= STARTUP_MIN_GAP_MS

        /**
         * Whether this check should read the full app list (a second or two of work) or only the quick settings.
         * Times are wall-clock milliseconds. [lastAppRead] is 0 when the app list was never read.
         */
        fun wantsAppList(reason: String, lastAppRead: Long, systemUpdated: Boolean, now: Long): Boolean {
            if (lastAppRead == 0L || now < lastAppRead) return true
            // After a system update everything is read in one go, so built-in apps are re-learned in the same pass.
            if (systemUpdated) return true
            return when (reason) {
                Trigger.APP_OPENED, Trigger.SETTING_CHANGED, Trigger.ACCESSIBILITY_CONNECTED, Trigger.STARTUP -> now - lastAppRead >= APPS_MIN_GAP_MS
                else -> true
            }
        }
    }
}
