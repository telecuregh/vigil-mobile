package app.vigil.security.baseline

import app.vigil.security.core.Severity
import kotlinx.serialization.Serializable

/*
 * Data model for "what is normal on this phone". Pure Kotlin so the rules can be unit-tested without Android.
 *
 * A facet is one area of the phone (installed apps, accessibility services, the default texting app...). A facet holds
 * items. The collector reads the items, the engine compares them with what it saw last time, and anything that was
 * added, removed or changed becomes a drift the person can review.
 */

/**
 * The areas Vigil learns. [key] is the contract name used in event tags ("drift:<key>").
 * Critical facets are watched from the first snapshot and can be locked; the others (the app lists) learn for a while
 * first, because a phone that was just set up keeps gaining apps for a day or so.
 */
enum class Facet(val key: String, val critical: Boolean) {
    APPS("apps", false),
    ACCESSIBILITY("accessibility", true),
    DEVICE_ADMIN("device_admin", true),
    NOTIFICATION_LISTENER("notification_listener", true),
    DEFAULT_SMS("default_sms", true),
    DEFAULT_DIALER("default_dialer", true),
    VPN("vpn", true),
    PRIVATE_DNS("private_dns", true),
    CA_CERTS("ca_certs", true),
    INSTALL_SOURCES("install_sources", false),
    OVERLAY("overlay", false),
    USB_DEBUG("usb_debug", true);

    companion object {
        fun of(key: String): Facet? = entries.firstOrNull { it.key == key }
    }
}

/** Names of the item attributes the engine understands. Anything else is kept only for display. */
object Attr {
    /** The current setting of a single-value item (default app package, "on"/"off", a DNS host...). */
    const val VALUE = "value"
    /** What to call [VALUE] when talking to the person (an app name instead of a package name). */
    const val VALUE_LABEL = "valueLabel"
    const val VERSION = "version"
    const val VERSION_NAME = "versionName"
    /** Package that installed the app; empty when Android reports none (a file, a cable, or it came with the phone). */
    const val INSTALLER = "installer"
    const val INSTALLER_LABEL = "installerLabel"
    /** "1" when the app is part of the phone's system image. */
    const val SYSTEM = "system"
    /** SHA-256 of the certificate that signs the app right now. */
    const val SIGNER = "signer"
    /** Comma-separated SHA-256 of earlier certificates the app proved it may replace (a real key rotation). */
    const val LINEAGE = "lineage"
    /** Comma-separated codes of sensitive powers the app asks for or declares; see [Policy.RISKY_LABELS]. */
    const val RISKY = "risky"
    /** "1" when the app has no icon in the app list. */
    const val HIDDEN = "hidden"
    const val INSTALLED_AT = "installedAt"
    const val UPDATED_AT = "updatedAt"
    /** Second display line for an item (a certificate's issuer, a component name...). */
    const val SUBTITLE = "subtitle"
    /**
     * "1" on a setting that names no app (the "Block connections without VPN" switch) when the collector could tell it
     * belongs to Vigil's own VPN: Vigil's VPN is the connected one, or the always-on one. Never tracked as a change.
     */
    const val OWN = "own"
}

@Serializable
data class Item(
    /** Stable identity inside its facet: a package name, a component name, a certificate fingerprint, a setting name. */
    val key: String,
    val label: String,
    /** The app this item is or belongs to; empty for plain settings. */
    val pkg: String = "",
    val attrs: Map<String, String> = emptyMap(),
) {
    fun attr(name: String): String = attrs[name] ?: ""
    val isSystem: Boolean get() = attrs[Attr.SYSTEM] == "1"
    /** Single-value items carry [Attr.VALUE]; their value is part of who they are when a list is locked. */
    val identity: String get() = if (attrs.containsKey(Attr.VALUE)) "$key=${attrs[Attr.VALUE]}" else key
}

enum class Change(val tag: String) { ADDED("added"), REMOVED("removed"), CHANGED("changed") }

enum class FacetStatus { LEARNING, ESTABLISHED }

/**
 * OPEN: found, not decided. APPROVED: "This was me", part of what is normal. REJECTED: "Not me", stays flagged until
 * it is no longer on the phone. GONE: closed by itself because the thing left, went back, or changed again.
 */
enum class DriftStatus { OPEN, APPROVED, REJECTED, GONE }

/** What one read of a facet produced. A facet that could not be read is never treated as empty. */
sealed class Reading {
    data class Ok(val items: List<Item>, val note: String = "") : Reading()
    data class Unavailable(val reason: String) : Reading()
}

/** One check of the phone. Facets that were not read in this check are simply absent from [readings]. */
data class Observation(
    val at: Long,
    /** What started the check; see [Trigger]. */
    val reason: String,
    /** Build fingerprint of the running system; a change means a system update was installed. */
    val fingerprint: String,
    val readings: Map<Facet, Reading>,
    /**
     * Version of the way items are read and described. When a Vigil update changes it, the stored snapshot and the
     * new one are not comparable, so the difference is taken in silently instead of being reported as drift.
     */
    val shape: Int = 1,
    /** When the most recent phone call ended, if that was within [Policy.AFTER_CALL_WINDOW_MS] of this check; else 0. */
    val callEndedAt: Long = 0,
)

/** Reasons a check runs. The call ones matter: a change found right after a call is the remote-access scam pattern. */
object Trigger {
    const val STARTUP = "startup"
    const val SCHEDULED = "scheduled"
    const val MANUAL = "manual"
    const val APP_OPENED = "app opened"
    const val CALL_ENDED = "call ended"
    const val AFTER_CALL = "after a call"
    const val ACCESSIBILITY_CONNECTED = "accessibility connected"
    const val APP_CHANGED = "app changed"
    const val SETTING_CHANGED = "setting changed"
    const val RELEARN = "re-learn"
    const val CONFIRM = "confirm"

    /** When several requests are folded into one check, the most telling reason is kept. */
    fun stronger(a: String, b: String): String = if (rank(b) > rank(a)) b else a
    private fun rank(r: String) = when (r) {
        CALL_ENDED -> 5; AFTER_CALL -> 4; SETTING_CHANGED, ACCESSIBILITY_CONNECTED -> 3; APP_CHANGED -> 2; MANUAL -> 1; else -> 0
    }
}

@Serializable
data class FacetState(
    val facet: String,
    val status: FacetStatus = FacetStatus.LEARNING,
    /** Time of the first snapshot; 0 means this facet has never been read successfully. */
    val firstAt: Long = 0,
    val observations: Int = 0,
    val lastAt: Long = 0,
    val establishedAt: Long = 0,
    /** The facet as it was at the last successful read. */
    val items: List<Item> = emptyList(),
    val available: Boolean = true,
    val unavailableReason: String = "",
    /** Something the collector wants the person to know about this facet (for example, which part it cannot see). */
    val note: String = "",
    /** Build fingerprint at the last successful read, so a system update is noticed per facet. */
    val fingerprint: String = "",
    /** [Observation.shape] at the last successful read. */
    val shape: Int = 1,
    val locked: Boolean = false,
    val lockedAt: Long = 0,
    /** Item identities allowed while the facet is locked. */
    val allowed: List<String> = emptyList(),
)

/** One line of a grouped entry (many changes found together). */
@Serializable
data class Member(
    val key: String,
    val label: String,
    val pkg: String = "",
    val change: Change,
    val severity: Severity,
    /** Short reason this member is worth a look ("from outside an app store"); empty for routine changes. */
    val note: String = "",
    val gone: Boolean = false,
)

@Serializable
data class Drift(
    val id: String,
    val facet: String,
    val change: Change,
    val severity: Severity,
    /** The rule's own rating, kept while "Not me" holds the entry at HIGH, so "This was me" can put it back. */
    val raisedFrom: Severity? = null,
    /** Item key; empty for a grouped entry. */
    val key: String,
    val label: String,
    val pkg: String = "",
    val title: String,
    /** Plain text, one fact per line: when, what changed, what that power allows, what to do. */
    val detail: String,
    /** One sentence for a notification or a list row: what this power allows. */
    val summary: String = "",
    /** The rule that set the severity; see [Policy]. */
    val why: String = "",
    /** Tracked values before and after, for changes. */
    val before: Map<String, String> = emptyMap(),
    val after: Map<String, String> = emptyMap(),
    /** When Vigil noticed. */
    val firstAt: Long,
    /** Last time this entry gained something (same as [firstAt] for a single item). */
    val lastAt: Long = firstAt,
    /** The check before the one that found it: the change happened between [sinceAt] and [firstAt]. */
    val sinceAt: Long = 0,
    val trigger: String = "",
    val status: DriftStatus = DriftStatus.OPEN,
    /** How it got its status: me, not_me, relearn, gone, reverted, replaced, removed, system_update. */
    val resolution: String = "",
    val decidedAt: Long = 0,
    val closedAt: Long = 0,
    /** "" for one item; "review" or "routine" for a grouped entry. */
    val group: String = "",
    val members: List<Member> = emptyList(),
    /** Members that did not fit in [members]. */
    val more: Int = 0,
    /** The security event for this drift was written. */
    val announced: Boolean = false,
    val alerted: Boolean = false,
    val eventId: Long = 0,
) {
    /** Still demands attention: undecided and serious, or rejected and still there. */
    val live: Boolean
        get() = status == DriftStatus.REJECTED || (status == DriftStatus.OPEN && severity >= Severity.MEDIUM)

    /** A routine note nobody acted on: a store install or update, or something removed. */
    val routine: Boolean
        get() = severity == Severity.INFO && (status == DriftStatus.OPEN || resolution == "removed")
}

@Serializable
data class BaselineState(
    val schema: Int = 1,
    /** Keyed by [Facet.key]. */
    val facets: Map<String, FacetState> = emptyMap(),
    /** Newest first. */
    val drifts: List<Drift> = emptyList(),
    val fingerprint: String = "",
    val lastCheckAt: Long = 0,
    val lastReason: String = "",
    /** Counter for drift ids. */
    val seq: Long = 0,
    val care: CareHistory? = null,
    val activity: ActivityProfile? = null,
) {
    fun facet(f: Facet): FacetState = facets[f.key] ?: FacetState(f.key)
}

/** What one observation changed. */
data class Outcome(
    val state: BaselineState,
    /** Entries created by this observation, any severity. */
    val created: List<Drift>,
    /** Entries this observation closed by itself. */
    val closed: List<Drift>,
    /** Entries that still need their security event written: undecided, MEDIUM or higher, not announced yet. */
    val announce: List<Drift>,
    /** Changes taken in silently because the facet is still learning. */
    val learned: Int,
    /** Changes to built-in apps taken in silently because the system was updated. */
    val systemAbsorbed: Int,
)

/** Numbers for the status header. */
data class Summary(
    val everChecked: Boolean,
    val watchedItems: Int,
    val facetsRead: Int,
    val facetsUnavailable: Int,
    val learning: Boolean,
    /** Earliest time the learning facets can finish (they also need enough checks); 0 when nothing is learning. */
    val learningEndsAt: Long,
    val needsReview: Int,
    val lockedFacets: Int,
)

/** Limits that keep the stored baseline bounded whatever the phone or an app does. */
object Limits {
    const val MAX_ITEMS_PER_FACET = 4000
    const val MAX_ATTRS = 16
    const val MAX_KEY = 300
    const val MAX_LABEL = 120
    const val MAX_ATTR_VALUE = 400
    const val MAX_DRIFTS = 400
    /** Routine notes (store installs, updates, removals) may fill at most this much of the list. */
    const val MAX_ROUTINE = 150
    const val MAX_MEMBERS = 80
    const val MAX_TEXT = 1600
    /** Routine notes older than this are dropped. */
    const val NOTE_MAX_AGE_MS = 120L * 24 * 3600_000
}
