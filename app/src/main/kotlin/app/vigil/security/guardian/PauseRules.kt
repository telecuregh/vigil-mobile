package app.vigil.security.guardian

/** Who the other side of a call is. UNKNOWN (contacts or the number can't be read) never leads to a pause. */
enum class Who { SAVED, UNSAVED, HIDDEN, EMERGENCY, UNKNOWN }

data class Party(val number: String, val who: Who, val proof: String? = null)

data class CallNow(
    val id: Long = 0,
    val incoming: Boolean = false,
    val answered: Boolean = false,
    val parties: List<Party> = emptyList(),
) {
    val live: Boolean get() = id != 0L
}

/**
 * Follows the phone's call from Android's ringing / off-hook / idle reports. Not thread-safe; the caller locks.
 *
 * Android does not say which of two calls is active, so everyone who rang during a call counts as part of it, and one
 * saved contact among them is enough to stay quiet.
 */
class CallTracker {
    var now = CallNow(); private set
    private var ringingFirst = false
    private var early: Pair<Party, Long>? = null
    private var front: String? = null
    private var paused = false

    /** From call screening, which runs just before the phone rings. */
    fun screened(p: Party, at: Long) { if (now.live) add(p) else early = p to at }

    fun ringing(number: String, at: Long) {
        if (!now.live) {
            now = CallNow(id = at, incoming = true); ringingFirst = true; paused = false; front = null
            early?.takeIf { at - it.second in 0..EARLY_MS && (number.isBlank() || it.first.number.isBlank() || it.first.number == number) }?.let { add(it.first) }
            early = null
        }
        // Android reports each call twice, once without the number, so a missing number is not a second caller.
        if (number.isNotBlank()) add(Party(number, Who.UNKNOWN))
    }

    /** @param frontApp the app on screen at this moment, or null when it can't be read. */
    fun offHook(at: Long, frontApp: String?) {
        if (!now.live) {
            now = CallNow(id = at, incoming = false); paused = false
            early?.takeIf { at - it.second in 0..EARLY_MS }?.let { add(it.first) }; early = null
        }
        if (!now.answered) { now = now.copy(answered = true); front = frontApp }
    }

    fun idle() { now = CallNow(); front = null; paused = false }

    fun identified(p: Party) { if (now.live && now.parties.any { it.number == p.number }) add(p) }

    /** Notes the app on screen during a call. True when it was not the one there before, so it "came to the front". */
    fun cameToFront(pkg: String): Boolean { if (!now.answered || pkg == front) return false; front = pkg; return true }

    /** True once per call. */
    fun takePause(): Boolean { if (!now.live || paused) return false; paused = true; return true }

    private fun add(p: Party) {
        val old = now.parties.firstOrNull { it.number == p.number }
        val merged = when {
            old == null -> p
            p.who == Who.UNKNOWN -> old.copy(proof = old.proof ?: p.proof)
            else -> p.copy(proof = p.proof ?: old.proof)
        }
        now = now.copy(parties = now.parties.filter { it.number != p.number } + merged)
    }

    private companion object { const val EARLY_MS = 60_000L }
}

data class RemoteTool(val pkg: String, val name: String, val installedAt: Long)

sealed interface PauseDecision {
    data object None : PauseDecision
    /** [signs] is empty for an ordinary pause. With a second sign it is an alert, and says what the sign is. */
    data class Show(val number: String, val hidden: Boolean, val alert: Boolean, val signs: List<String>, val strong: Boolean) : PauseDecision
}

object PauseRules {
    /** On the "sensitive apps" list because fake screens target them, but no money moves in them. */
    val NOT_MONEY = setOf(
        "com.google.android.apps.authenticator2", "com.authy.authy", "com.microsoft.authenticator", "com.okta.android.auth",
        "com.lastpass.lpandroid", "com.bitwarden.mobile", "com.x8bit.bitwarden", "com.agilebits.onepassword",
    )
    /** A remote-control app installed this recently fits a scam in progress; an older one is probably the person's own. */
    const val FRESH_MS = 7 * 86_400_000L

    fun isMoneyApp(pkg: String, sensitive: Set<String>, ownPkg: String) = pkg != ownPkg && pkg in sensitive && pkg !in NOT_MONEY

    /** @param offHook what the phone itself says at this moment, so a missed "call ended" can never leave a pause behind. */
    fun decide(call: CallNow, offHook: Boolean, tools: List<RemoteTool>, now: Long): PauseDecision {
        if (!call.live || !call.answered || !offHook || call.parties.isEmpty()) return PauseDecision.None
        if (call.parties.any { it.who != Who.UNSAVED && it.who != Who.HIDDEN }) return PauseDecision.None
        val proven = call.parties.firstOrNull { it.proof != null }
        // People look up their bank's number and call it themselves, so a call they placed needs proof against the number.
        if (!call.incoming && proven == null) return PauseDecision.None
        val signs = listOfNotNull(proven?.proof) + tools.map {
            "${it.name} is on this phone. It lets someone else see and control your screen."
        }.distinct()
        val who = proven ?: call.parties.last()
        val fresh = tools.any { now - it.installedAt in 0..FRESH_MS }
        return PauseDecision.Show(who.number, who.who == Who.HIDDEN, signs.isNotEmpty(), signs, proven != null || fresh)
    }

    fun title(alert: Boolean, strong: Boolean) = when {
        alert && strong -> "Stop. This could be a scam."
        alert -> "Stop and check before you pay"
        else -> "Take a moment before you pay"
    }
    fun caller(number: String, hidden: Boolean) = if (hidden || number.isBlank()) "You're on a call with a hidden number" else "You're on a call with $number, which is not in your contacts"
    const val ADVICE = "A real bank never asks you to move money to keep it safe, read out a code, or stay on the line while you pay."
}
