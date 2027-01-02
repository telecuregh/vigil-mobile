package app.vigil.security.guardian

/** Switches in Vigil that a scam caller would want off. [tellsFamily] is false where turning it off ends the sharing itself. */
enum class GateItem(val label: String, val effect: String, val tellsFamily: Boolean = true) {
    CALLS("Call screening", "Calls will no longer be checked for scams."),
    TEXTS("Text message screening", "Texts will no longer be checked for scams."),
    OTHER_APPS("Screen watching", "Other apps will no longer be checked automatically for scam wording."),
    CHATS("Chat and email screening", "Chat and email messages will no longer be checked for scams."),
    OVERLAY("Overlay Guard", "ShieldLark will no longer stop fake screens over your bank apps."),
    LINKS("On-screen link scanning", "Links on your screen will no longer be checked."),
    EMAILS("Open email check", "Emails you open will no longer be checked."),
    AI_CHECK("AI scam check", "Only ShieldLark's rules will check messages."),
    NETWORK("Network Guard", "Dangerous sites will no longer be blocked."),
    DOWNLOADS("Download checks", "New downloads will no longer be checked."),
    BANK_PAUSE("Bank pause", "ShieldLark will no longer step in when you open a bank app during a call from a number you don't know."),
    CALL_STORY("Call patterns", "ShieldLark will no longer warn you when a stranger's call leads to a store, a code or a payment."),
    FAMILY_SHARING("Family alerts", "Your family will no longer be told about serious scams.", tellsFamily = false),
    FAMILY_PROTECTION("Tell my family when protection stops", "Your family will no longer be told when protection stops.", tellsFamily = false),
}

data class GatePlan(
    val title: String, val text: String,
    /** The choice that turns it off. Always present, and always works in the end: the owner is never locked in, unless a parent locked it. */
    val offLabel: String, val someoneLabel: String, val keepLabel: String,
    /** Seconds before the "off" choices can be tapped, to break a caller's hurry. */
    val waitSeconds: Int,
    val needsLock: Boolean, val familyNote: String?, val needsParentalPin: Boolean = false,
)

enum class OwnerProof { PARENTAL_PIN, SCREEN_LOCK, NONE }
enum class LockResult { VERIFIED, CANCELED, FAILED, UNAVAILABLE }
enum class GateOutcome { TURN_OFF, KEEP_ON, TRY_AGAIN }

object GateRules {
    const val CALL_WAIT_SECONDS = 10
    const val COACHED_TITLE = "Keep it on and hang up"
    const val COACHED_TEXT = "Your bank, the police and tech support never need ShieldLark turned off. A caller who asks for that is trying to scam you. Hang up, then call someone you trust."
    const val COACHED_OFF = "Turn it off anyway"

    /** @param parentalPin parental controls are on: then the parent's PIN decides, not the screen lock, which a child usually knows. */
    fun plan(item: GateItem, inCall: Boolean, hasScreenLock: Boolean, familyTold: Boolean, parentalPin: Boolean = false) = GatePlan(
        title = if (inCall) "You're on a call. Is someone telling you to do this?" else "Is someone on the phone telling you to do this?",
        text = (if (inCall) "Scammers stay on the line and talk people through turning protection off. If the caller asked for this, stop and hang up. " else "") +
            item.effect + if (parentalPin) " Parental controls are on, so the parental PIN is needed." else if (hasScreenLock) " You'll confirm with your screen lock." else "",
        offLabel = "No, it's my choice", someoneLabel = "Yes, someone is", keepLabel = "Keep it on",
        waitSeconds = if (inCall) CALL_WAIT_SECONDS else 0,
        needsLock = hasScreenLock && !parentalPin,
        needsParentalPin = parentalPin,
        familyNote = if (familyTold && item.tellsFamily) "Your family will be told, because you chose to share this with them." else null,
    )

    /** How the person proves to be the owner before a lock gets weaker: a parent's PIN beats the screen lock, which a child usually knows. */
    fun ownerProof(parentalPin: Boolean, hasScreenLock: Boolean): OwnerProof = if (parentalPin) OwnerProof.PARENTAL_PIN else if (hasScreenLock) OwnerProof.SCREEN_LOCK else OwnerProof.NONE

    /** True when a change of a lock's setting lets a stranger do more: only then is the owner asked. */
    fun weakerRelock(oldSec: Int, newSec: Int) = newSec > oldSec
    fun weakerBehavior(oldStrict: Float, newStrict: Float, oldDelaySec: Int, newDelaySec: Int) = newStrict < oldStrict || newDelaySec > oldDelaySec
    /** Teaching a profile that already recognizes its person: a stranger who trains it becomes that person. A new profile is free to learn. */
    fun protectsProfile(behaviorOn: Boolean, reliable: Boolean, ownersOwn: Boolean) = behaviorOn && (reliable || !ownersOwn)

    /** A phone whose lock cannot be asked for must not trap its owner, so only a refusal keeps the protection on. */
    fun afterLock(r: LockResult): GateOutcome = when (r) {
        LockResult.VERIFIED, LockResult.UNAVAILABLE -> GateOutcome.TURN_OFF
        LockResult.CANCELED -> GateOutcome.KEEP_ON
        LockResult.FAILED -> GateOutcome.TRY_AGAIN
    }
}
