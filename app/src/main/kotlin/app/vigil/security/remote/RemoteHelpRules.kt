package app.vigil.security.remote

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * The decisions remote help makes ON THIS PHONE, whatever the server says. Kept free of Android imports so they can be
 * unit-tested on a plain JVM (RemoteHelpRulesTest):
 *
 *  - a view-only session never acts on a helper's tap, swipe, key or text;
 *  - a helper never types into a password field, and never taps the on-screen keyboard while one has the cursor;
 *  - an unattended connection starts only for a helper that was approved ON THIS PHONE within the last 30 days, only
 *    with the rights approved here, and only if the "someone is connected" notice can be shown;
 *  - an unattended connection ends when that notice can no longer be shown, or was removed twice.
 */
object RemoteHelpRules {

    // ---- view only ----------------------------------------------------------------------------------------------------
    /** A helper's input is carried out only in a session the phone's owner allowed control for. */
    fun mayAct(control: Boolean): Boolean = control

    private val TOUCHES = setOf("tap", "swipe", "text")
    /**
     * Vigil's own screens, and the assistant's Approve card, answer only to the person holding the phone. Otherwise a helper let in once
     * could open Remote help here and approve themselves for 30 days without anyone. Vigil's screens are black for the helper anyway.
     * Back, Home and Recents still work, so the helper can leave.
     */
    fun mayTouchHere(event: String, vigilOnScreen: Boolean, approvalWaiting: Boolean): Boolean = event !in TOUCHES || !(vigilOnScreen || approvalWaiting)

    // ---- password fields ----------------------------------------------------------------------------------------------
    enum class Field { NORMAL, PASSWORD, UNKNOWN }

    // android.text.InputType values, repeated here because this file must not import Android classes.
    private const val CLASS_MASK = 0x0000000f
    private const val VARIATION_MASK = 0x00000ff0
    private const val CLASS_TEXT = 0x1
    private const val CLASS_NUMBER = 0x2
    private const val TEXT_PASSWORD = 0x80
    private const val TEXT_VISIBLE_PASSWORD = 0x90
    private const val TEXT_WEB_PASSWORD = 0xe0
    private const val NUMBER_PASSWORD = 0x10

    /** True for every kind of password or PIN field Android knows (hidden, visible, web, numeric). */
    fun isPasswordInputType(inputType: Int): Boolean {
        val variation = inputType and VARIATION_MASK
        return when (inputType and CLASS_MASK) {
            CLASS_TEXT -> variation == TEXT_PASSWORD || variation == TEXT_VISIBLE_PASSWORD || variation == TEXT_WEB_PASSWORD
            CLASS_NUMBER -> variation == NUMBER_PASSWORD
            else -> false
        }
    }

    private val SECRET_LABEL = Regex("(?i)pass ?(?:word|code|phrase)|\\bpin\\b|contrase|\\bclave\\b")
    /**
     * For the assistant, which reads and types on the person's own request. A password stays one after "show password". Some apps use the
     * visible password type only to switch word suggestions off in a search or name box, so that type counts only with a label that says so.
     */
    fun isSecretField(hidden: Boolean, inputType: Int, label: String): Boolean = hidden || (isPasswordInputType(inputType) &&
        (inputType and (CLASS_MASK or VARIATION_MASK) != (CLASS_TEXT or TEXT_VISIBLE_PASSWORD) || SECRET_LABEL.containsMatchIn(label)))

    /**
     * Password fields a helper has met. The "eye" button makes a field say it holds no password, in some apps with an ordinary input type
     * as well, so a field that was one once stays one for as long as it is there.
     */
    class PasswordFields<T : Any> {
        private val known = LinkedHashSet<T>()
        @Synchronized fun isPassword(field: T, hidden: Boolean, inputType: Int): Boolean {
            if (hidden || isPasswordInputType(inputType)) { known.remove(field); known.add(field); if (known.size > 40) known.remove(known.first()); return true }
            return field in known
        }
        @Synchronized fun clear() = known.clear()
    }

    private val INPUT_TYPE = Regex("""\binputType=0x([0-9a-fA-F]{1,8})\b""")
    private val INPUT_SHOWN = Regex("""\b(?:mInputShown|inputShown|mIsInputViewShown)=(true|false)\b""")

    /**
     * What kind of field has the keyboard, read from the text of `dumpsys input_method` (used when control goes through
     * Shizuku, where Vigil cannot look at the screen's fields directly). The dump lists the field's inputType for the app
     * and for the keyboard. If ANY of them is a password type the answer is PASSWORD; if none can be found, or all are
     * zero (no text field), the answer is UNKNOWN and callers treat that as "do not type".
     */
    fun focusedField(dump: String?): Field {
        if (dump.isNullOrBlank()) return Field.UNKNOWN
        val types = INPUT_TYPE.findAll(dump).mapNotNull { it.groupValues[1].toLongOrNull(16)?.toInt() }.toList()
        return when {
            types.any(::isPasswordInputType) -> Field.PASSWORD
            types.any { it != 0 } -> Field.NORMAL
            else -> Field.UNKNOWN
        }
    }

    /** Whether the on-screen keyboard is up according to the same dump; null when the dump does not say. */
    fun keyboardShown(dump: String?): Boolean? {
        if (dump.isNullOrBlank()) return null
        val all = INPUT_SHOWN.findAll(dump).map { it.groupValues[1] == "true" }.toList()
        return if (all.isEmpty()) null else all.any { it }
    }

    /** Typing for the owner is allowed only into a field that is known not to be a password field. */
    fun mayType(field: Field): Boolean = field == Field.NORMAL

    /**
     * May a helper's tap or swipe be carried out? Not onto the keyboard while a password field has the cursor, because
     * tapping its keys is typing the password. [onKeyboard] = whether the touch lands on the keyboard: true/false when the
     * keyboard's place on screen is known (Accessibility), null when it is not (Shizuku), in which case every touch is
     * refused while the keyboard is up, or might be.
     */
    fun mayTouch(field: Field, keyboardShown: Boolean?, onKeyboard: Boolean?): Boolean {
        if (field != Field.PASSWORD) return true
        if (keyboardShown == false) return true
        return onKeyboard == false
    }

    /**
     * The same question when control goes through Shizuku. There Vigil cannot see the screen's fields or where the
     * keyboard is: all it has is Android's input-method report, taken fresh for this one touch (never reused from an
     * earlier touch, because the earlier touch may be the one that put the cursor into a password field).
     * [msSinceLastTouch] = how long ago the last tap or swipe was carried out for the helper.
     */
    enum class BlindTouch { ALLOW, REFUSE, LOOK_AGAIN }

    /** After a touch, a keyboard that is on its way up is not in the report yet. This is how long Vigil waits to be sure. */
    const val KEYBOARD_SETTLE_MS = 1_200L
    /** The shortest time between carrying out one touch and reading the report for the next one. */
    const val REPORT_GAP_MS = 300L

    fun blindTouch(freshDump: String?, msSinceLastTouch: Long): BlindTouch {
        // No report at all: a password field cannot be ruled out, so the touch is not carried out.
        if (freshDump.isNullOrBlank()) return BlindTouch.REFUSE
        val shown = keyboardShown(freshDump)
        return when (focusedField(freshDump)) {
            Field.NORMAL -> BlindTouch.ALLOW
            // Vigil cannot tell what kind of field has the cursor, if any. That is fine only while the report says the
            // keyboard is down. With the keyboard up, or a report that does not say, it may be a password being typed.
            Field.UNKNOWN -> if (shown == false) BlindTouch.ALLOW else BlindTouch.REFUSE
            Field.PASSWORD -> when {
                shown != false -> BlindTouch.REFUSE
                // Keyboard reported as hidden, but a touch moments ago may have called it up (for example a tap on the
                // password field itself). Read the report again once it has had time to appear.
                msSinceLastTouch < KEYBOARD_SETTLE_MS -> BlindTouch.LOOK_AGAIN
                else -> BlindTouch.ALLOW
            }
        }
    }

    /** How long to wait before reading the report for the next touch, so the last touch's effect is in it. */
    fun reportDelay(msSinceLastTouch: Long): Long = when {
        msSinceLastTouch < 0 -> REPORT_GAP_MS          // the clock moved back: wait the full gap
        msSinceLastTouch >= REPORT_GAP_MS -> 0L
        else -> REPORT_GAP_MS - msSinceLastTouch
    }

    // ---- unattended access: this phone's own list ---------------------------------------------------------------------
    /** 30 days, the same as the server. The phone keeps its own clock on it and does not rely on the server's. */
    const val APPROVAL_DAYS = 30
    const val APPROVAL_MS = APPROVAL_DAYS * 86_400_000L

    /** A helper phone that the owner approved on THIS phone. [control] false = may only look. */
    @Serializable
    data class Approval(val helperId: Long, val name: String, val control: Boolean, val approvedAt: Long) {
        fun validAt(now: Long) = now >= approvedAt - 60_000 && now < approvedAt + APPROVAL_MS
        val expiresAt: Long get() = approvedAt + APPROVAL_MS
    }

    private val json = Json { ignoreUnknownKeys = true }
    fun decodeApprovals(text: String?): List<Approval> =
        if (text.isNullOrBlank()) emptyList() else runCatching { json.decodeFromString<List<Approval>>(text) }.getOrDefault(emptyList())
    fun encodeApprovals(list: List<Approval>): String = json.encodeToString(list)

    /** The list after the owner approved (or confirmed again) one helper. Approving again restarts the 30 days. */
    fun approve(list: List<Approval>, helperId: Long, name: String, control: Boolean, now: Long): List<Approval> =
        list.filter { it.helperId != helperId } + Approval(helperId, name, control, now)
    fun revoke(list: List<Approval>, helperId: Long): List<Approval> = list.filter { it.helperId != helperId }

    data class UnattendedDecision(val start: Boolean, val control: Boolean, val why: String?)

    /**
     * Should an unattended connection the server announced be allowed to start?
     * [helperId] is who the server says is connecting (null from an older server, which is refused),
     * [serverControl] is what the server would allow, [canShowNotice] whether notifications can be shown right now.
     * The phone never gives more than the owner approved here: control needs BOTH sides to say control.
     */
    fun decideUnattended(list: List<Approval>, helperId: Long?, serverControl: Boolean, canShowNotice: Boolean, now: Long, alertsChannelOn: Boolean = true): UnattendedDecision {
        if (helperId == null) return UnattendedDecision(false, false, "The server did not say which phone is connecting.")
        val a = list.firstOrNull { it.helperId == helperId }
            ?: return UnattendedDecision(false, false, "This phone was not approved here. Open Remote help on this phone and switch it on.")
        if (!a.validAt(now)) return UnattendedDecision(false, false, "The approval for this phone is more than $APPROVAL_DAYS days old. Open Remote help on this phone and confirm it again.")
        if (!canShowNotice) return UnattendedDecision(false, false, "ShieldLark's notifications are off, so it could not show that someone is connected. Turn notifications on for ShieldLark.")
        if (!alertsChannelOn) return UnattendedDecision(false, false, NOTICE_CHANNEL_OFF)
        return UnattendedDecision(true, serverControl && a.control, null)
    }

    // ---- unattended access: the "someone is connected" notice ----------------------------------------------------------
    private const val NOTICE_CHANNEL_OFF = "ShieldLark's \"Security alerts\" notifications are off, so it could not show that someone is connected. " +
        "Turn them on in Settings > Apps > ShieldLark > Notifications."

    enum class NoticeStep { CONTINUE, POST_AGAIN, END }
    /** [why] is set when the session must end, in words the owner reads in the activity log. */
    data class NoticeCheck(val step: NoticeStep, val why: String? = null)

    /**
     * Asked on every pass of an unattended session. The phone promises its owner that a notice with a Stop button is up
     * the whole time someone is connected, so the session may go on only while that is true:
     *  - notifications for Vigil, or for its "Security alerts" kind, were switched off: end;
     *  - the notice is no longer among the notifications Android is showing for Vigil (on Android 14 and later a person,
     *    or a helper with control, can swipe it away): put it back once; the second time, end.
     * [postedAgainBefore] = whether this session already had to put its notice back once.
     */
    fun checkNotice(notificationsOn: Boolean, alertsChannelOn: Boolean, noticeShowing: Boolean, postedAgainBefore: Boolean): NoticeCheck = when {
        !notificationsOn -> NoticeCheck(NoticeStep.END, "ShieldLark's notifications were switched off, so the notice that someone is connected could not stay up. ShieldLark ended the connection.")
        !alertsChannelOn -> NoticeCheck(NoticeStep.END, "ShieldLark's \"Security alerts\" notifications were switched off, so the notice that someone is connected could not stay up. ShieldLark ended the connection.")
        noticeShowing -> NoticeCheck(NoticeStep.CONTINUE)
        !postedAgainBefore -> NoticeCheck(NoticeStep.POST_AGAIN)
        else -> NoticeCheck(NoticeStep.END, "The notice that someone is connected was removed from this phone twice, so ShieldLark ended the connection.")
    }

    /** Why a session ends when its notice could not be put on screen at all (asked for, but Android never showed it). */
    const val NOTICE_NEVER_SHOWN = "Android did not show the notice that someone is connected, so ShieldLark ended the connection."

    // ---- unattended access: the level shown and confirmed on the Remote help screen -----------------------------------
    /**
     * The level this phone shows for a helper: the lower of what the server says and what is approved HERE right now.
     * A helper the phone holds no approval for is shown as view only, whatever the server's row says.
     */
    fun shownControl(serverControl: Boolean, local: Approval?, now: Long): Boolean =
        serverControl && local != null && local.control && local.validAt(now)

    /**
     * The level "Confirm on this phone" and "Confirm for 30 more days" ask for: what was approved on this phone before
     * (also when that approval has run out), never what the server says. With nothing stored here it is view only;
     * control is then a separate step with its own question.
     */
    fun confirmControl(local: Approval?): Boolean = local?.control == true

    /**
     * Confirming again is one tap only while an approval given on this phone is still in force. With none in force
     * (never given here, or run out) it is a new approval, and the owner first sees the screen that says what it allows.
     */
    fun confirmNeedsQuestion(local: Approval?, now: Long): Boolean = local == null || !local.validAt(now)
}
