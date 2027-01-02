package app.vigil.security.overlay

import app.vigil.security.agent.SensitiveRules
import app.vigil.security.agent.UiScreen
import app.vigil.security.core.Severity
import app.vigil.security.ml.TextVerdict

/** The rules of screen watching, without Android, so they can be tested. */
object ScreenRules {
    enum class Kind { MAIL, SMS, CHAT, OTHER }
    enum class Level { OK, CHECK, RISK }

    /** Why a screen was not read. */
    enum class Cant(val why: String) {
        SERVICE_OFF("ShieldLark's accessibility access is off."),
        SWITCHED_OFF("This check is switched off in ShieldLark."),
        PLAN("This phone's plan does not include this check."),
        MONEY_APP("This is a banking, payment or password app. ShieldLark never reads it."),
        SECRET("This screen asks for a password, code or card number. ShieldLark does not read it."),
        SECURITY_PAGE("This page guards your phone's security. ShieldLark does not read it."),
        NO_TEXT("There is no text ShieldLark can read there. The app may block screen reading, or it is still loading."),
    }

    /** [flagged] is the text that was rated, kept only long enough to avoid warning twice about it. */
    data class Finding(val level: Level, val reasons: List<String> = emptyList(), val severity: Severity = Severity.INFO, val score: Float = 0f, val flagged: String = "")

    // Include the source and sender context. Only the digest is kept after the check.
    internal fun reviewKey(pkg: String, kind: Kind, text: String, context: List<String>) =
        app.vigil.security.ml.ScamJudge.key(text, pkg, false, listOf(kind.name) + context)

    internal fun resolve(current: ScreenCheck?, activeKey: String?, key: String, finding: Finding,
                         paused: Boolean, confirming: String? = null): ScreenCheck? {
        if (paused || activeKey != key || current == null || current.cant != null) return null
        // Sender confirmation may clear its own provisional result, never an independent link warning.
        val provisional = confirming != null && current.reasons == listOf(confirming) && current.level != Level.RISK
        if (!provisional && current.level >= finding.level) return null
        val reasons = if (provisional) finding.reasons else
            (finding.reasons + current.reasons.filterNot { it == confirming }).distinct().take(3)
        return current.copy(level = finding.level, reasons = reasons)
    }

    fun kind(pkg: String, mail: Set<String>, sms: Set<String>, chat: Set<String>): Kind = when (pkg) {
        in mail -> Kind.MAIL
        in sms -> Kind.SMS
        in chat -> Kind.CHAT
        else -> Kind.OTHER
    }

    /**
     * Whether [s] may be read at all, by the same rules the assistant uses. In mail and message apps the words at the top
     * of the screen are somebody's message, not the page's own heading, so "confirm your password" in a scam does not
     * stop Vigil from reading the scam. Password and code boxes still do.
     */
    fun blocked(s: UiScreen, ownPkg: String, userSensitive: Set<String>, kind: Kind): Cant? {
        val judged = if (kind == Kind.OTHER) s else s.copy(title = "", nodes = s.nodes.map { if (it.editable) it else it.copy(clickable = true) })
        return when (SensitiveRules.why(judged, ownPkg, userSensitive)) {
            SensitiveRules.Why.MONEY_OR_SECRET_APP -> Cant.MONEY_APP
            SensitiveRules.Why.SECRET_FIELD -> Cant.SECRET
            SensitiveRules.Why.SECURITY_PAGE -> Cant.SECURITY_PAGE
            null -> null
        }
    }

    /** The pieces of text worth judging: what others wrote, never what is in a box the person is typing in. */
    fun chunks(s: UiScreen): List<String> = s.nodes.filter { !it.editable && !it.password }.map { it.label.trim() }
        .filter { it.length >= 12 && ' ' in it && !app.vigil.security.screening.NoticePreview.placeholder(it) }.distinct().takeLast(60)

    /** Other apps only. Existing message and mail switches remain independent. */
    fun extraAllowed(kind: Kind, optedIn: Boolean, entitled: Boolean, unlocked: Boolean, shell: Boolean): Boolean =
        kind == Kind.OTHER && optedIn && entitled && unlocked && !shell

    fun visibleText(screen: UiScreen): String = screen.nodes.asSequence()
        .filterNot { it.editable || it.password }.map { it.label.trim() }
        .filter { it.isNotEmpty() }.distinct().joinToString("\n").take(20_000)

    private fun rate(v: TextVerdict, text: String): Finding {
        val level = when {
            v.severity >= Severity.HIGH && v.evidence.isNotEmpty() -> Level.RISK
            v.severity >= Severity.MEDIUM -> Level.CHECK
            else -> Level.OK
        }
        return if (level == Level.OK) Finding(Level.OK)
        else Finding(level, v.evidence.ifEmpty { v.patterns.map { it.label } }.take(3), v.severity, v.score, text)
    }

    /**
     * Each piece is judged on its own. In an open conversation ([oneSender]) the last few are also read together, for a
     * scam split over several messages; that counts only when it finds real proof. Codes and card numbers are blanked first.
     */
    fun judge(chunks: List<String>, oneSender: Boolean, analyze: (String) -> TextVerdict): Finding {
        val each = chunks.map { val t = SensitiveRules.redact(it.take(4000)); rate(analyze(t), t) }
        val worst = each.maxByOrNull { it.level.ordinal * 10 + it.severity.ordinal } ?: Finding(Level.OK)
        if (worst.level == Level.OK && oneSender && chunks.size > 1) {
            val joined = SensitiveRules.redact(chunks.takeLast(4).joinToString("\n").take(4000))
            rate(analyze(joined), joined).let { if (it.level == Level.RISK) return it }
        }
        return worst
    }

    /** The more serious of the two, with the reasons of both when both found something. */
    fun worse(a: Finding, b: Finding): Finding {
        val (hi, lo) = if (b.level > a.level) b to a else a to b
        return if (lo.level == Level.OK) hi else hi.copy(reasons = (hi.reasons + lo.reasons).distinct().take(3))
    }
}
