package app.vigil.security.email

import android.content.Context
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Severity
import app.vigil.security.i18n.tr

/** Mailboxes Vigil may no longer open. Their new mail is not checked, so the person is told once, and it stays on the email screen. */
internal object MailSignIn {
    private const val KEY = "sign_in_lapsed"
    private fun sp(ctx: Context) = ctx.applicationContext.getSharedPreferences("vigil_email_sync", Context.MODE_PRIVATE)
    /** Reading and changing the set is one step: several mailboxes can be read at the same time. */
    private val lock = Any()

    fun lapsed(ctx: Context): Set<String> = sp(ctx).getStringSet(KEY, emptySet()).orEmpty().toSet()
    fun isLapsed(ctx: Context, email: String) = email.lowercase() in lapsed(ctx)

    /** The set after [email] turned out to be [ok] or not, and whether that is news. */
    internal fun change(now: Set<String>, email: String, ok: Boolean): Pair<Set<String>, Boolean> {
        val e = email.lowercase()
        return (if (ok) now - e else now + e) to (!ok && e !in now)
    }

    fun failed(ctx: Context, email: String) {
        if (email.isBlank()) return
        val news = synchronized(lock) { change(lapsed(ctx), email, false).let { (s, n) -> if (n) sp(ctx).edit().putStringSet(KEY, s).apply(); n } }
        if (!news) return
        val text = tr("ShieldLark can no longer open $email. New mail there is not being checked for scams. Reconnect it in Settings → Feature setup → Email.")
        EventLog.add(EventKind.SYSTEM, Severity.LOW, TITLE, text, email)
        Notifier.alert(ctx, TITLE, text, Severity.MEDIUM, route = "setup_email")
    }

    fun worked(ctx: Context, email: String) = synchronized(lock) {
        val now = lapsed(ctx)
        if (email.lowercase() in now) sp(ctx).edit().putStringSet(KEY, change(now, email, true).first).apply()
    }

    const val TITLE = "Sign in again so your mail is checked"
}
