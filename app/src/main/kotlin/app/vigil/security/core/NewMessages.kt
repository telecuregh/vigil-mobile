package app.vigil.security.core

import android.content.Context
import android.content.SharedPreferences

/** Arrival times, never read/unread flags or dates extracted from message text. */
internal object NewMessages {
    const val DAY = 86_400_000L
    private const val START = "new_messages_start"
    private const val SMS = "new_sms_start"
    private var prefs: SharedPreferences? = null

    fun init(ctx: Context) {
        val p = ctx.getSharedPreferences("vigil_email_sync", Context.MODE_PRIVATE)
        if (!p.contains(START)) {
            val installed = runCatching { ctx.packageManager.getPackageInfo(ctx.packageName, 0).lastUpdateTime }.getOrDefault(0L)
            p.edit().putLong(START, installed.takeIf { it > 0 } ?: System.currentTimeMillis()).apply()
        }
        prefs = p
    }

    fun connected(account: String) {
        prefs?.edit()?.putLong("new_mail_" + account.lowercase(), System.currentTimeMillis())?.apply()
    }

    fun smsEnabled() { prefs?.edit()?.putLong(SMS, System.currentTimeMillis())?.apply() }

    fun floor(now: Long, started: Long, connected: Long) = maxOf(1L, now - DAY, started, connected)
    /** Reset point for a new grant. Unlike the eligibility window this never slides forward daily. */
    fun connectedSince(account: String): Long {
        val p = prefs ?: return 0L
        return maxOf(p.getLong(START, 0L), p.getLong("new_mail_" + account.lowercase(), 0L))
    }
    fun since(account: String? = null, now: Long = System.currentTimeMillis()): Long {
        val p = prefs
        val key = if (account == null) SMS else "new_mail_" + account.lowercase()
        return floor(now, p?.getLong(START, 0L) ?: 0L, p?.getLong(key, 0L) ?: 0L)
    }
    fun fresh(at: Long, since: Long, now: Long) = at in since..now
    // Screen text has no reliable timestamp. Only open a matching new email
    // automatically. Preview fragments are bounded and never written to disk.
    private val previews = ArrayDeque<Triple<String, String, Long>>()
    private val spaces = Regex("""\s+""")
    private fun fragment(text: String) = spaces.replace(text, " ").trim().trimEnd('.', '…').take(72)
    @Synchronized fun rememberPreview(pkg: String, text: String, at: Long) {
        val part = fragment(text)
        if (part.length < 24) return
        if (previews.size >= 32) previews.removeFirst()
        previews.addLast(Triple(pkg, part, at))
    }
    @Synchronized fun matchesPreview(pkg: String, text: String, now: Long): Boolean {
        val normalized = spaces.replace(text, " ")
        return previews.any { (app, part, at) -> app == pkg && fresh(at, since("", now), now) && normalized.contains(part, true) }
    }
    fun visible(event: SecurityEvent, now: Long = System.currentTimeMillis()): Boolean {
        if (prefs == null) return true
        return when (event.kind) {
            EventKind.SMS -> fresh(event.ts, since(null, now), now)
            EventKind.EMAIL, EventKind.MESSAGE -> fresh(event.ts, since("", now), now)
            else -> true
        }
    }
}
