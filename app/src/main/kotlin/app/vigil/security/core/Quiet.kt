package app.vigil.security.core

import android.content.Context
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import app.vigil.security.voice.AppOpens

/**
 * Vigil's own notification sounds. While Vigil is open its warnings are already on the screen, so they make no sound there.
 * Alarms that may save someone (a fall, a crash, SOS, a lost phone, a tracker) have their own channels and are never silenced here.
 */
object Quiet {
    private fun p(ctx: Context) = ctx.getSharedPreferences("vigil_quiet", Context.MODE_PRIVATE)
    /** No sounds while Vigil is open. */
    fun whileOpen(ctx: Context) = p(ctx).getBoolean("open", true)
    fun setWhileOpen(ctx: Context, on: Boolean) = p(ctx).edit().putBoolean("open", on).apply()
    /** No sounds at any time: the notices still come, silently. */
    fun always(ctx: Context) = p(ctx).getBoolean("always", false)
    fun setAlways(ctx: Context, on: Boolean) = p(ctx).edit().putBoolean("always", on).apply()

    /** A conversation is going on: Vigil's own notices make no sound into it. */
    @Volatile var talking = false
    fun now(ctx: Context) = always(ctx) || talking || (whileOpen(ctx) && AppOpens.shown && AppOpens.watched)

    /** What last made a sound, and when. In memory only: "what was that noise?" */
    @Volatile var last: Pair<Long, String>? = null
        private set

    /** [urgent]: someone may be in danger. Silent only while Vigil is open. */
    fun NotificationCompat.Builder.hush(ctx: Context, title: String, urgent: Boolean = false): NotificationCompat.Builder {
        val q = runCatching { if (urgent) now(ctx) && !(always(ctx) && !AppOpens.shown) else now(ctx) }.getOrDefault(false)
        if (!q) last = SystemClock.elapsedRealtime() to title
        return setSilent(q)
    }

    enum class Ask { OFF, ON, WHAT }

    private const val POLITE = "(?:(?:hey|ok|okay|(?:shield ?lark|vigil)|please|can you|could you|will you|i want you to) )*"
    private const val THING = "(?:(?:the|that|this|your|all|(?:shield ?lark|vigil)|vigils|its|any|of|those|these) )*(?:(?:notification|alert|listening|warning|beeping|app|message|annoying) )?(?:sounds?|noises?|beeps?|beeping|dings?|dinging|chimes?|tones?|pings?)"
    private val OFF = Regex("^$POLITE(?:(?:turn|switch|shut) off|disable|stop|silence|mute|kill|remove|get rid of|quit)(?: making)? $THING(?: off)?(?: (?:please|(?:shield ?lark|vigil)|now|when .*|while .*|in the app|from (?:shield ?lark|vigil)))*$|" +
        "^$POLITE(?:turn|switch|shut) $THING off(?: (?:please|vigil|now))*$|^${POLITE}stop (?:beeping|dinging|making (?:that )?noise|making sounds?)(?: (?:please|vigil|now))*$")
    private val ON = Regex("^$POLITE(?:turn|switch) (?:on|back on) $THING(?: back on| again)?(?: (?:please|(?:shield ?lark|vigil)))*$|^$POLITE(?:enable|unmute) $THING(?: (?:please|(?:shield ?lark|vigil)|again))*$|^$POLITE(?:turn|switch) $THING (?:back )?on(?: (?:please|(?:shield ?lark|vigil)))*$")
    private val WHAT = Regex("^${POLITE}what(?:s| is| was| are| were| made| makes| is making) (?:that|this|the|those|these)(?: (?:notification|alert|beeping|weird|little))? (?:sounds?|noises?|beeps?|beeping|dings?|chimes?|tones?)$|^${POLITE}why (?:are|do) you (?:keep )?(?:beep|beeping|making (?:that |this |a )?(?:noise|sound)).*$")

    /** "Turn off the notification sound", in the person's own words. "Turn off the alarm sound on my ringtone" and other apps' sounds are not this. */
    fun ask(said: String): Ask? {
        val t = app.vigil.security.voice.spokenWordsOf(said)
        return when { t.length > 120 -> null; OFF.matches(t) -> Ask.OFF; ON.matches(t) -> Ask.ON; WHAT.matches(t) -> Ask.WHAT; else -> null }
    }

    fun answer(ctx: Context, a: Ask): String = when (a) {
        Ask.OFF -> { setWhileOpen(ctx, true); setAlways(ctx, true); "Done. My notifications are silent now, scam warnings too: they still show, without a sound. Only emergencies still ring. Say turn on the notification sound to undo it." }
        Ask.ON -> { setAlways(ctx, false); "Done. My notifications make a sound again, except while ShieldLark is open." }
        Ask.WHAT -> last?.let { (at, what) -> val m = (SystemClock.elapsedRealtime() - at) / 60_000; if (m < 30) "The last sound I made was a notification, ${if (m < 1) "just now" else "$m minutes ago"}: $what" else null }
            ?: "I have not made a notification sound in the last half hour, so that was probably another app."
    }
}
