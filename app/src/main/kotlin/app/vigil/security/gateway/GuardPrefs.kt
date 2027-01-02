package app.vigil.security.gateway

import android.content.Context

/**
 * Settings for the AI guard, kept in their own preferences file.
 *
 * The one choice a person makes here: whether Vigil's own server may read a message when the phone's own AI can't
 * (not installed, or it gave no usable answer). It is off until the person turns it on. When it is on, email addresses,
 * phone numbers, long numbers and link paths are removed before anything is sent, the server uses only Vigil's own AI,
 * and it stores nothing.
 *
 * What one server said about itself holds for that server only. A phone that joins or leaves an organization talks to a
 * different one, so a confirmation and a pause are kept with the address they came from.
 */
object GuardPrefs {
    private const val FILE = "guard_prefs"
    private const val SERVER_BACKUP = "server_backup"
    private const val SERVER_PAUSED_UNTIL = "server_paused_until"
    private const val SERVER_PAUSED_FOR = "server_paused_for"
    private const val SERVER_CONFIRMED_UNTIL = "server_confirmed_until"
    private const val SERVER_CONFIRMED_FOR = "server_confirmed_for"

    private fun sp(ctx: Context) = ctx.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    /** Off by default: nothing leaves the phone for an AI read unless the person switches this on. */
    fun serverBackup(ctx: Context): Boolean = canSend(ctx, app.vigil.security.enterprise.EnterpriseClient.baseUrl())

    fun canSend(ctx: Context, address: String): Boolean = address == app.vigil.security.enterprise.EnterpriseClient.baseUrl() &&
        UserAiPolicy.destination(sp(ctx).getBoolean(SERVER_BACKUP, false), sp(ctx).getString("backup_address", null), address)

    fun lookups(ctx: Context) = sp(ctx).getBoolean("allow_local_lookups", false)
    fun setLookups(ctx: Context, on: Boolean) {
        sp(ctx).edit().putBoolean("allow_local_lookups", on).apply()
    }

    fun setServerBackup(ctx: Context, on: Boolean) {
        // Switching it on again is also the person's way to retry after a pause.
        sp(ctx).edit().putBoolean(SERVER_BACKUP, on)
            .putString("backup_address", if (on) app.vigil.security.enterprise.EnterpriseClient.baseUrl() else null).remove(SERVER_PAUSED_UNTIL).remove(SERVER_PAUSED_FOR)
            .remove(SERVER_CONFIRMED_UNTIL).remove(SERVER_CONFIRMED_FOR).apply()
    }

    /** True while something [savedFor] one server until [until] still applies to [server]. */
    internal fun holds(until: Long, savedFor: String?, server: String, now: Long): Boolean =
        now < until && server.isNotBlank() && savedFor == server

    /**
     * False while the server is being left alone: it said it is not linked to Vigil's AI, the plan was not accepted, or
     * an answer came from somewhere other than Vigil's own AI. No message text is sent during a pause.
     * [server] is the address the text would go to (EnterpriseClient.baseUrl()).
     */
    fun serverReady(ctx: Context, server: String, now: Long = System.currentTimeMillis()): Boolean =
        !holds(sp(ctx).getLong(SERVER_PAUSED_UNTIL, 0L), sp(ctx).getString(SERVER_PAUSED_FOR, null), server, now)

    fun pauseServer(ctx: Context, server: String, forMs: Long, now: Long = System.currentTimeMillis()) {
        if (forMs > 0) sp(ctx).edit().putLong(SERVER_PAUSED_UNTIL, now + forMs).putString(SERVER_PAUSED_FOR, server).apply()
    }

    /**
     * True while the server's own recent answer says it keeps a message to Vigil's AI (asked without sending any
     * message text; see AiScamCheck). It is asked again once a day, so a server that changes is noticed.
     */
    fun serverConfirmed(ctx: Context, server: String, now: Long = System.currentTimeMillis()): Boolean =
        holds(sp(ctx).getLong(SERVER_CONFIRMED_UNTIL, 0L), sp(ctx).getString(SERVER_CONFIRMED_FOR, null), server, now)

    fun confirmServer(ctx: Context, server: String, forMs: Long, now: Long = System.currentTimeMillis()) {
        sp(ctx).edit().putLong(SERVER_CONFIRMED_UNTIL, now + forMs).putString(SERVER_CONFIRMED_FOR, server).apply()
    }
}
