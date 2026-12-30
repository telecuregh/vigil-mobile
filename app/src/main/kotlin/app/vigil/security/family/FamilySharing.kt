package app.vigil.security.family

import android.content.Context
import app.vigil.security.core.CrashReporter
import app.vigil.security.enterprise.EnterpriseClient
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull

/** What is still to be told to the server about who may see this phone's location. Pure Kotlin. */
data class SharingWish(
    /** What the person chose with the switch, until the server has it. Null: nothing new. */
    val chosen: Boolean? = null,
    val sos: Boolean = false,
    /** Families that see this phone only because of an SOS. */
    val opened: Set<Long> = emptySet(),
) {
    /** What to ask of each family. [shares]: how it stands on the server now. */
    fun todo(shares: Map<Long, Boolean>): Map<Long, Boolean> = shares.mapNotNull { (id, now) ->
        val want = when { sos -> true; chosen != null -> chosen; id in opened -> false; else -> now }
        if (want != now) id to want else null
    }.toMap()
}

/**
 * Tells the server, for each family, whether it may see where this phone is. That changes only when the person uses the switch on this
 * phone, never because somebody added the phone to a family. An SOS is the exception that the person starts: while it runs, every
 * family sees where they are, whatever the switch says, and afterwards it is as before.
 */
object FamilySharing {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val one = Any()
    private val _late = MutableStateFlow(false)
    /** The server could not be told yet. */
    val late: StateFlow<Boolean> get() = _late

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("family_sharing", Context.MODE_PRIVATE)
    @Synchronized private fun read(ctx: Context) = prefs(ctx).let { p ->
        SharingWish(if (p.contains("chosen")) p.getBoolean("chosen", false) else null, p.getBoolean("sos", false), p.getStringSet("opened", emptySet()).orEmpty().mapNotNull { it.toLongOrNull() }.toSet()) }
    @Synchronized private fun change(ctx: Context, f: (SharingWish) -> SharingWish): SharingWish = f(read(ctx)).also { w ->
        prefs(ctx).edit().apply { if (w.chosen == null) remove("chosen") else putBoolean("chosen", w.chosen); putBoolean("sos", w.sos); putStringSet("opened", w.opened.map { "$it" }.toSet()) }.commit() }

    /** The person used the switch. */
    fun chosen(ctx: Context, on: Boolean) { prefs(ctx).edit().remove("paused").apply(); change(ctx) { it.copy(chosen = on) }; soon(ctx) }

    /**
     * Nobody may be followed without seeing it on their own phone. While the "sharing" notice cannot show, no place goes out and the
     * families see sharing as off; it comes back by itself with the notice. An SOS is never held back. True when this place may be sent.
     */
    fun mayShare(noticeVisible: Boolean, sos: Boolean): Boolean = noticeVisible || sos
    fun hold(ctx: Context, hidden: Boolean) {
        val was = prefs(ctx).getBoolean("paused", false)
        if (was == hidden) return
        chosen(ctx, !hidden)
        prefs(ctx).edit().putBoolean("paused", hidden).apply()
        app.vigil.security.core.EventLog.add(app.vigil.security.core.EventKind.FAMILY, app.vigil.security.core.Severity.INFO,
            if (hidden) "Location sharing paused: its notice is hidden" else "Location sharing goes on: its notice shows again", "")
    }
    fun sos(ctx: Context, on: Boolean) { if (read(ctx).sos == on) return; change(ctx) { it.copy(sos = on) }; soon(ctx) }
    fun inSos(ctx: Context) = read(ctx).sos

    private fun soon(ctx: Context) { val app = ctx.applicationContext; scope.launch { retry(app) } }

    /** Tells the server what it does not know yet. Blocking. Nothing to tell: returns at once. */
    fun retry(ctx: Context) {
        try { synchronized(one) { tell(ctx) } } catch (e: Exception) {
            _late.value = true
            if (e !is java.io.IOException) CrashReporter.recordCaught("FamilySharing", IllegalStateException(e.javaClass.simpleName))
        }
    }

    private fun tell(ctx: Context) {
        // An SOS that ended with the app (Android closed it) is over here too, or the families would stay open.
        val w = read(ctx).let { if (it.sos && !FamilyLocationService.running.value) change(ctx) { x -> x.copy(sos = false) } else it }
        if (w == SharingWish() || app.vigil.security.core.Prefs.orgToken.isBlank()) { _late.value = false; return }
        val now = runBlocking { EnterpriseClient.getMyFamilies() }.getOrThrow().mapNotNull { f -> id(f)?.let { it to shares(f) } }.toMap()
        for ((id, on) in w.todo(now)) {
            // Noted first: if the app ends in between, it is still known that this family sees the phone only for the SOS.
            if (w.sos && on) change(ctx) { it.copy(opened = it.opened + id) }
            EnterpriseClient.shareLocationWith(id, on)
        }
        val left = change(ctx) { x -> if (x.sos || w.sos) x else x.copy(chosen = if (x.chosen == w.chosen) null else x.chosen, opened = x.opened - w.opened) }
        _late.value = false
        // The switch or the SOS changed meanwhile.
        if (left.sos != w.sos || left.chosen != null && !left.sos) soon(ctx)
    }

    fun id(family: JsonObject): Long? = (family["id"] as? JsonPrimitive)?.longOrNull
    /** SQLite gives 1 or 0. A server that says nothing about it has no such switch. */
    fun shares(family: JsonObject): Boolean = (family["share_location"] as? JsonPrimitive)?.contentOrNull.let { it == null || it == "1" || it == "true" }
}
