package app.vigil.watch

import android.content.Context
import androidx.wear.phone.interactions.notifications.BridgingConfig
import androidx.wear.phone.interactions.notifications.BridgingManager
import androidx.wear.tiles.TileService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** What this watch remembers: the phone's last state, the last action result and the left-behind settings. */
object WatchStore {
    private fun sp(ctx: Context) = ctx.getSharedPreferences("vigil_watch", Context.MODE_PRIVATE)

    private val _state = MutableStateFlow<WatchState?>(null)
    private val _status = MutableStateFlow<String?>(null)
    private val _phone = MutableStateFlow<Pair<String, String>?>(null)
    val phone: StateFlow<Pair<String, String>?> get() = _phone
    fun showPhone(node: String?, name: String?) {
        _phone.value = if (node == null || name.isNullOrBlank()) null else node to name.take(60)
    }
    private val _ringingUntil = MutableStateFlow(0L)
    val stateFlow: StateFlow<WatchState?> get() = _state
    val status: StateFlow<String?> get() = _status
    val ringingUntil: StateFlow<Long> get() = _ringingUntil
    private val _sos = MutableStateFlow<Reply?>(null)
    /** The phone's answer to the last SOS from this watch, or null while there is none. */
    val sos: StateFlow<Reply?> get() = _sos
    @Synchronized fun beginSos(ctx: Context, id: String) {
        _sos.value = null
        _status.value = null
        runCatching { Alerts.cancelStatus(ctx) }
        sp(ctx).edit().putString("sosRequest", id).remove("sosNode").remove("sosStarted")
            .remove("sosWaiting").apply()
    }

    @Synchronized fun expectSos(ctx: Context, node: String, id: String): Boolean {
        val prefs = sp(ctx)
        if (prefs.getString("sosRequest", null) != id || prefs.contains("sosNode") ||
            !PairedPhone.accepts(owner(ctx), node)) return false
        prefs.edit().putString("sosNode", node).putLong("sosStarted", System.currentTimeMillis()).apply()
        return true
    }

    @Synchronized fun acceptSos(ctx: Context, node: String, r: Reply): Boolean {
        val prefs = sp(ctx)
        val pending = PendingSos(
            prefs.getString("sosRequest", null) ?: return false, prefs.getString("sosNode", null) ?: return false,
            prefs.getLong("sosStarted", 0), prefs.getBoolean("sosWaiting", false)
        )
        when (pending.receive(node, r, System.currentTimeMillis())) {
            PendingSos.Result.IGNORE -> return false
            PendingSos.Result.PENDING -> prefs.edit().putBoolean("sosWaiting", true).apply()
            PendingSos.Result.FINAL -> prefs.edit().remove("sosNode").remove("sosRequest")
                .remove("sosStarted").remove("sosWaiting").apply()
        }
        _sos.value = r
        return true
    }
    @Volatile private var loaded = false

    @Synchronized fun load(ctx: Context) {
        if (loaded) return
        loaded = true
        val raw = sp(ctx).getString("state", null) ?: return
        val state = WatchState.parse(raw)
        if (state == null) {
            sp(ctx).edit().remove("state").apply()
            return
        }
        val safe = state.minimized()
        if (state != safe) sp(ctx).edit().putString("state", org.json.JSONObject(raw).put("alertTitle", safe.alertTitle).toString()).apply()
        _state.value = safe
    }

    fun state(ctx: Context): WatchState? { load(ctx); return _state.value }

    fun owner(ctx: Context): String? = sp(ctx).getString("stateNode", null)

    @Synchronized fun clearState(ctx: Context, source: String) {
        if (!PairedPhone.accepts(owner(ctx), source) || state(ctx) == null) return
        sp(ctx).edit().putString("deletedNode", source).putLong("deletedThrough", state(ctx)?.updated ?: 0L)
            .remove("stateNode").remove("state").remove("away").remove("alerted").apply()
        _state.value = null
        _phone.value = null
        _status.value = null
        _ringingUntil.value = 0L
        applyPlan(ctx, false)
        Alerts.cancelLeftBehind(ctx)
        Alerts.cancelCall(ctx)
        runCatching { TileService.getUpdater(ctx).requestUpdate(VigilTileService::class.java) }
    }

    @Synchronized fun saveState(ctx: Context, source: String, json: String) {
        val s = WatchState.parse(json) ?: return
        val prefs = sp(ctx)
        val owner = owner(ctx)
        val previous = when {
            owner == source -> state(ctx)?.updated ?: 0L
            prefs.getString("deletedNode", null) == source -> prefs.getLong("deletedThrough", 0L)
            else -> 0L
        }
        if (!PairedPhone.newer(owner, source, previous, s.updated, System.currentTimeMillis())) return
        // Older phones included alert titles. Never keep those personal details in the watch cache.
        val safe = s.minimized()
        val clean = org.json.JSONObject(json).put("alertTitle", safe.alertTitle).toString()
        prefs.edit().putString("stateNode", source).putString("state", clean).apply()
        loaded = true
        val planChanged = _state.value?.premium != s.premium
        _state.value = safe
        if (!safe.premium) {
            Alerts.cancelCall(ctx)
            Alerts.cancelLeftBehind(ctx)
        }
        runCatching { TileService.getUpdater(ctx).requestUpdate(VigilTileService::class.java) }
        if (planChanged || !sp(ctx).getBoolean("configured", false)) applyPlan(ctx, s.premium)
    }

    /** On Premium this app shows its own scam call warning, so the phone's copy isn't mirrored too. */
    fun applyPlan(ctx: Context, premium: Boolean) {
        runCatching {
            val cfg = BridgingConfig.Builder(ctx, true).apply { if (premium && Alerts.callEnabled(ctx)) addExcludedTag(Proto.BRIDGE_TAG_CALL) }.build()
            BridgingManager.fromContext(ctx).setConfig(cfg)
        }
        LeftBehind.schedulePeriodic(ctx, premium && leftBehindOn(ctx))
        sp(ctx).edit().putBoolean("configured", true).apply()
    }

    fun setStatus(text: String) { if (text.isNotBlank()) _status.value = text }
    fun setRinging(untilMs: Long) { _ringingUntil.value = untilMs }

    fun leftBehindOn(ctx: Context) = sp(ctx).getBoolean("leftBehind", true)
    fun setLeftBehind(ctx: Context, on: Boolean) {
        sp(ctx).edit().putBoolean("leftBehind", on).apply()
        LeftBehind.schedulePeriodic(ctx, on && state(ctx)?.premium == true)
        if (!on) Alerts.cancelLeftBehind(ctx)
    }
    fun snoozedUntil(ctx: Context) = sp(ctx).getLong("snoozedUntil", 0L)
    fun snooze(ctx: Context, ms: Long) { sp(ctx).edit().putLong("snoozedUntil", System.currentTimeMillis() + ms).apply() }
    fun awaySince(ctx: Context) = sp(ctx).getLong("away", 0L)
    fun awaySince(ctx: Context, ts: Long) { sp(ctx).edit().putLong("away", ts).apply() }
    fun alerted(ctx: Context) = sp(ctx).getBoolean("alerted", false)
    fun setAlerted(ctx: Context, v: Boolean) { sp(ctx).edit().putBoolean("alerted", v).apply() }
}
