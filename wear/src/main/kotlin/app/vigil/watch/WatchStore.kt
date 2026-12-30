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
    private val _ringingUntil = MutableStateFlow(0L)
    val stateFlow: StateFlow<WatchState?> get() = _state
    val status: StateFlow<String?> get() = _status
    val ringingUntil: StateFlow<Long> get() = _ringingUntil
    private val _sos = MutableStateFlow<Reply?>(null)
    /** The phone's answer to the last SOS from this watch, or null while there is none. */
    val sos: StateFlow<Reply?> get() = _sos
    fun setSos(r: Reply?) { _sos.value = r }
    @Volatile private var loaded = false

    fun load(ctx: Context) {
        if (loaded) return
        loaded = true
        _state.value = WatchState.parse(sp(ctx).getString("state", null))
    }

    fun state(ctx: Context): WatchState? { load(ctx); return _state.value }

    /** A new state from the phone: remember it, refresh the tile, and set up the plan-dependent parts. */
    fun saveState(ctx: Context, json: String) {
        val s = WatchState.parse(json) ?: return
        sp(ctx).edit().putString("state", json).apply()
        loaded = true
        val planChanged = _state.value?.premium != s.premium
        _state.value = s
        runCatching { TileService.getUpdater(ctx).requestUpdate(VigilTileService::class.java) }
        if (planChanged || !sp(ctx).getBoolean("configured", false)) applyPlan(ctx, s.premium)
    }

    /** On Premium this app shows its own scam call warning (with Decline), so the phone's copy isn't mirrored too. */
    fun applyPlan(ctx: Context, premium: Boolean) {
        runCatching {
            val cfg = BridgingConfig.Builder(ctx, true).apply { if (premium) addExcludedTag(Proto.BRIDGE_TAG_CALL) }.build()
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
    fun alerted(ctx: Context) = sp(ctx).getBoolean("alerted", false)
    fun setAlerted(ctx: Context, v: Boolean) { sp(ctx).edit().putBoolean("alerted", v).apply() }
}
