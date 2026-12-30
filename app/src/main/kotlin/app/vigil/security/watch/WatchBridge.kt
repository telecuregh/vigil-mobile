package app.vigil.security.watch

import app.vigil.security.core.isThreat
import android.content.Context
import app.vigil.security.core.EventLog
import app.vigil.security.core.SecurityScore
import app.vigil.security.core.Severity
import app.vigil.security.license.Licensing
import app.vigil.security.radar.SpyAdvice
import com.google.android.gms.wearable.CapabilityClient
import com.google.android.gms.wearable.PutDataMapRequest
import com.google.android.gms.wearable.Wearable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.tasks.await
import org.json.JSONObject

/**
 * The link between Vigil on the phone and Vigil on a Wear OS watch.
 *
 * Everything goes straight between the two devices through Google Play services' Wearable Data Layer (Bluetooth, or
 * its encrypted sync when they are apart). Nothing passes through Vigil's server, so it works offline and costs nothing.
 *
 * Phone to watch: the state for the watch screen and tile (score, plan, latest alert) and scam call warnings.
 * Watch to phone: SOS, ring my phone, decline a call, and "send me fresh state" (handled by [PhoneWearService]).
 *
 * The paths and capability names must match the watch app (wear/src/main/kotlin/app/vigil/watch/Proto.kt).
 */
object WatchBridge {
    const val CAP_WATCH = "vigil_watch"          // declared by the watch app
    const val PATH_STATE = "/vigil/state"
    const val PATH_CALL = "/vigil/call"
    const val PATH_SOS = "/vigil/sos"
    const val PATH_SOS_STATUS = "/vigil/sos/status"
    const val PATH_RING = "/vigil/ring"
    const val PATH_RING_STOP = "/vigil/ring/stop"
    const val PATH_RING_STATUS = "/vigil/ring/status"
    const val PATH_DECLINE = "/vigil/call/decline"
    const val PATH_DECLINE_STATUS = "/vigil/call/decline/status"
    const val PATH_REFRESH = "/vigil/refresh"
    /** Bridge tag on the phone's own call alert, so a watch running Vigil shows its richer warning instead of a copy. */
    const val BRIDGE_TAG_CALL = "vigil-call"

    internal val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var app: Context? = null
    @Volatile private var pending: Job? = null

    fun init(ctx: Context) { app = ctx.applicationContext; publishSoon(0) }

    /** Send the watch fresh state soon. A burst of alerts becomes one update. */
    fun publishSoon(delayMs: Long = 3_000) {
        val c = app ?: return
        pending?.cancel()
        pending = scope.launch { delay(delayMs); runCatching { publish(c) } }
    }

    /** What the watch shows: the security score, whether the plan includes the watch, and the latest serious alert. */
    fun stateJson(ctx: Context): String {
        val events = EventLog.current()
        val weekAgo = System.currentTimeMillis() - 7 * 86_400_000L
        val threats7d = events.count { it.ts > weekAgo && it.severity >= Severity.HIGH && it.isThreat }
        val (score, _) = SecurityScore.compute(ctx, threats7d)
        val last = events.filter { it.severity >= Severity.HIGH }.maxByOrNull { it.ts }
        return JSONObject()
            .put("premium", Licensing.has(Licensing.Feature.WATCH))
            .put("score", score)
            .put("threats7d", threats7d)
            .put("alertTitle", last?.let { SpyAdvice.outsideTitle(it.title, it.tags) }.orEmpty())
            .put("alertTime", last?.ts ?: 0L)
            .put("updated", System.currentTimeMillis())
            .toString()
    }

    suspend fun publish(ctx: Context) {
        val req = PutDataMapRequest.create(PATH_STATE).apply { dataMap.putString("json", stateJson(ctx)) }.asPutDataRequest().setUrgent()
        Wearable.getDataClient(ctx).putDataItem(req).await()
    }

    /** A risky call is ringing: warn on the wrist, with a Decline button. Premium. */
    fun callWarning(ctx: Context, number: String, headline: String, reason: String) {
        if (!Licensing.has(Licensing.Feature.WATCH)) return
        val data = JSONObject().put("number", number).put("headline", headline).put("reason", reason)
            .put("ts", System.currentTimeMillis()).toString().toByteArray()
        val c = ctx.applicationContext
        scope.launch { runCatching { sendToWatches(c, PATH_CALL, data) } }
    }

    private suspend fun sendToWatches(ctx: Context, path: String, data: ByteArray) {
        val nodes = Wearable.getCapabilityClient(ctx).getCapability(CAP_WATCH, CapabilityClient.FILTER_REACHABLE).await().nodes
        val mc = Wearable.getMessageClient(ctx)
        for (n in nodes) runCatching { mc.sendMessage(n.id, path, data).await() }
    }

    /** Answer the watch that asked. [state] is for a watch that knows it; an older one shows only ok and text. */
    internal suspend fun reply(ctx: Context, nodeId: String, path: String, ok: Boolean, text: String, state: String = "") {
        val data = JSONObject().put("ok", ok).put("text", text).apply { if (state.isNotEmpty()) put("state", state) }.put("ts", System.currentTimeMillis()).toString().toByteArray()
        runCatching { Wearable.getMessageClient(ctx).sendMessage(nodeId, path, data).await() }
    }

    /** Names of watches that have Vigil installed (for the phone's settings). Empty without Google Play services. */
    suspend fun watchNames(ctx: Context): List<String> = runCatching {
        Wearable.getCapabilityClient(ctx).getCapability(CAP_WATCH, CapabilityClient.FILTER_ALL).await().nodes.map { it.displayName }
    }.getOrDefault(emptyList())
}
