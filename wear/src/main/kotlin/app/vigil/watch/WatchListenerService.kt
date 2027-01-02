package app.vigil.watch

import com.google.android.gms.wearable.CapabilityInfo
import com.google.android.gms.wearable.DataEvent
import com.google.android.gms.wearable.DataEventBuffer
import com.google.android.gms.wearable.DataMapItem
import com.google.android.gms.wearable.MessageEvent
import com.google.android.gms.wearable.WearableListenerService

/** Everything Vigil on the phone sends to the watch, plus "the phone came into or went out of reach". */
class WatchListenerService : WearableListenerService() {

    override fun onDataChanged(events: DataEventBuffer) {
        for (e in events) {
            if (e.dataItem.uri.path != Proto.PATH_STATE) continue
            val source = e.dataItem.uri.host ?: continue
            if (e.type == DataEvent.TYPE_DELETED) {
                WatchStore.clearState(applicationContext, source)
                continue
            }
            if (e.type != DataEvent.TYPE_CHANGED) continue
            val json = DataMapItem.fromDataItem(e.dataItem).dataMap.getString("json") ?: continue
            WatchStore.saveState(applicationContext, source, json)
        }
    }

    override fun onMessageReceived(m: MessageEvent) {
        val ctx = applicationContext
        when (m.path) {
            // The phone sends these only on Premium.
            Proto.PATH_CALL -> CallWarning.parse(m.data)?.let {
                if (PairedPhone.callCurrent(WatchStore.owner(ctx), m.sourceNodeId, it.ts, System.currentTimeMillis()))
                    Alerts.callWarning(ctx, it)
            }
            Proto.PATH_SOS_STATUS -> {
                val r = Reply.parseSos(m.data, ctx.getString(R.string.emergency_guidance))
                if (!WatchStore.acceptSos(ctx, m.sourceNodeId, r)) return
                WatchStore.setStatus(r.text)
                Alerts.status(ctx, r.sosTitle, r.text.ifBlank { "Check ShieldLark on your phone." })
            }
            Proto.PATH_RING_STATUS -> {
                if (!PairedPhone.accepts(WatchStore.owner(ctx), m.sourceNodeId)) return
                val r = Reply.parse(m.data)
                WatchStore.setStatus(r.text)
                if (!r.ok || r.text.startsWith("Stopped")) WatchStore.setRinging(0L)
            }
            Proto.PATH_DECLINE_STATUS -> {
                val r = Reply.parse(m.data)
                WatchStore.setStatus(r.text)
                if (!r.ok) Alerts.status(ctx, "Call not declined", r.text)
            }
        }
    }

    override fun onCapabilityChanged(info: CapabilityInfo) {
        if (info.name != Proto.CAP_PHONE) return
        val nearby = info.nodes.any { it.isNearby && PairedPhone.accepts(WatchStore.owner(applicationContext), it.id) }
        WatchStore.awaySince(applicationContext, if (nearby) 0L else System.currentTimeMillis())
        // Back in reach: clear at once. Out of reach: wait 45 seconds so a brief drop doesn't buzz.
        LeftBehind.scheduleCheck(applicationContext, if (nearby) 0L else 45_000L)
    }
}
