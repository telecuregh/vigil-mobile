package app.vigil.security.watch

import app.vigil.security.antitheft.LostPhoneAlarm
import app.vigil.security.core.EventLog
import app.vigil.security.core.EventKind
import app.vigil.security.core.Severity
import app.vigil.security.family.FamilySosManager
import app.vigil.security.license.Licensing
import app.vigil.security.sos.SosSender
import app.vigil.security.sos.SosSource
import app.vigil.security.sos.SosWords
import com.google.android.gms.wearable.MessageEvent
import com.google.android.gms.wearable.WearableListenerService
import kotlinx.coroutines.launch

/**
 * Requests from Vigil on the watch, delivered by Google Play services straight from the watch (no server involved).
 * Vigil on the watch is a Premium feature: on other plans each request is answered with that, and nothing is done.
 */
class PhoneWearService : WearableListenerService() {

    override fun onMessageReceived(event: MessageEvent) {
        val ctx = applicationContext
        val from = event.sourceNodeId
        val scope = WatchBridge.scope
        val request = if (event.path == WatchBridge.PATH_SOS) {
            WatchRequests.parse(event.data) ?: return
        } else ""
        when (event.path) {
            WatchBridge.PATH_REFRESH -> scope.launch { runCatching { WatchBridge.publish(ctx) } }
            WatchBridge.PATH_SOS, WatchBridge.PATH_RING, WatchBridge.PATH_RING_STOP, WatchBridge.PATH_DECLINE -> {
                val statusPath = when (event.path) {
                    WatchBridge.PATH_SOS -> WatchBridge.PATH_SOS_STATUS
                    WatchBridge.PATH_DECLINE -> WatchBridge.PATH_DECLINE_STATUS
                    else -> WatchBridge.PATH_RING_STATUS
                }
                if (!Licensing.has(Licensing.Feature.WATCH)) {
                    scope.launch {
                        WatchBridge.reply(ctx, from, statusPath, false, "ShieldLark on your watch is part of ShieldLark Premium. Upgrade in ShieldLark on your phone.", state = if (request.isNotEmpty()) "failed" else "", request = request)
                        runCatching { WatchBridge.publish(ctx) }
                    }
                    return
                }
                when (event.path) {
                    WatchBridge.PATH_SOS -> sos(from, request)
                    WatchBridge.PATH_RING -> {
                        val msg = LostPhoneAlarm.ring(ctx, 60)
                        EventLog.add(EventKind.SYSTEM, Severity.INFO, "Phone rung from your watch", msg)
                        scope.launch { WatchBridge.reply(ctx, from, statusPath, !msg.startsWith("could not"), msg.replaceFirstChar { it.uppercase() }) }
                    }
                    WatchBridge.PATH_RING_STOP -> {
                        LostPhoneAlarm.stop(ctx)
                        scope.launch { WatchBridge.reply(ctx, from, statusPath, true, "Stopped ringing") }
                    }
                    // Older watches send an unbound action. It must never terminate a different call.
                    WatchBridge.PATH_DECLINE -> scope.launch {
                        WatchBridge.reply(ctx, from, statusPath, false, "Use the call controls on your phone.")
                    }
                }
            }
        }
    }

    /** SOS from the watch: the phone sends the SOS texts to your contacts exactly as its own SOS button does. */
    private fun sos(from: String, request: String) {
        val ctx = applicationContext
        // No transport retry may start a second SMS batch for this request.
        if (request.isNotEmpty()) {
            val recent = ctx.getSharedPreferences("watch_sos_requests", MODE_PRIVATE)
            val key = WatchRequests.key(from, request)
            synchronized(WatchBridge) {
                if (recent.contains(key)) return
                val now = System.currentTimeMillis()
                recent.edit().apply {
                    recent.all.forEach { (k, v) -> if (v is Long && WatchRequests.expired(v, now)) remove(k) }
                    putLong(key, now)
                }.apply()
            }
        }
        EventLog.add(EventKind.SOS, Severity.CRITICAL, "SOS started from your watch", "Sending SOS texts to your emergency contacts")
        // Watch SOS sends texts without starting a microphone recording in the background.
        val alert = runCatching { FamilySosManager.activateImmediate(ctx, recordAudio = false, source = SosSource.WATCH) }
            .getOrElse { e -> WatchBridge.scope.launch { WatchBridge.reply(ctx, from, WatchBridge.PATH_SOS_STATUS, false, "SOS could not start on your phone: ${e.message ?: "unknown error"}", "failed", request) }; return }
        WatchBridge.scope.launch {
            // The phone waits up to 8 seconds for a location fix before texting. "Sent" is said only for a text that left the phone.
            val r = SosSender.result(alert, 25_000)
            WatchBridge.reply(ctx, from, WatchBridge.PATH_SOS_STATUS, r.sent > 0, SosWords.status(r), SosWords.wire(r), request)
            if (r.sent == 0 && !r.over) SosSender.oweWatch(ctx, alert, from, request)
        }
    }
}
