package app.vigil.security.watch

import android.Manifest
import android.content.pm.PackageManager
import android.telecom.TelecomManager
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
                        WatchBridge.reply(ctx, from, statusPath, false, "Vigil on your watch is part of Vigil Premium. Upgrade in Vigil on your phone.")
                        runCatching { WatchBridge.publish(ctx) }
                    }
                    return
                }
                when (event.path) {
                    WatchBridge.PATH_SOS -> sos(from)
                    WatchBridge.PATH_RING -> {
                        val msg = LostPhoneAlarm.ring(ctx, 60)
                        EventLog.add(EventKind.SYSTEM, Severity.INFO, "Phone rung from your watch", msg)
                        scope.launch { WatchBridge.reply(ctx, from, statusPath, !msg.startsWith("could not"), msg.replaceFirstChar { it.uppercase() }) }
                    }
                    WatchBridge.PATH_RING_STOP -> {
                        LostPhoneAlarm.stop(ctx)
                        scope.launch { WatchBridge.reply(ctx, from, statusPath, true, "Stopped ringing") }
                    }
                    WatchBridge.PATH_DECLINE -> scope.launch { val (ok, text) = decline(); WatchBridge.reply(ctx, from, statusPath, ok, text) }
                }
            }
        }
    }

    /** SOS from the watch: the phone sends the SOS texts to your contacts exactly as its own SOS button does. */
    private fun sos(from: String) {
        val ctx = applicationContext
        EventLog.add(EventKind.SOS, Severity.CRITICAL, "SOS started from your watch", "Sending SOS texts to your emergency contacts")
        // A call or a recording can't be started from the background, so the watch can call 911 itself if needed.
        val alert = runCatching { FamilySosManager.activateImmediate(ctx, autoCall911 = false, recordAudio = false, source = SosSource.WATCH) }
            .getOrElse { e -> WatchBridge.scope.launch { WatchBridge.reply(ctx, from, WatchBridge.PATH_SOS_STATUS, false, "SOS could not start on your phone: ${e.message ?: "unknown error"}", "failed") }; return }
        WatchBridge.scope.launch {
            // The phone waits up to 8 seconds for a location fix before texting. "Sent" is said only for a text that left the phone.
            val r = SosSender.result(alert, 25_000)
            WatchBridge.reply(ctx, from, WatchBridge.PATH_SOS_STATUS, r.sent > 0, SosWords.status(r), SosWords.wire(r))
            if (r.sent == 0 && !r.over) SosSender.oweWatch(ctx, alert, from)
        }
    }

    /** Decline the ringing call. Needs the "answer phone calls" permission, which Vigil asks for in its watch settings. */
    private fun decline(): Pair<Boolean, String> {
        if (checkSelfPermission(Manifest.permission.ANSWER_PHONE_CALLS) != PackageManager.PERMISSION_GRANTED)
            return false to "Allow it on your phone first: Vigil > Settings > Vigil on your watch."
        val tm = getSystemService(TelecomManager::class.java) ?: return false to "This phone can't end calls for apps."
        @Suppress("DEPRECATION")
        val ended = runCatching { tm.endCall() }.getOrDefault(false)
        if (ended) EventLog.add(EventKind.CALL, Severity.INFO, "Call declined from your watch", "")
        return if (ended) true to "Call declined" else false to "No ringing call to decline"
    }
}
