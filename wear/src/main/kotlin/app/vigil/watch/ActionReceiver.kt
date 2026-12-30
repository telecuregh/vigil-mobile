package app.vigil.watch

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/** Buttons on the watch's notifications: Decline a scam call, snooze the left-behind alert. */
class ActionReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        val app = ctx.applicationContext
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                when (intent.action) {
                    ACTION_DECLINE -> {
                        Alerts.cancelCall(app)
                        if (!PhoneLink.send(app, Proto.PATH_DECLINE)) Alerts.status(app, "Couldn't reach your phone", "Decline the call on your phone.")
                    }
                    ACTION_SNOOZE -> {
                        WatchStore.snooze(app, 3_600_000L)
                        Alerts.cancelLeftBehind(app)
                    }
                }
            } finally { pending.finish() }
        }
    }

    companion object {
        const val ACTION_DECLINE = "app.vigil.watch.DECLINE"
        const val ACTION_SNOOZE = "app.vigil.watch.SNOOZE"
    }
}
