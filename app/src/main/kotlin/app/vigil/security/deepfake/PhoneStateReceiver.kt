package app.vigil.security.deepfake

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Settings
import android.telephony.TelephonyManager

/** Stops the in-call voice analyser as calls connect and end, and asks Change Watch to look at the phone after a call. */
class PhoneStateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != TelephonyManager.ACTION_PHONE_STATE_CHANGED) return
        val state = when (intent.getStringExtra(TelephonyManager.EXTRA_STATE)) {
            TelephonyManager.EXTRA_STATE_IDLE -> CallEnd.State.IDLE
            TelephonyManager.EXTRA_STATE_RINGING -> CallEnd.State.RINGING
            TelephonyManager.EXTRA_STATE_OFFHOOK -> CallEnd.State.OFFHOOK
            else -> return
        }
        if (state == CallEnd.State.IDLE) { CallAudioService.stop(context); CallWordsService.stop(context) }
        // A call that only rang is not a call that ended, so nothing is stamped or checked for it.
        if (runCatching { callEnded(context, state) }.getOrDefault(false)) {
            // Scam callers talk people into installing apps and switching settings, so Change Watch looks right after a call.
            runCatching { app.vigil.security.baseline.Baseline.checkSoon(context, app.vigil.security.baseline.Trigger.CALL_ENDED) }
        }
    }

    /** Applies [CallEnd] to the stored value. Only "off-hook since idle" and the boot count are kept, never a number. */
    private fun callEnded(context: Context, state: CallEnd.State): Boolean {
        val sp = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val boot = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 0)
        val seen = CallEnd.Seen(sp.getBoolean(KEY_OFF_HOOK, false), sp.getInt(KEY_BOOT, -1))
        val step = CallEnd.step(seen, state, boot)
        if (step.next != seen) sp.edit().putBoolean(KEY_OFF_HOOK, step.next.offHook).putInt(KEY_BOOT, step.next.bootCount).apply()
        return step.callEnded
    }

    private companion object {
        const val PREFS = "vigil_call_state"
        const val KEY_OFF_HOOK = "off_hook"
        const val KEY_BOOT = "boot"
    }
}
