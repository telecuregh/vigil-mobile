package app.vigil.security.guardian

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit
import app.vigil.security.VigilApp

/** This feature's own settings file: two switches and what the watch remembers. No numbers, names or messages. */
object GuardianPrefs {
    private val sp: SharedPreferences by lazy { VigilApp.instance.getSharedPreferences("vigil_guardian", Context.MODE_PRIVATE) }

    var bankPause: Boolean get() = sp.getBoolean("bank_pause", true); set(v) = sp.edit { putBoolean("bank_pause", v) }
    /** A separate yes from sharing scam alerts: tell the family when a protection was turned off. Off until the person turns it on. */
    var tellFamily: Boolean get() = sp.getBoolean("tell_family", false); set(v) = sp.edit { putBoolean("tell_family", v) }

    internal var memory: Map<String, Memory>
        get() = WatchEngine.decode(sp.getString("watch", null))
        set(v) = sp.edit { putString("watch", WatchEngine.encode(v)) }
}
