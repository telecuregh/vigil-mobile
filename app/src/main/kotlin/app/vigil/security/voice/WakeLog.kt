package app.vigil.security.voice

import android.os.Build
import app.vigil.security.BuildConfig
import kotlinx.coroutines.flow.MutableStateFlow
import java.text.DateFormat
import java.util.Date

/** What "Hey Vigil" can hear at this moment. */
enum class EarState { OFF, HEARS, SILENCED, MUTED }

/**
 * What the wait for "Hey Vigil" did, step by step, so that a phone on which it does not answer can say why. In memory only, and never
 * with words that were said.
 */
object WakeLog {
    private const val MAX = 150
    val lines = MutableStateFlow<List<String>>(emptyList())
    private var last = ""; private var times = 1

    @Synchronized fun note(what: String, now: Long = System.currentTimeMillis()) {
        val at = DateFormat.getTimeInstance(DateFormat.MEDIUM).format(Date(now))
        val old = lines.value
        // The same thing again and again is one line with a count.
        if (what == last && old.isNotEmpty()) { times++; lines.value = old.dropLast(1) + "$at  $what (x$times)" }
        else { last = what; times = 1; lines.value = (old + "$at  $what").takeLast(MAX) }
    }
    @Synchronized fun clear() { lines.value = emptyList(); last = ""; times = 1 }
    fun report() = "ShieldLark ${BuildConfig.VERSION_NAME}, ${Build.MANUFACTURER} ${Build.MODEL}, Android ${Build.VERSION.RELEASE}\n" + lines.value.joinToString("\n")
}
