package app.vigil.security.identity

import android.content.Context
import app.vigil.security.voice.BackgroundListening
import kotlinx.coroutines.flow.MutableStateFlow

/** A session receipt, never preferences for individual apps or a log of screen contents. */
internal object PrivacyActivity {
    enum class Use(val title: String, val detail: String) {
        CONTACT("Saved sender lookup","Compared an email address with contacts on this phone"),
        AI_BACKUP("AI backup check","Requested a review of redacted message text"),
        HISTORY("Mail history","Checked earlier mail on this phone"),
        AGE("Domain age","Requested a domain registration check from ShieldLark"),
        VOICE("Voice microphone requested","On-device speech recognition"),
        WAKE("Background listening requested","On-device wake listening"),
        SCREEN("Screen check","Read visible content for a safety check"),
        CONTROLS("Privacy controls","Checked visible switch states on this phone"),
        STORE("Google Play lookup","Requested an app listing using its package ID"),
        NOTICE("Privacy notice","Requested a public page for on-device analysis"),
        DISCOVERY("Broker search","Requested public results for details you chose"),
        BROKER("Listing check","Requested a saved public listing URL"),
        HOME("Home Guardian","Looked for advertised services on your saved Wi-Fi"),
        HOME_CATALOG("Device guides","Requested firmware and factory login guides for comparison on this phone"),
        AUTO("Automatic listing check","Requested a monitored public listing URL")
    }
    data class Entry(val use: Use,val time: Long,val site: String)
    val entries = MutableStateFlow<List<Entry>>(emptyList())
    val paused = MutableStateFlow(false)
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("privacy_activity",Context.MODE_PRIVATE)
    fun init(ctx: Context) { paused.value = prefs(ctx).getBoolean("paused",false) }
    fun pause(ctx: Context, value: Boolean) {
        paused.value = value
        prefs(ctx).edit().putBoolean("paused",value).apply()
        if (value) {
            PrivacySwitches.clear()
            BackgroundListening.stop(ctx)
        }
    }
    @Synchronized fun note(use: Use, host: String = "") {
        val site = host.takeIf { it.matches(Regex("[a-zA-Z0-9.-]{1,253}")) }.orEmpty()
        val now = System.currentTimeMillis()
        val latest = entries.value.firstOrNull()
        if (latest?.use == use && latest.site == site && now-latest.time in 0..5000L) return
        entries.value = (listOf(Entry(use,now,site)) + entries.value).take(50)
    }
    @Synchronized fun clear() { entries.value = emptyList() }
}
