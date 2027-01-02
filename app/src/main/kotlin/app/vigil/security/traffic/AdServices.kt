package app.vigil.security.traffic

/** Labels for exact hits on the bundled AdAway list. Never classify by a substring. */
internal object AdServices {
    private val services = mapOf(
        "doubleclick.net" to "DoubleClick",
        "google-analytics.com" to "Google Analytics",
        "googlesyndication.com" to "Google Ads",
        "amazon-adsystem.com" to "Amazon Ads",
        "adjust.com" to "Adjust",
        "appsflyer.com" to "AppsFlyer",
        "applovin.com" to "AppLovin",
        "flurry.com" to "Flurry",
        "mixpanel.com" to "Mixpanel",
        "amplitude.com" to "Amplitude"
    )
    fun name(entry: Destination): String? {
        if (!entry.dns || !entry.tracker) return null
        return services.entries.firstOrNull { entry.host == it.key || entry.host.endsWith("." + it.key) }?.value
    }

    /** Count lookup attempts, including retries. An allowed lookup is not proof of tracking. */
    fun totals(entries: List<Destination>): Pair<Int, Int> {
        val found = entries.filter { it.dns && it.tracker }
        return found.sumOf { it.count } to found.filter { it.blocked }.sumOf { it.count }
    }
}
