package app.vigil.security.identity

/** Declared Android capabilities are hints, never evidence of use or consent. */
internal object AdSignals {
    private val permissions = mapOf(
        "com.google.android.gms.permission.AD_ID" to "Advertising ID",
        "android.permission.ACCESS_ADSERVICES_AD_ID" to "Advertising ID",
        "android.permission.ACCESS_ADSERVICES_TOPICS" to "Ad topics",
        "android.permission.ACCESS_ADSERVICES_CUSTOM_AUDIENCE" to "Ad audiences",
        "android.permission.ACCESS_ADSERVICES_ATTRIBUTION" to "Ad measurement"
    )
    private val google = setOf("com.google.android.youtube", "com.google.android.apps.youtube.music",
        "com.google.android.googlequicksearchbox", "com.android.chrome")
    private val direct = setOf("Personalized ads", "Personalized advertising", "Targeted advertising",
        "Ad personalization", "Interest-based ads", "Allow personalized ads", "Personalised ads",
        "Personalised advertising", "Ad personalisation", "Allow personalised ads")
    fun googleAccount(pkg: String) = pkg in google
    fun signals(pkg: String, requested: Array<String>?): List<String> = buildList {
        if (pkg in google) add("Google ad controls")
        requested.orEmpty().mapNotNull { permissions[it] }.distinct().forEach { add(it) }
    }

    // Only use a positive, unambiguous label. "Do not sell" and "Advertising preferences" have different semantics.
    fun observed(switches: Map<String, Boolean>): Boolean? =
        switches.filterKeys { it in direct }.values.distinct().singleOrNull()
}
