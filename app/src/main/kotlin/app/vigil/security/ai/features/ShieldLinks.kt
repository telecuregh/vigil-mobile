package app.vigil.security.ai.features

/** The scam, phone and network features. Family, vault, radar, money and settings are in [LifeLinks]. */
internal object ShieldLinks {
    val all: List<FeatureLink> = ShieldMessages.all + ShieldPhone.all + ShieldWatch.all
}
