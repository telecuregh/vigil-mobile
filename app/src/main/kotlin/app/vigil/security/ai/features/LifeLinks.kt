package app.vigil.security.ai.features

/** Settings, vault, radar and family features. What each one shares is in [Life]. */
internal object LifeLinks {
    val all: List<FeatureLink> = LifeSettings.all + LifeVault.all + LifeRadar.all + LifeFamily.all
}
