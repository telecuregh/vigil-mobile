package app.vigil.security.ai.features

import android.content.Context

/** What came of a request to a feature. Only [Done] may be told as done. */
sealed interface Outcome {
    val text: String
    data class Done(override val text: String) : Outcome
    /** Android or Vigil needs the person on a screen first: a permission, a lock, a choice. */
    data class NeedsYou(override val text: String, val route: String) : Outcome
    data class Cannot(override val text: String, val route: String? = null) : Outcome
}

/** One line about a feature as it is now. [outside]: holds names or words from other apps or people, so no model may read it. */
data class Fact(val text: String, val outside: Boolean = false)

/**
 * A switch inside a feature. [names]: how a person says it, in small letters and without "the" or "my". [turnOn] does what the
 * feature's own screen does, permissions and services included. [turnOff] is null for anything that protects the person: that
 * takes their own tap on the screen, where the protection gate asks who is behind it.
 */
class FeatureSwitch(
    val key: String, val label: String, val names: List<String>,
    val on: (Context) -> Boolean,
    val turnOn: (Context) -> Outcome,
    val turnOff: ((Context) -> Outcome)? = null,
)

/** A check or job a feature can do now without changing or sending anything. Runs off the main thread. */
class FeatureAction(val key: String, val label: String, val names: List<String>, val run: suspend (Context) -> Outcome)

/** One Vigil feature, connected to the assistant. [route] is its screen in ui/MainActivity and its entry in FeatureGuide. */
class FeatureLink(
    val route: String,
    /** Extra ways to say the feature's name, besides those in FeatureGuide. */
    val names: List<String> = emptyList(),
    val facts: (Context) -> List<Fact> = { emptyList() },
    val switches: List<FeatureSwitch> = emptyList(),
    val actions: List<FeatureAction> = emptyList(),
)

object FeatureLinks {
    val all: List<FeatureLink> by lazy { ShieldLinks.all + LifeLinks.all }
    fun of(route: String) = all.firstOrNull { it.route == route }
}
