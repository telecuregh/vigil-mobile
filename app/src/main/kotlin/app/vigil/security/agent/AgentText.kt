package app.vigil.security.agent
import app.vigil.security.i18n.tr

/** The translator for the fixed words the pure agent code puts on the screen. The app sets it; tests leave it as it is. */
object AgentText {
    @Volatile var tr: (String) -> String = { it }
    fun t(s: String) = tr(s)
}
