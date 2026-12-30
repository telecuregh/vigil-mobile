package app.vigil.security.agent

import android.content.Context
import app.vigil.security.overlay.VigilAccessibilityService

/** Puts screen control ([ControlDriver]) and the approval card behind [AgentHub] while the accessibility service is up. */
internal object ControlWiring {
    private var service: VigilAccessibilityService? = null

    /** False when the owner has not switched phone control on. Call before every task: the service can come and go. */
    @Synchronized fun connect(ctx: Context): Boolean {
        val app = ctx.applicationContext
        if (AgentHub.driver == null) {
            val driver = ControlDriver(app)
            AgentHub.driver = driver
            AgentHub.gate = object : TaskGate {
                override fun startTask(words: String) = driver.startTask(words)
                override fun endTask(summary: String) = driver.endTask(summary)
                override val running get() = ControlDriver.running.value
                override val endedBecause get() = driver.endedBecause
            }
        }
        val now = VigilAccessibilityService.current()
        if (now !== service) {
            service = now
            AgentHub.surface = now?.let { OverlaySurface(it) }
        }
        return ControlStore.enabled(app)
    }
}
