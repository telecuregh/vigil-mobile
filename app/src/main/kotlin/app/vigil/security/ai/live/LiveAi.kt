package app.vigil.security.ai.live

import android.content.Context
import android.graphics.Bitmap
import app.vigil.security.ai.LocalLlm
import app.vigil.security.core.CrashReporter
import app.vigil.security.i18n.tr
import java.io.ByteArrayOutputStream

/** Which live screen is open. [about] is what the person is doing there, in words for the model. */
enum class LiveKind(val about: String) {
    CAMERA_IR("looking for hidden cameras by their infrared light, through the phone camera"),
    CAMERA_LENS("looking for hidden cameras by their lens reflection, through the phone camera"),
    SENSOR_VISION("looking around in the dark or at edges and bright spots, through the phone camera"),
    LOOK("pointing the camera at a letter, sign, QR code or bill"),
    TRACKERS("looking for Bluetooth trackers that may be following them"),
    SKIMMER("checking a card reader, fuel pump or cash machine for a skimmer"),
    NETWORK("checking the Wi-Fi and cell network around them"),
    DRONES("listening for drones nearby"),
    CELL("watching the cell connection for fake towers"),
    SPY_APPS("checking the apps on this phone for spyware"),
    DEVICES("listing the devices on their own network"),
    THREATS("watching all of Threat Radar at once"),
}

/**
 * What Vigil's own detectors say right now, in Vigil's words and numbers only. Names that other people chose (a network, a
 * Bluetooth device, an app) never go in: they could hold orders for the model. [risk]: the detectors already raised a warning.
 */
data class LiveScene(val kind: LiveKind, val facts: List<String>, val risk: Boolean = false, val busy: Boolean = false)

enum class Concern { NONE, LOOK, WARN }

/** [byCamera]: the model really looked at a picture. [concern] is never below what the detectors said. */
data class LiveView(val seeing: String, val concern: Concern, val next: String, val byCamera: Boolean, val at: Long)

/** The on-phone AI's running opinion of a live screen. Nothing leaves the phone and no picture is kept. */
object LiveAi {
    /** Long enough on its side to find a small spot, and small enough to be read quickly. */
    private const val SIDE = 768

    /** Smart or Max is on the phone and may run now. */
    fun available(ctx: Context): Boolean = guarded(false) { LocalLlm.canLook(ctx) }
    /** The model can look at pictures on this phone. */
    fun sees(ctx: Context): Boolean = guarded(false) { LocalLlm.canSee(ctx) }

    /** One blocking look. Null when no model could answer; the detectors stand by themselves then. */
    fun look(ctx: Context, scene: LiveScene, frame: Bitmap?): LiveView? {
        if (scene.facts.isEmpty() && frame == null) return null
        fun ask(picture: Boolean) = LocalLlm.LookAsk(LivePrompt.system(scene.kind, picture), LivePrompt.schema(scene.kind, picture), LivePrompt.user(scene, picture))
        val jpeg = frame?.takeIf { sees(ctx) }?.let(::jpeg)
        val look = guarded(null) { LocalLlm.look(ctx, jpeg, if (jpeg != null) ask(true) else null, ask(false)) } ?: return null
        return LiveRules.view(look.text, scene, look.saw, System.currentTimeMillis()) { tr(it) }
    }

    /** The live screen was left: stop writing and free what was loaded only for this. */
    fun leave(ctx: Context) = guarded(Unit) { LocalLlm.leaveLook() }

    /** The frame in memory only, no larger than [SIDE]. The caller keeps its own bitmap. */
    private fun jpeg(frame: Bitmap): ByteArray? = guarded(null) {
        if (frame.isRecycled) return@guarded null
        val scale = SIDE.toFloat() / maxOf(frame.width, frame.height)
        val small = if (scale >= 1f) frame else Bitmap.createScaledBitmap(frame, (frame.width * scale).toInt().coerceAtLeast(1), (frame.height * scale).toInt().coerceAtLeast(1), true)
        try { ByteArrayOutputStream().also { small.compress(Bitmap.CompressFormat.JPEG, 85, it) }.toByteArray().takeIf { it.isNotEmpty() } }
        finally { if (small !== frame) small.recycle() }
    }

    private inline fun <T> guarded(otherwise: T, work: () -> T): T = try { work() } catch (t: Throwable) { CrashReporter.recordCaught("LiveAi", t); otherwise }
}
