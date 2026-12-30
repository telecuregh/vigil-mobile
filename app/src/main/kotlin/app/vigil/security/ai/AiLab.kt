package app.vigil.security.ai

import android.os.Build
import app.vigil.security.BuildConfig

/** Explicit developer build on a local x86_64 AVD only. No changes to licenses or subscription state. */
internal object AiLab {
    val enabled: Boolean
        get() = BuildConfig.DEBUG && BuildConfig.AI_LAB &&
            BuildConfig.APPLICATION_ID.endsWith(".debug") && Build.HARDWARE.startsWith("ranchu") &&
            "x86_64" in Build.SUPPORTED_64_BIT_ABIS
}
