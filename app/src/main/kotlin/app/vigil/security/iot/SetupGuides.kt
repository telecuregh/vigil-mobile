package app.vigil.security.iot

import android.content.Context
import android.util.AtomicFile
import java.io.File
import kotlinx.serialization.json.*

internal enum class LoginSetup { FACTORY, CREATE_ADMIN, OPTIONAL_CAMERA }

internal enum class DeviceBrand(vararg val names: String) {
    BROTHER("Brother", "Brother Industries, Ltd.", "Brother Industries, Ltd"),
    ARCADYAN("Arcadyan", "Arcadyan Technology Corporation", "T-Mobile"),
    AXIS("Axis", "Axis Communications", "Axis Communications AB"),
    GL_INET("GL.iNet", "GL Technologies (Hong Kong) Limited"),
    TAPO("TP-Link", "TP-Link Technologies Co., Ltd.", "TP-Link Systems Inc.", "Tapo");

    companion object {
        fun of(value: String) = entries.singleOrNull { b -> b.names.any { it.equals(value.trim(), true) } }
    }
}

// The network can update model codes under reviewed guides. It cannot supply a URL,
// login, password, prompt, new brand, or claim about a device's current configuration.
internal enum class SetupGuide(val brand: DeviceBrand, val setup: LoginSetup, val url: String) {
    BROTHER_HL(DeviceBrand.BROTHER, LoginSetup.FACTORY, "https://support.brother.com/g/s/id/htmldoc/printer/cv_hll2460dw/asoce/html/GUID-AD0ABBB1-8AAF-4C51-ACF1-1D6DAC9EE8A6_1.html"),
    BROTHER_HL_UK(DeviceBrand.BROTHER, LoginSetup.FACTORY, "https://support.brother.com/g/s/id/htmldoc/printer/cv_hll2460dw/uke/html/GUID-23312A1A-DC61-451E-832C-28406ADEC46D_1.html"),
    BROTHER_MFC(DeviceBrand.BROTHER, LoginSetup.FACTORY, "https://support.brother.com/g/s/id/htmldoc/mfc/cv_dcpl2508dw/asoce/html/GUID-AD0ABBB1-8AAF-4C51-ACF1-1D6DAC9EE8A6_1.html"),
    ARCADYAN_GATEWAY(DeviceBrand.ARCADYAN, LoginSetup.FACTORY, "https://www.t-mobile.com/support/public-files/attachments/t-mobile-arcadyan-kvd21-user-guide-english.pdf#page=12"),
    AXIS_M30(DeviceBrand.AXIS, LoginSetup.CREATE_ADMIN, "https://help.axis.com/download/um_m3085_v_t10179857_2602.pdf#page=6"),
    GL_BERYL(DeviceBrand.GL_INET, LoginSetup.CREATE_ADMIN, "https://docs.gl-inet.com/router/en/4/user_guide/gl-mt3000/"),
    GL_FLINT(DeviceBrand.GL_INET, LoginSetup.CREATE_ADMIN, "https://docs.gl-inet.com/router/en/4/user_guide/gl-mt6000/"),
    TAPO_CAMERA(DeviceBrand.TAPO, LoginSetup.OPTIONAL_CAMERA, "https://www.tp-link.com/us/support/faq/2790/");

    companion object {
        fun fromId(id: String) = entries.firstOrNull { it.name == id }
    }
}

internal class SetupCatalog private constructor(val revision: Int, private val index: Map<Pair<DeviceBrand,String>,SetupGuide>) {
    val size get() = index.size

    fun match(maker: String?, model: String?): SetupGuide? {
        val brand = DeviceBrand.of(maker ?: return null) ?: return null
        val name = model?.trim()?.takeIf { it.length in 2..120 && it.all { ch -> ch in ' '..'~' } } ?: return null
        val prefix = brand.names.firstOrNull { name.startsWith(it + " ", true) }
        val code = if (prefix == null) name else name.drop(prefix.length + 1)
        return index[brand to code.uppercase()]
    }

    fun match(device: DiscoveredDevice) =
        if (device.onNetwork) match(device.maker, device.model) else null

    companion object {
        private val code = Regex("[A-Z0-9][A-Z0-9.-]{1,47}")
        // An incomplete or conflicting update cannot replace the last usable list.
        fun parse(data: JsonObject?): SetupCatalog? {
            if (data == null || data.keys != setOf("revision", "models")) return null
            val revision = (data["revision"] as? JsonPrimitive)?.takeUnless { it.isString }?.intOrNull ?: return null
            val groups = data["models"] as? JsonObject ?: return null
            if (revision < 1 || groups.keys != SetupGuide.entries.map { it.name }.toSet()) return null
            val index = mutableMapOf<Pair<DeviceBrand,String>,SetupGuide>()
            for ((name, list) in groups) {
                val guide = SetupGuide.fromId(name) ?: return null
                if (list !is JsonArray || list.isEmpty() || list.size + index.size > 5000) return null
                for (item in list) {
                    val model = (item as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return null
                    if (!code.matches(model) || index.put(guide.brand to model, guide) != null) return null
                }
            }
            return SetupCatalog(revision, index)
        }
    }
}

internal object SetupGuides {
    private const val MAX_BYTES = 300_000

    // Called only on IO. The cache is the same public model list for every phone.
    @Synchronized fun load(ctx: Context, response: JsonObject? = null): SetupCatalog {
        val bundled = ctx.assets.open("iot/setup-guides.json").bufferedReader().use {
            checkNotNull(SetupCatalog.parse(Json.parseToJsonElement(it.readText()).jsonObject))
        }
        val file = AtomicFile(File(ctx.noBackupFilesDir, "iot_guides.v1"))
        val cached = runCatching {
            file.openRead().bufferedReader().use {
                if (file.baseFile.length() > MAX_BYTES) null
                else SetupCatalog.parse(Json.parseToJsonElement(it.readText()) as? JsonObject)
            }
        }.getOrNull()
        val current = cached?.takeIf { it.revision > bundled.revision } ?: bundled
        val data = response?.get("setupGuides") as? JsonObject ?: return current
        val update = SetupCatalog.parse(data)?.takeIf { it.revision > current.revision } ?: return current
        val bytes = data.toString().toByteArray()
        if (bytes.size > MAX_BYTES) return current
        try {
            val out = file.startWrite()
            try {
                out.write(bytes)
                file.finishWrite(out)
            } catch (e: Exception) {
                file.failWrite(out)
                throw e
            }
        } catch (_: Exception) { /* The current scan can still use the validated update. */ }
        return update
    }
}
