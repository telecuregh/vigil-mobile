package app.vigil.security.agent

import java.text.Normalizer

/** Names that quick settings tiles, settings switches and apps go by on Pixel and Samsung One UI phones, in English and Spanish. */
object ControlLabels {
    val SETTINGS: Map<String, List<String>> = mapOf(
        "wifi" to listOf("wi-fi", "wifi"),
        "bluetooth" to listOf("bluetooth", "use bluetooth", "usar bluetooth"),
        "mobile_data" to listOf("mobile data", "cellular data", "datos móviles"),
        "airplane" to listOf("airplane mode", "airplane", "flight mode", "aeroplane mode", "modo avión", "modo de avión"),
        "location" to listOf("location", "use location", "ubicación", "usar ubicación"),
        "hotspot" to listOf("mobile hotspot", "hotspot", "wi-fi hotspot", "use wi-fi hotspot", "personal hotspot", "punto de acceso", "zona con cobertura inalámbrica", "zona wi-fi"),
        "flashlight" to listOf("flashlight", "torch", "linterna"),
        "dnd" to listOf("do not disturb", "no molestar"),
        "auto_rotate" to listOf("auto-rotate", "auto rotate", "auto-rotate screen", "portrait", "girar automáticamente", "rotación automática", "vertical"),
        "dark_mode" to listOf("dark theme", "dark mode", "use dark theme", "tema oscuro", "modo oscuro"),
        "battery_saver" to listOf("battery saver", "use battery saver", "power saving", "power saving mode", "ahorro de batería", "ahorro de energía", "modo de ahorro de energía"),
    )
    /** Words that make a label a different thing ("Wi-Fi calling" is not Wi-Fi). */
    private val NOT: Map<String, List<String>> = mapOf(
        "wifi" to listOf("hotspot", "calling", "direct", "sharing"),
        "bluetooth" to listOf("tethering", "scanning"),
        "location" to listOf("sharing", "history", "accuracy", "compartir"),
    )
    /** A tile that opens a small window holding the real switch (Pixel's "Internet"). */
    val VIA_TILE: Map<String, List<String>> = mapOf("wifi" to listOf("internet"), "mobile_data" to listOf("internet"))

    fun norm(s: String): String = Normalizer.normalize(s, Normalizer.Form.NFC).lowercase()
        .replace('‑', '-').replace('–', '-').replace(Regex("\\s+"), " ").trim()

    private fun starts(label: String, name: String) = label == name || (label.startsWith(name) && !label[name.length].isLetterOrDigit())

    /** Does this label (tile description such as "Wi-Fi, On", or a row's text) name [setting]? */
    fun names(setting: String, label: String): Boolean {
        val l = norm(label)
        if (l.isEmpty() || l.length > 80) return false
        if (NOT[setting].orEmpty().any { it in l }) return false
        return SETTINGS[setting].orEmpty().any { starts(l, it) }
    }

    fun viaTile(setting: String, label: String) = norm(label).let { l -> VIA_TILE[setting].orEmpty().any { starts(l, it) } }

    private val ON = setOf("on", "enabled", "activado", "activada", "encendido")
    private val OFF = setOf("off", "disabled", "desactivado", "desactivada", "apagado")
    /** A tile's state from its spoken description ("Flashlight, Off, Button"). Null when it does not say. */
    fun spokenState(vararg texts: String?): Boolean? {
        for (t in texts) for (part in norm(t.orEmpty()).split(',', '.').map { it.trim() }) {
            if (part in ON) return true
            if (part in OFF) return false
        }
        return null
    }

    /**
     * The switch belonging to a row named [setting]: the nearest checkable thing within three levels above the name,
     * only when that level holds exactly one, so a neighboring row's switch is never taken.
     */
    fun switchFor(nodes: List<UiNode>, setting: String): UiNode? {
        for (name in nodes.filter { names(setting, it.label) }) {
            if (name.checked != null) return name
            var top = name.parent
            var depth = 0
            while (top >= 0 && depth++ < 3) {
                val inside = nodes.filter { it.checked != null && under(nodes, it, top) }
                if (inside.size == 1) return inside[0]
                if (inside.size > 1) break
                top = nodes[top].parent
            }
        }
        return null
    }

    private fun under(nodes: List<UiNode>, n: UiNode, top: Int): Boolean {
        var i = nodes.indexOf(n); var d = 0
        while (i >= 0 && d++ < 60) { if (i == top) return true; i = nodes[i].parent }
        return false
    }

    /** The app the owner meant, from the launcher's names: (name, package) pairs. Several = ask which. */
    fun matchApp(wanted: String, apps: List<Pair<String, String>>): List<Pair<String, String>> {
        fun plain(s: String) = Normalizer.normalize(norm(s), Normalizer.Form.NFD).replace(Regex("\\p{M}+"), "")
        val w = plain(wanted).removePrefix("the ").removePrefix("my ").removeSuffix(" app").trim()
        if (w.isEmpty()) return emptyList()
        val all = apps.map { it to plain(it.first) }
        fun pick(test: (String) -> Boolean) = all.filter { test(it.second) }.map { it.first }.distinctBy { it.second }
        pick { it == w }.ifEmpty { null }?.let { return it }
        pick { it.replace(" ", "").replace("-", "") == w.replace(" ", "").replace("-", "") }.ifEmpty { null }?.let { return it }
        return pick { Regex("(^| )" + Regex.escape(w) + "($| )").containsMatchIn(it) }
    }

    fun level(percent: Int, min: Int, max: Int): Int = min + Math.round((max - min) * percent.coerceIn(0, 100) / 100f)
}
