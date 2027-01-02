package app.vigil.security.parental

/** One piece of text on the screen, with the name Android gives its place in the layout. */
data class ScreenText(val text: String, val viewId: String = "", val editable: Boolean = false)

/** The Android page in front, as far as an accessibility service can see it. */
data class ScreenPage(val pkg: String, val activity: String, val title: String?, val texts: List<ScreenText>)

enum class VigilPage(val what: String) {
    SETTINGS("ShieldLark's page in Android settings"),
    DEVICE_ADMIN("the page that turns off ShieldLark's device admin"),
    VPN("the box that disconnects ShieldLark's VPN"),
    UNINSTALL("the box that uninstalls ShieldLark"),
}

/**
 * Recognizes only the Android pages that are about Vigil itself: its accessibility switch, usage access, VPN, device
 * admin, notifications and app info (force stop, uninstall). Every other page, including lists that merely mention
 * Vigil, other apps' pages, search, emergency information and SOS settings, is left alone. When unsure the answer is no.
 *
 * It goes by layout names and by where Vigil's name stands, never by English words, so it works in any language.
 */
object SettingsPageRules {
    private const val VPN_DIALOGS = "com.android.vpndialogs"
    private val SETTINGS = setOf("com.android.settings", "com.samsung.accessibility", "com.miui.securitycenter")
    private val INSTALLERS = setOf("com.android.packageinstaller", "com.google.android.packageinstaller")
    /** Cheap first test, so nothing is read from the screen in any other app. */
    val PACKAGES: Set<String> = SETTINGS + INSTALLERS + VPN_DIALOGS

    fun recognize(page: ScreenPage, names: Set<String>, adminActive: Boolean, vpnRunning: Boolean): VigilPage? {
        fun ScreenText.isVigil() = !editable && text.trim() in names
        fun has(id: String) = page.texts.any { it.viewId.endsWith("/$id") }
        return when (page.pkg) {
            // The "connected" box has a session row and a timer. The box that asks to START a VPN has neither, and must stay open.
            VPN_DIALOGS -> VigilPage.VPN.takeIf { vpnRunning && (has("session") || has("duration")) && page.texts.any { it.isVigil() } }
            // Installing or updating Vigil uses the same app; only its uninstall page counts.
            in INSTALLERS -> VigilPage.UNINSTALL.takeIf { page.activity.contains("Uninstall") && page.texts.any { it.isVigil() } }
            in SETTINGS -> when {
                page.activity.endsWith("DeviceAdminAdd") || has("admin_name") -> {
                    val named = if (has("admin_name")) page.texts.any { it.viewId.endsWith("/admin_name") && it.isVigil() } else page.texts.any { it.isVigil() }
                    // The same page also turns device admin ON; only the turn-off version is ours to stop.
                    VigilPage.DEVICE_ADMIN.takeIf { adminActive && named }
                }
                isAboutVigil(page, names) -> VigilPage.SETTINGS
                else -> null
            }
            else -> null
        }
    }

    private fun isAboutVigil(page: ScreenPage, names: Set<String>): Boolean {
        if (page.title?.trim() in names) return true
        val fixed = page.texts.filter { it.text.isNotBlank() }
        if (fixed.any { it.viewId.endsWith("/entity_header_title") && it.text.trim() in names }) return true
        val first = fixed.firstOrNull() ?: return false
        // Only on a page without a title of its own: under a heading, "Vigil" can also be the first entry of a list.
        if (page.title.isNullOrBlank() && !first.editable && first.text.trim() in names) return true
        // Newer Android draws App info without layout names: the page heading, then the app's name.
        val second = fixed.getOrNull(1) ?: return false
        return page.activity.contains(".spa.") && !first.editable && !second.editable && second.text.trim() in names
    }
}
