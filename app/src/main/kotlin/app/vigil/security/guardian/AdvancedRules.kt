package app.vigil.security.guardian

data class Affected(val name: String, val instead: String)

/** What Android's Advanced Protection takes away from Vigil, and what still covers the person. */
object AdvancedRules {
    /** Android 17: accessibility access is removed from apps that are not accessibility tools. Vigil is not one and must not claim to be. */
    const val ACCESSIBILITY_REMOVED_SDK = 37

    fun blocksAccessibility(on: Boolean?, sdk: Int) = on == true && sdk >= ACCESSIBILITY_REMOVED_SDK

    /** @param screenAccess the real state of Vigil's accessibility access. What still works is never listed as stopped. */
    fun affected(on: Boolean?, sdk: Int, screenAccess: Boolean, fromStore: Boolean): List<Affected> = buildList {
        if (on != true) return@buildList
        if (blocksAccessibility(on, sdk) && !screenAccess) {
            add(Affected("Overlay Guard", "Leave your bank app if anything unexpected covers it."))
            add(Affected("Bank pause", "Hang up before you open your bank app."))
            add(Affected("On-screen link scanning", "Share a link to ShieldLark, or open it with ShieldLark, to check it."))
            add(Affected("Open email check", "Share an email to ShieldLark to check it. New-email notifications are still checked if notification access is on."))
            add(Affected("App lock", "Use the lock inside your bank app, or your phone's private space."))
            add(Affected("Screen time limits", "Use Google Family Link for limits on a child's phone."))
            add(Affected("Remote help control", "Your helper can still see the screen, but can't tap for you."))
        }
        if (!fromStore) add(Affected("ShieldLark's own updates", "Android blocks apps from outside an app store. Turn Advanced Protection off for a moment to update, or install ShieldLark from a store."))
    }

    const val STILL_WORKS = "Call screening, text screening, notification checks, the link checker, Cell Guard and Tracker Watch do not depend on this and keep working."
}
