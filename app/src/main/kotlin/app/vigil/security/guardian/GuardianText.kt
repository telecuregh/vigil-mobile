package app.vigil.security.guardian

/** Every sentence the protection watch shows, kept apart so tests can read them. */
object GuardianText {
    fun list(names: List<String>): String = when (names.size) {
        0 -> ""
        1 -> names[0]
        2 -> "${names[0]} and ${names[1]}"
        else -> names.dropLast(1).joinToString(", ") + " and " + names.last()
    }

    fun title(stops: List<Stop>): String {
        val resume = stops.isNotEmpty() && stops.all { it.why == Why.NOT_RUNNING }
        return when {
            resume && stops.size <= 2 -> "Tap to resume ${list(stops.map { it.protection.label })}"
            resume -> "Tap to resume ${stops.size} protections"
            stops.size == 1 -> if (stops[0].protection == Protection.ALERTS) "ShieldLark's alerts are blocked" else "${stops[0].protection.label} has stopped"
            else -> "${stops.size} protections have stopped"
        }
    }

    fun text(stops: List<Stop>): String = when {
        stops.isEmpty() -> ""
        stops.all { it.why == Why.NOT_RUNNING } ->
            "Android stopped ${if (stops.size == 1) "it" else "them"}, for example after a restart, and needs you to open ShieldLark to start ${if (stops.size == 1) "it" else "them"} again."
        stops.size == 1 -> detail(stops[0]) + if (stops[0].why == Why.ADVANCED_PROTECTION) " Tap to see what changes." else " Tap to fix it."
        else -> list(stops.map { it.protection.label }) + ". Tap to see why and fix them."
    }

    /** Why it stopped and what that means, for one protection. */
    fun detail(s: Stop): String = when (s.why) {
        Why.ADVANCED_PROTECTION -> "Android's Advanced Protection does not let apps like ShieldLark read the screen, so ${effect(s.protection)}."
        Why.OTHER_VPN -> "Another VPN app took over, so ${effect(s.protection)}."
        Why.NOT_RUNNING -> "Android stopped it, so ${effect(s.protection)}."
        Why.FAILED -> "Android did not let it start, so ${effect(s.protection)}."
        Why.DISCONNECTED -> "Android disconnected it: another VPN app was allowed, or someone tapped Disconnect. Now ${effect(s.protection)}."
        Why.PRIVATE_DNS -> "Android's Private DNS setting sends lookups around it, so ${effect(s.protection)}."
        Why.PAUSED -> "Lookups did not get through it, so it stepped aside and ${effect(s.protection)}. It keeps trying by itself."
        Why.LOCKDOWN -> "Android's setting \"Block connections without VPN\" is cutting off your internet. It does not work with Network Guard."
        else -> when (s.protection) {
            Protection.CALLS -> "ShieldLark is no longer your call screening app, so ${effect(s.protection)}."
            Protection.TEXTS -> "ShieldLark lost the SMS permission, so ${effect(s.protection)}."
            Protection.CHATS -> "Notification access is off, so ${effect(s.protection)}."
            Protection.SCREEN -> "ShieldLark is off in Android's Accessibility settings, so ${effect(s.protection)}."
            Protection.ALERTS -> "Notifications from ShieldLark are off, so ${effect(s.protection)}."
            Protection.DOWNLOADS -> "ShieldLark lost access to your files, so ${effect(s.protection)}."
            else -> "A permission it needs is off, so ${effect(s.protection)}."
        }
    }

    private fun effect(p: Protection): String = when (p) {
        Protection.CALLS -> "calls are not being checked"
        Protection.TEXTS -> "texts are not being checked"
        Protection.CHATS -> "chat and email messages are not being checked"
        Protection.SCREEN -> "fake screens over your bank apps, links on screen and app locks are not being handled"
        Protection.ALERTS -> "you will not see any warnings"
        Protection.NETWORK -> "dangerous sites are not being blocked"
        Protection.CELL -> "fake cell towers are not being watched for"
        Protection.TRACKERS -> "ShieldLark can't tell you if a tracker follows you"
        Protection.DRIVES -> "crashes are not being detected"
        Protection.DOWNLOADS -> "new downloads are not being checked"
    }

    fun fixLabel(s: Stop): String = when (s.why) {
        Why.NOT_RUNNING, Why.FAILED, Why.OTHER_VPN, Why.DISCONNECTED -> "Resume"
        Why.PAUSED -> "Try again now"
        Why.PRIVATE_DNS, Why.LOCKDOWN -> "See what to change"
        else -> "Turn back on"
    }

    // ---- family ----
    const val FAMILY_KIND = "PROTECTION"
    const val FAMILY_TITLE = "Protection was turned off"
    fun familyStopped(stops: List<Stop>): String =
        "${list(stops.map { it.protection.label })} stopped working on their phone. Call them to check it was their choice."
    fun familySwitched(item: GateItem, duringCall: Boolean): String =
        "${item.label} was turned off in ShieldLark${if (duringCall) " during a call" else ""}. Call them to check it was their choice."
}
