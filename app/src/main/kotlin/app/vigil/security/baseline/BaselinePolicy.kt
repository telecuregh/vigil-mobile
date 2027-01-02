package app.vigil.security.baseline

import app.vigil.security.core.Severity

/** A rated change: how serious, and which rule said so. */
data class Rating(val severity: Severity, val why: String)

/**
 * The severity policy. One place, so it can be read and tested as a table.
 *
 * | Change                                                                 | Severity | Rule (why)                    |
 * |------------------------------------------------------------------------|----------|-------------------------------|
 * | Anything added or set on a locked list that is not on the list         | HIGH     | locked                        |
 * | Accessibility service turned on (not built in, not a known assistant)  | HIGH     | accessibility.new             |
 * | Accessibility service of a remote-control app turned on                | HIGH     | accessibility.remote_tool     |
 * | Accessibility service of a built-in app / known store-installed helper | LOW      | accessibility.system / .known |
 * | New device admin app (built in: LOW)                                   | HIGH     | device_admin.new              |
 * | New notification reader: from outside a store HIGH, from a store MEDIUM| HIGH/MED | notification_listener.*       |
 * | Default texting or phone app changed (to a built-in app: LOW)          | HIGH     | default_sms.changed ...       |
 * | Trusted certificate added by a person or an app                        | HIGH     | ca_certs.new                  |
 * | App replaced by a copy signed by someone else                          | HIGH     | apps.signer                   |
 * | Hidden app from outside a store that asks for spying powers            | HIGH     | apps.hidden_sideload          |
 * | App installed from outside an app store                                | MEDIUM   | apps.sideload                 |
 * | Remote-control app installed (any source)                              | MEDIUM   | apps.remote_tool              |
 * | App gained the power to install other apps                             | MEDIUM   | install_sources.new           |
 * | App from outside a store can now show over other apps (store app: LOW) | MEDIUM   | overlay.sideload / .store     |
 * | New app approved to run a VPN / always-on VPN changed or locked down   | MEDIUM   | vpn.*                         |
 * | Private DNS pointed at a named server                                  | MEDIUM   | private_dns.host              |
 * | USB or wireless debugging turned on (developer options alone: LOW)     | MEDIUM   | usb_debug.*                   |
 * | Store install, store update, built-in app change, anything removed/off | INFO     | apps.store, removed ...       |
 * | A flagged change was undone: the value is back to what it was          | INFO     | reverted                      |
 * | "Block connections without VPN" turned on for Vigil's own VPN          | INFO     | vpn.lockdown_own              |
 *
 * LOW and INFO are written to "Recent changes" only. MEDIUM and above also become a security event. HIGH and above
 * also notify. While a facet is still learning, only HIGH is kept; the rest is taken in as normal.
 *
 * The lists below can only make Vigil quieter for apps that are part of the system image or came from a known store,
 * or louder for remote-control tools. A package name alone never lowers a rating, because anyone can give a file
 * installed from outside a store any unused name.
 */
object Policy {
    /** App facets learn this long and this many checks before every change is reported. */
    const val LEARN_MIN_MS = 24L * 3600_000
    const val LEARN_MIN_OBSERVATIONS = 3

    /** This many lower-rated changes in one facet at once are one entry, not many (a restore, bulk updates). */
    const val BURST_MIN = 5
    /** A grouped entry keeps collecting what arrives this soon after its last addition. */
    const val BURST_WINDOW_MS = 10L * 60_000

    /** A read that returns nothing when more than this many items were known is a failed read, not a mass removal. */
    const val EMPTY_GUARD = 10

    /** A serious change found this soon after a phone call ended says so, whatever started the check. */
    const val AFTER_CALL_WINDOW_MS = 30L * 60_000

    /** Installers that are app stores, with the name people know them by. */
    val KNOWN_STORES: Map<String, String> = linkedMapOf(
        "com.android.vending" to "Google Play",
        "com.sec.android.app.samsungapps" to "Galaxy Store",
        "com.amazon.venezia" to "Amazon Appstore",
        "com.huawei.appmarket" to "Huawei AppGallery",
        "com.xiaomi.market" to "Xiaomi GetApps",
        "com.xiaomi.mipicks" to "Xiaomi GetApps",
        "com.oppo.market" to "OPPO App Market",
        "com.heytap.market" to "OPPO App Market",
        "com.bbk.appstore" to "vivo App Store",
        "com.vivo.appstore" to "vivo App Store",
        "org.fdroid.fdroid" to "F-Droid",
        "org.fdroid.basic" to "F-Droid",
    )

    /**
     * Apps whose accessibility service is expected: screen readers and other assistive tools, and the main password
     * managers (they fill in logins through accessibility). Only believed when the app came from a store or is built in.
     */
    val KNOWN_ACCESSIBILITY: Set<String> = setOf(
        "com.google.android.marvin.talkback",
        "com.google.android.apps.accessibility.voiceaccess",
        "com.google.android.accessibility.switchaccess",
        "com.google.android.accessibility.soundamplifier",
        "com.google.audio.hearing.visualization.accessibility.scribe",
        "com.google.android.apps.accessibility.maui.actionblocks",
        "com.samsung.accessibility",
        "com.samsung.android.accessibility.talkback",
        "com.x8bit.bitwarden",
        "com.lastpass.lpandroid",
        "com.dashlane",
        "com.onepassword.android",
        "com.agilebits.onepassword",
        "com.callpod.android_apps.keeper",
        "proton.android.pass",
    )

    /** Tools that let another person see and control this phone. Scam callers ask victims to install them. */
    private val REMOTE_TOOLS: Set<String> = setOf(
        "com.carriez.flutter_hbb",
        "com.sand.airdroid",
        "com.sand.airsos",
        "com.logmein.rescuemobile",
        "com.zoho.assist.agent",
        "com.islonline.isllight.mobile.android",
        "com.splashtop.sos",
    )
    private val REMOTE_TOOL_FAMILIES: List<String> = listOf("com.teamviewer.", "com.anydesk.")

    /** Sensitive powers an app asks for or declares, in the words shown to the person. */
    val RISKY_LABELS: Map<String, String> = linkedMapOf(
        "accessibility" to "an accessibility service",
        "admin" to "device admin",
        "notifications" to "reading notifications",
        "sms" to "text messages",
        "vpn" to "running a VPN",
        "overlay" to "showing over other apps",
        "install" to "installing other apps",
        "phone" to "calls and call history",
        "contacts" to "contacts",
        "location" to "location",
        "mic" to "the microphone",
        "camera" to "the camera",
    )

    /** The powers spy apps are built on. */
    private val SPYING = setOf("accessibility", "admin", "notifications", "sms")

    private val APP_TRACKED = listOf(Attr.VERSION, Attr.SIGNER, Attr.INSTALLER, Attr.RISKY, Attr.HIDDEN)
    private val VALUE_TRACKED = listOf(Attr.VALUE)

    /** The attributes whose change counts as "changed". Labels and dates never do (a language switch is not drift). */
    fun tracked(facet: Facet): List<String> = if (facet == Facet.APPS) APP_TRACKED else VALUE_TRACKED

    fun fromStore(item: Item): Boolean = item.attr(Attr.INSTALLER) in KNOWN_STORES
    fun isRemoteTool(pkg: String): Boolean = pkg in REMOTE_TOOLS || REMOTE_TOOL_FAMILIES.any { pkg.startsWith(it) }
    fun risky(item: Item): Set<String> = item.attr(Attr.RISKY).split(',').filter { it.isNotBlank() }.toSet()

    /**
     * Rates one change. [lock] is the allowed identities when the facet is locked, else null. Returns null when the
     * change is not drift at all (a setting now pointing at Vigil itself).
     */
    fun rate(facet: Facet, change: Change, old: Item?, new: Item?, changed: List<String>, lock: Set<String>?, own: String): Rating? {
        if (change == Change.REMOVED) return Rating(Severity.INFO, "removed")
        val item = new ?: return null
        val value = item.attr(Attr.VALUE)
        if (own.isNotEmpty() && (item.pkg == own || value == own)) return null
        // Turning debugging off only ever makes the phone safer, locked or not.
        if (facet == Facet.USB_DEBUG && value == "off") return Rating(Severity.INFO, "usb_debug.off")
        // The kill switch for Vigil's own VPN is what Vigil's VPN screen tells people to turn on. Like everything
        // else that is Vigil's own, it is not a finding, locked list or not. It is kept as a history note.
        if (facet == Facet.VPN && item.key == VPN_LOCKDOWN && value == "on" && item.attr(Attr.OWN) == "1")
            return Rating(Severity.INFO, WHY_LOCKDOWN_OWN)
        if (lock != null && item.identity !in lock) return Rating(Severity.HIGH, "locked")
        return when (facet) {
            Facet.APPS -> if (change == Change.ADDED) rateNewApp(item) else rateChangedApp(old ?: item, item, changed)
            Facet.ACCESSIBILITY -> when {
                isRemoteTool(item.pkg) -> Rating(Severity.HIGH, "accessibility.remote_tool")
                item.isSystem -> Rating(Severity.LOW, "accessibility.system")
                item.pkg in KNOWN_ACCESSIBILITY && fromStore(item) -> Rating(Severity.LOW, "accessibility.known")
                else -> Rating(Severity.HIGH, "accessibility.new")
            }
            Facet.DEVICE_ADMIN ->
                if (item.isSystem) Rating(Severity.LOW, "device_admin.system") else Rating(Severity.HIGH, "device_admin.new")
            Facet.NOTIFICATION_LISTENER -> when {
                item.isSystem -> Rating(Severity.LOW, "notification_listener.system")
                isRemoteTool(item.pkg) -> Rating(Severity.HIGH, "notification_listener.remote_tool")
                fromStore(item) -> Rating(Severity.MEDIUM, "notification_listener.store")
                else -> Rating(Severity.HIGH, "notification_listener.sideload")
            }
            Facet.DEFAULT_SMS, Facet.DEFAULT_DIALER -> when {
                value.isEmpty() -> Rating(Severity.LOW, "${facet.key}.cleared")
                item.isSystem -> Rating(Severity.LOW, "${facet.key}.system")
                else -> Rating(Severity.HIGH, "${facet.key}.changed")
            }
            Facet.VPN -> when {
                item.key == VPN_LOCKDOWN ->
                    if (value == "on") Rating(Severity.MEDIUM, "vpn.lockdown_on") else Rating(Severity.INFO, "vpn.lockdown_off")
                item.key == VPN_ALWAYS_ON -> when {
                    value.isEmpty() -> Rating(Severity.LOW, "vpn.always_on_off")
                    item.isSystem -> Rating(Severity.LOW, "vpn.always_on_system")
                    else -> Rating(Severity.MEDIUM, "vpn.always_on")
                }
                item.isSystem -> Rating(Severity.LOW, "vpn.system")
                else -> Rating(Severity.MEDIUM, "vpn.new_app")
            }
            Facet.PRIVATE_DNS -> when {
                value.startsWith(DNS_HOST) -> Rating(Severity.MEDIUM, "private_dns.host")
                old?.attr(Attr.VALUE)?.startsWith(DNS_HOST) == true -> Rating(Severity.LOW, "private_dns.host_removed")
                else -> Rating(Severity.INFO, "private_dns.mode")
            }
            Facet.CA_CERTS -> Rating(Severity.HIGH, "ca_certs.new")
            Facet.INSTALL_SOURCES -> Rating(Severity.MEDIUM, "install_sources.new")
            Facet.OVERLAY -> when {
                item.isSystem -> Rating(Severity.INFO, "overlay.system")
                fromStore(item) -> Rating(Severity.LOW, "overlay.store")
                else -> Rating(Severity.MEDIUM, "overlay.sideload")
            }
            Facet.USB_DEBUG -> when (item.key) {
                USB -> Rating(Severity.MEDIUM, "usb_debug.on")
                USB_WIRELESS -> Rating(Severity.MEDIUM, "usb_debug.wireless_on")
                else -> Rating(Severity.LOW, "usb_debug.developer_on")
            }
        }
    }

    private fun rateNewApp(item: Item): Rating = when {
        item.isSystem -> Rating(Severity.INFO, "apps.system")
        isRemoteTool(item.pkg) -> Rating(Severity.MEDIUM, "apps.remote_tool")
        fromStore(item) -> Rating(Severity.INFO, "apps.store")
        // Three separate facts together: not from a store, no icon, and asks for a power spy apps are built on.
        item.attr(Attr.HIDDEN) == "1" && risky(item).any { it in SPYING } -> Rating(Severity.HIGH, "apps.hidden_sideload")
        else -> Rating(Severity.MEDIUM, "apps.sideload")
    }

    private fun rateChangedApp(old: Item, new: Item, changed: List<String>): Rating {
        val found = ArrayList<Rating>()
        if (Attr.SIGNER in changed) {
            val before = old.attr(Attr.SIGNER); val after = new.attr(Attr.SIGNER)
            val lineage = new.attr(Attr.LINEAGE).split(',').filter { it.isNotBlank() }
            // Android only accepts a new certificate when the app proves the old one handed over (key rotation).
            // Without that proof the app was removed and something else was installed under its name.
            found += when {
                before.isEmpty() || after.isEmpty() -> Rating(Severity.INFO, "apps.updated")
                before in lineage -> Rating(Severity.INFO, "apps.signer_rotated")
                else -> Rating(Severity.HIGH, "apps.signer")
            }
        }
        val outside = !new.isSystem && !fromStore(new)
        if (Attr.HIDDEN in changed && new.attr(Attr.HIDDEN) == "1" && !new.isSystem)
            found += if (outside) Rating(Severity.MEDIUM, "apps.hid_icon_sideload") else Rating(Severity.LOW, "apps.hid_icon")
        if (Attr.RISKY in changed) {
            val gained = risky(new) - risky(old)
            if (gained.isNotEmpty())
                found += if (outside && gained.any { it in SPYING }) Rating(Severity.MEDIUM, "apps.new_powers_sideload") else Rating(Severity.LOW, "apps.new_powers")
        }
        if (Attr.INSTALLER in changed && fromStore(old) && outside) found += Rating(Severity.LOW, "apps.installer")
        // The most serious finding names the entry; the first one wins a tie (the order above is most to least telling).
        return found.maxByOrNull { it.severity } ?: Rating(Severity.INFO, "apps.updated")
    }

    /** Rule name of a change that only put a value back to what it was before a flagged change (set by the engine). */
    const val WHY_REVERTED = "reverted"
    const val WHY_LOCKDOWN_OWN = "vpn.lockdown_own"

    // Keys of the single-value items the collector reports.
    const val VPN_ALWAYS_ON = "always_on"
    const val VPN_LOCKDOWN = "lockdown"
    const val VPN_APP_PREFIX = "app:"
    const val DNS_KEY = "private_dns"
    const val DNS_HOST = "host:"
    const val USB = "usb"
    const val USB_WIRELESS = "wireless"
    const val USB_DEVELOPER = "developer_options"
    const val DEFAULT_KEY = "default"
}

/** The words shown to the person for every rule. Pure, so the wording is covered by tests too. */
object Texts {
    fun defaultTime(ts: Long): String =
        java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.MEDIUM, java.text.DateFormat.SHORT).format(java.util.Date(ts))

    fun facetTitle(f: Facet): String = when (f) {
        Facet.APPS -> "Apps"
        Facet.ACCESSIBILITY -> "Accessibility services"
        Facet.DEVICE_ADMIN -> "Device admin apps"
        Facet.NOTIFICATION_LISTENER -> "Apps that read notifications"
        Facet.DEFAULT_SMS -> "Default texting app"
        Facet.DEFAULT_DIALER -> "Default phone app"
        Facet.VPN -> "VPN"
        Facet.PRIVATE_DNS -> "Private DNS"
        Facet.CA_CERTS -> "Trusted certificates you added"
        Facet.INSTALL_SOURCES -> "Apps that can install other apps"
        Facet.OVERLAY -> "Apps that can show over other apps"
        Facet.USB_DEBUG -> "USB debugging"
    }

    /** What the facet is for, one line, for the "what is normal" card. */
    fun facetAbout(f: Facet): String = when (f) {
        Facet.APPS -> "Every app on this phone, where it came from and who signed it."
        Facet.ACCESSIBILITY -> "Services that can read your screen and tap for you."
        Facet.DEVICE_ADMIN -> "Apps that can lock or erase the phone."
        Facet.NOTIFICATION_LISTENER -> "Apps that see every notification, including login codes."
        Facet.DEFAULT_SMS -> "The app that receives your text messages."
        Facet.DEFAULT_DIALER -> "The app that handles your calls."
        Facet.VPN -> "Apps allowed to carry all your internet traffic."
        Facet.PRIVATE_DNS -> "The server that looks up website names for you."
        Facet.CA_CERTS -> "Certificates that let their owner read secure traffic."
        Facet.INSTALL_SOURCES -> "Apps allowed to install apps from outside a store."
        Facet.OVERLAY -> "Apps allowed to put windows on top of other apps."
        Facet.USB_DEBUG -> "Whether a computer can control this phone over a cable or Wi-Fi."
    }

    /** "3 apps", "1 accessibility service". */
    fun countNoun(f: Facet, n: Int): String {
        val (one, many) = when (f) {
            Facet.APPS, Facet.INSTALL_SOURCES, Facet.OVERLAY, Facet.DEVICE_ADMIN, Facet.NOTIFICATION_LISTENER -> "app" to "apps"
            Facet.ACCESSIBILITY -> "service" to "services"
            Facet.CA_CERTS -> "certificate" to "certificates"
            else -> "setting" to "settings"
        }
        return "$n ${if (n == 1) one else many}"
    }

    private fun source(item: Item): String {
        val installer = item.attr(Attr.INSTALLER)
        return when {
            item.isSystem -> "It came with the phone."
            installer in Policy.KNOWN_STORES -> "It was installed from ${Policy.KNOWN_STORES[installer]}."
            installer.isNotEmpty() -> "It was installed by ${item.attr(Attr.INSTALLER_LABEL).ifEmpty { installer }}, not by an app store."
            else -> "It was installed from a file, not from an app store."
        }
    }

    private fun asksFor(item: Item): String {
        val powers = Policy.risky(item).mapNotNull { Policy.RISKY_LABELS[it] }
        return if (powers.isEmpty()) "" else "It asks for: ${powers.joinToString(", ")}."
    }

    private fun valueName(item: Item?): String = item?.attr(Attr.VALUE_LABEL)?.ifEmpty { item.attr(Attr.VALUE) } ?: ""

    private const val CALLER = "If someone on a call or in a chat told you to do this, stop: this is how remote-access scams work."

    /** Title, what changed, what that power allows, what to do. */
    private class Words(val title: String, val what: String, val power: String, val action: String)

    private fun words(facet: Facet, change: Change, why: String, old: Item?, item: Item, changed: List<String>): Words {
        val name = item.label
        if (change == Change.REMOVED) return removed(facet, item)
        if (why == Policy.WHY_REVERTED) return wentBack(facet, item)
        if (why == "locked") {
            val base = words(facet, change, unlockedRule(facet, item), old, item, changed)
            return Words(base.title, base.what + " This is not on the list you locked.", base.power, base.action)
        }
        return when (facet) {
            Facet.APPS -> appWords(change, why, old, item, changed)
            Facet.ACCESSIBILITY -> Words(
                "New accessibility service turned on: $name",
                when (why) {
                    "accessibility.remote_tool" -> "$name is a remote-control app, and its accessibility service is now on. ${source(item)}"
                    "accessibility.system" -> "An accessibility service that came with the phone was turned on."
                    "accessibility.known" -> "$name turned on its accessibility service. ${source(item)}"
                    else -> "$name can now use accessibility. ${source(item)}"
                },
                "An accessibility service can read everything on your screen, including passwords and codes, and can tap and type for you.",
                "If you did not turn this on, turn it off in Settings > Accessibility, then uninstall the app. $CALLER",
            )
            Facet.DEVICE_ADMIN -> Words(
                "New device admin app: $name",
                "$name was made a device admin app. ${source(item)}",
                "A device admin app can lock or erase your phone and can block its own removal.",
                "If you did not set this up (for work or to find a lost phone), remove it in Settings > Security > Device admin apps, then uninstall the app.",
            )
            Facet.NOTIFICATION_LISTENER -> Words(
                "New app can read your notifications: $name",
                "$name was given notification access. ${source(item)}",
                "It can read every notification, including message previews and login codes.",
                "If you did not allow this (for a watch, a car or a launcher), turn it off in Settings > Notifications > Notification access.",
            )
            Facet.DEFAULT_SMS -> if (why.endsWith(".cleared")) Words(
                "Default texting app was cleared",
                "This phone no longer has a default texting app. It was ${valueName(old).ifEmpty { "not set" }} before.",
                "The default texting app receives all your text messages.",
                "Pick the texting app you trust in Settings > Apps > Default apps.",
            ) else Words(
                "Default texting app changed to ${valueName(item)}",
                "Text messages now go to ${valueName(item)}${valueName(old).let { if (it.isEmpty()) "" else " instead of $it" }}. ${source(item)}",
                "The default texting app receives all your text messages, including bank and login codes, and can send texts.",
                "If you did not choose this, switch back in Settings > Apps > Default apps, then uninstall the app. $CALLER",
            )
            Facet.DEFAULT_DIALER -> if (why.endsWith(".cleared")) Words(
                "Default phone app was cleared",
                "This phone no longer has a default phone app. It was ${valueName(old).ifEmpty { "not set" }} before.",
                "The default phone app handles your calls.",
                "Pick the phone app you trust in Settings > Apps > Default apps.",
            ) else Words(
                "Default phone app changed to ${valueName(item)}",
                "Calls are now handled by ${valueName(item)}${valueName(old).let { if (it.isEmpty()) "" else " instead of $it" }}. ${source(item)}",
                "The default phone app handles your calls. It can see who you call and who calls you, and can place or redirect calls.",
                "If you did not choose this, switch back in Settings > Apps > Default apps, then uninstall the app.",
            )
            Facet.VPN -> when (item.key) {
                Policy.VPN_LOCKDOWN -> if (why == Policy.WHY_LOCKDOWN_OWN) Words(
                    "\"Block connections without VPN\" was turned on for ShieldLark's VPN",
                    "Android now blocks all traffic that does not go through the always-on VPN, and ShieldLark's own VPN is the one in use.",
                    "This is the kill switch ShieldLark's VPN screen recommends: nothing leaves the phone outside the VPN.",
                    "Nothing to do. If you did not set this up yourself, check Settings > Network & internet > VPN.",
                ) else if (item.attr(Attr.VALUE) == "on") Words(
                    "\"Block connections without VPN\" was turned on",
                    "An always-on VPN is now set to block all traffic that does not go through it.",
                    "With this on, everything this phone sends goes through one VPN app, which can see which sites and services you use.",
                    "If you did not set this up, check Settings > Network & internet > VPN and remove any VPN you do not know.",
                ) else Words(
                    "\"Block connections without VPN\" was turned off",
                    "Traffic is no longer blocked when the always-on VPN is not connected.",
                    "Without it, apps can reach the internet outside the VPN.",
                    "If you rely on a VPN, turn this back on in Settings > Network & internet > VPN.",
                )
                Policy.VPN_ALWAYS_ON -> if (item.attr(Attr.VALUE).isEmpty()) Words(
                    "Always-on VPN was turned off",
                    "No VPN is set to stay on all the time any more. It was ${valueName(old).ifEmpty { "not set" }} before.",
                    "Without it, your traffic is no longer sent through that VPN automatically.",
                    "If you rely on a VPN, set it again in Settings > Network & internet > VPN.",
                ) else Words(
                    "Always-on VPN changed to ${valueName(item)}",
                    "${valueName(item)} is now set to carry your traffic all the time.",
                    "An always-on VPN app sees which sites and services this phone connects to, all the time.",
                    "If you did not set this up, turn it off in Settings > Network & internet > VPN and uninstall the app.",
                )
                else -> Words(
                    "New app can run a VPN: $name",
                    "$name was approved to set up a VPN connection. ${source(item)}",
                    "A VPN app can route all your internet traffic through itself and see which sites and services you use.",
                    "If you did not approve this, open Settings > Network & internet > VPN, forget this VPN, and uninstall the app.",
                )
            }
            Facet.PRIVATE_DNS -> {
                val v = item.attr(Attr.VALUE)
                val was = old?.attr(Attr.VALUE).orEmpty()
                when {
                    v.startsWith(Policy.DNS_HOST) -> Words(
                        "Private DNS changed to ${v.removePrefix(Policy.DNS_HOST)}",
                        "Website names are now looked up by ${v.removePrefix(Policy.DNS_HOST)}${if (was.isEmpty()) "" else " (it was ${dnsName(was)} before)"}.",
                        "Whoever runs that server can see which sites you visit and could send you to fake ones.",
                        "If you did not set this (some ad blockers do), change it in Settings > Network & internet > Private DNS.",
                    )
                    else -> Words(
                        "Private DNS was set to ${dnsName(v)}",
                        "Private DNS is now ${dnsName(v)}${if (was.isEmpty()) "" else " (it was ${dnsName(was)} before)"}.",
                        "Private DNS decides which server looks up website names for you.",
                        "If you had picked a server on purpose, set it again in Settings > Network & internet > Private DNS.",
                    )
                }
            }
            Facet.CA_CERTS -> Words(
                "New trusted certificate installed: $name",
                "A certificate was added to this phone's trusted list${item.attr(Attr.SUBTITLE).let { if (it.isEmpty()) "" else " ($it)" }}.",
                "A trusted certificate lets whoever made it read or change secure (https) traffic from apps that accept it, such as web browsers.",
                "Unless your workplace or school asked you to install it, remove it in Settings > Security > Encryption & credentials > User credentials. $CALLER",
            )
            Facet.INSTALL_SOURCES -> Words(
                "$name can now install other apps",
                "\"Install unknown apps\" was allowed for $name.",
                "It can now install apps from outside an app store, which skip the store's safety checks.",
                "If you did not allow this, turn it off in Settings > Apps > Special app access > Install unknown apps. $CALLER",
            )
            Facet.OVERLAY -> Words(
                "$name can now show over other apps",
                "$name was allowed to display over other apps. ${source(item)}",
                "It can put its own windows on top of other apps, which is how fake login screens are shown.",
                "If you did not allow this, turn it off in Settings > Apps > Special app access > Display over other apps.",
            )
            Facet.USB_DEBUG -> {
                val on = item.attr(Attr.VALUE) == "on"
                when (item.key) {
                    Policy.USB -> if (on) Words(
                        "USB debugging was turned on",
                        "USB debugging is now on.",
                        "A computer connected by cable can now install apps, copy data and control this phone.",
                        "If you are not developing apps, turn it off in Settings > System > Developer options. $CALLER",
                    ) else Words("USB debugging was turned off", "USB debugging is now off.", "A computer can no longer control this phone over a cable.", "Nothing to do.")
                    Policy.USB_WIRELESS -> if (on) Words(
                        "Wireless debugging was turned on",
                        "Wireless debugging is now on.",
                        "A computer on the same Wi-Fi can now install apps, copy data and control this phone.",
                        "If you are not developing apps, turn it off in Settings > System > Developer options. $CALLER",
                    ) else Words("Wireless debugging was turned off", "Wireless debugging is now off.", "A computer can no longer control this phone over Wi-Fi.", "Nothing to do.")
                    else -> if (on) Words(
                        "Developer options were turned on",
                        "Developer options are now on.",
                        "Developer options unlock settings such as USB debugging that can weaken the phone's protection.",
                        "If you do not need them, turn them off in Settings > System > Developer options.",
                    ) else Words("Developer options were turned off", "Developer options are now off.", "The developer settings are hidden again.", "Nothing to do.")
                }
            }
        }
    }

    /** A flagged change was undone. The note says what it is back to; there is nothing for the person to do. */
    private fun wentBack(facet: Facet, item: Item): Words {
        val v = valueName(item)
        val title = when (facet) {
            Facet.DEFAULT_SMS -> if (v.isEmpty()) "Default texting app is not set, as before" else "Default texting app is back to $v"
            Facet.DEFAULT_DIALER -> if (v.isEmpty()) "Default phone app is not set, as before" else "Default phone app is back to $v"
            Facet.PRIVATE_DNS -> "Private DNS is back to ${dnsName(item.attr(Attr.VALUE))}"
            Facet.VPN -> when (item.key) {
                Policy.VPN_LOCKDOWN -> "\"Block connections without VPN\" is ${item.attr(Attr.VALUE)} again"
                Policy.VPN_ALWAYS_ON -> if (v.isEmpty()) "Always-on VPN is off again" else "Always-on VPN is back to $v"
                else -> "${item.label} is back to how it was"
            }
            Facet.USB_DEBUG -> "${item.label} is ${item.attr(Attr.VALUE).ifEmpty { "as it was" }} again"
            else -> "${item.label} is back to how it was"
        }
        return Words(
            title,
            "This is what it was before the change ShieldLark flagged. That change was undone.",
            "Going back to what was normal on this phone gives no one new access.",
            "Nothing to do.",
        )
    }

    /** The rule a locked item would have had without the lock, so the words still describe what the thing is. */
    private fun unlockedRule(facet: Facet, item: Item): String = when (facet) {
        Facet.DEFAULT_SMS, Facet.DEFAULT_DIALER -> if (item.attr(Attr.VALUE).isEmpty()) "${facet.key}.cleared" else "${facet.key}.changed"
        else -> "${facet.key}.new"
    }

    private fun dnsName(v: String): String = when {
        v.startsWith(Policy.DNS_HOST) -> v.removePrefix(Policy.DNS_HOST)
        v == "automatic" -> "Automatic"
        v == "off" -> "Off"
        else -> v
    }

    private fun appWords(change: Change, why: String, old: Item?, item: Item, changed: List<String>): Words {
        val name = item.label
        val facts = listOf(source(item), asksFor(item)).filter { it.isNotEmpty() }.joinToString(" ")
        return when (why) {
            "apps.hidden_sideload" -> Words(
                "Hidden app installed from outside an app store: $name",
                "$name was installed and has no icon in your app list. $facts",
                "An app with no icon that asks to read messages, notifications or the screen, or to control the phone, is how spy apps are built.",
                "If you did not install it, open its App info from this screen and uninstall it. If someone else may have put it there and you feel unsafe, get advice before removing it.",
            )
            "apps.remote_tool" -> Words(
                "Remote-control app installed: $name",
                "$name was installed. $facts",
                "Remote-control apps let another person see and control your screen.",
                "If someone on a call asked you to install it, hang up, uninstall it, and call your bank on the number on your card.",
            )
            "apps.sideload" -> Words(
                "App installed from outside an app store: $name",
                "$name was installed. $facts",
                "Apps from outside an app store skip the store's safety checks.",
                "If you did not install it yourself, uninstall it. $CALLER",
            )
            "apps.system" -> Words("Built-in app added: $name", "$name was added. $facts", "Built-in apps are part of the phone's own software.", "Nothing to do.")
            "apps.store" -> Words("App installed: $name", "$name was installed. $facts", "Store apps pass the store's safety checks before they reach you.", "If you did not install it, tap \"This was not me\".")
            "apps.signer" -> Words(
                "$name was replaced by a copy signed by someone else",
                "The app called $name is now signed with a different certificate than before, with no proof that the first maker handed it over. $facts",
                "Android apps are signed by their maker. A different signature means the original app was removed and another app was installed under the same name. A fake copy can steal what you type into it.",
                "Unless you reinstalled it yourself from the official store, uninstall it and install the real app from the store.",
            )
            "apps.signer_rotated" -> Words("App updated with a new signing key: $name", "$name was updated and its maker moved to a new signing key, with proof from the old one.", "This is the approved way for an app maker to change keys.", "Nothing to do.")
            "apps.hid_icon", "apps.hid_icon_sideload" -> Words(
                "$name hid its icon",
                "$name no longer shows an icon in your app list. $facts",
                "Apps that hide themselves are hard to notice and remove. Spy apps do this after setup.",
                "If you do not know this app, open its App info from this screen and uninstall it.",
            )
            "apps.new_powers", "apps.new_powers_sideload" -> {
                val gained = (Policy.risky(item) - Policy.risky(old ?: item)).mapNotNull { Policy.RISKY_LABELS[it] }
                Words(
                    "$name now asks for more",
                    "After an update, $name also asks for: ${gained.joinToString(", ")}. ${source(item)}",
                    "An update can add powers the app did not have when you installed it.",
                    "Check the app's permissions in its App info and turn off what it does not need.",
                )
            }
            "apps.installer" -> Words(
                "$name was updated from a different source",
                "$name used to come from ${Policy.KNOWN_STORES[old?.attr(Attr.INSTALLER)] ?: "an app store"}. ${source(item)}",
                "The update carries the same maker's signature, but it did not pass through the store.",
                "If you did not update it yourself, reinstall it from the store.",
            )
            else -> {
                val from = old?.attr(Attr.VERSION_NAME).orEmpty(); val to = item.attr(Attr.VERSION_NAME)
                val versions = if (from.isNotEmpty() && to.isNotEmpty() && from != to) " from version $from to $to" else ""
                Words("App updated: $name", "$name was updated$versions. ${source(item)}", "Updates from the same maker are normal.", "Nothing to do.")
            }
        }
    }

    private fun removed(facet: Facet, item: Item): Words {
        val name = item.label
        val title = when (facet) {
            Facet.APPS -> "App removed: $name"
            Facet.ACCESSIBILITY -> "Accessibility service turned off: $name"
            Facet.DEVICE_ADMIN -> "Device admin removed: $name"
            Facet.NOTIFICATION_LISTENER -> "Notification access removed: $name"
            Facet.VPN -> "VPN approval removed: $name"
            Facet.CA_CERTS -> "Trusted certificate removed: $name"
            Facet.INSTALL_SOURCES -> "$name can no longer install other apps"
            Facet.OVERLAY -> "$name can no longer show over other apps"
            else -> "${facetTitle(facet)}: $name is no longer set"
        }
        return Words(title, "$name is no longer on this list.", "Removing something does not give anyone new access.", "Nothing to do.")
    }

    fun title(facet: Facet, change: Change, why: String, old: Item?, item: Item, changed: List<String> = emptyList()): String =
        words(facet, change, why, old, item, changed).title.take(Limits.MAX_LABEL + 80)

    /** A few words for a member line in a grouped entry. */
    fun memberNote(facet: Facet, change: Change, why: String): String = when {
        change == Change.REMOVED -> "removed"
        why == Policy.WHY_REVERTED -> "back to how it was"
        why == Policy.WHY_LOCKDOWN_OWN -> "for ShieldLark's own VPN"
        why == "apps.sideload" -> "from outside an app store"
        why == "apps.remote_tool" -> "remote-control app"
        why == "apps.store" -> "installed from a store"
        why == "apps.system" -> "built in"
        why == "apps.updated" || why == "apps.signer_rotated" -> "updated"
        why == "apps.hid_icon" || why == "apps.hid_icon_sideload" -> "hid its icon"
        why == "apps.new_powers" || why == "apps.new_powers_sideload" -> "asks for more"
        why == "apps.installer" -> "updated from a different source"
        why.endsWith(".store") -> "from a store"
        why.endsWith(".sideload") -> "from outside an app store"
        why.endsWith(".system") -> "built in"
        change == Change.ADDED -> "added"
        else -> "changed"
    }

    /**
     * The full detail: when, what changed, what that power allows, what to do; one fact per line. A check that ran
     * because a call ended says so, since "right after a call" is what a remote-access scam looks like.
     */
    fun detail(
        facet: Facet, change: Change, rating: Rating, old: Item?, item: Item, changed: List<String>,
        at: Long, since: Long, trigger: String, callEndedAt: Long = 0L, timeText: (Long) -> String,
    ): String {
        val w = words(facet, change, rating.why, old, item, changed)
        val lines = ArrayList<String>()
        val before = when (change) {
            Change.ADDED -> "It was not there when ShieldLark checked before that"
            Change.CHANGED -> "It was different when ShieldLark checked before that"
            Change.REMOVED -> "It was still there when ShieldLark checked before that"
        }
        lines += "Noticed ${timeText(at)}." + if (since > 0) " $before (${timeText(since)})." else ""
        val installed = item.attr(Attr.INSTALLED_AT).toLongOrNull() ?: 0L
        val updated = item.attr(Attr.UPDATED_AT).toLongOrNull() ?: 0L
        val stamp = when {
            facet != Facet.APPS -> ""
            change == Change.ADDED && installed > 0 -> " Android recorded the install at ${timeText(installed)}."
            change == Change.CHANGED && updated > 0 -> " Android recorded the update at ${timeText(updated)}."
            else -> ""
        }
        lines += w.what.trim() + stamp
        lines += w.power
        lines += w.action
        if (change != Change.REMOVED && rating.severity >= Severity.MEDIUM) {
            val advice = "If the caller asked you to do this, do not follow their instructions."
            val minutes = (at - callEndedAt) / 60_000
            when {
                trigger == Trigger.CALL_ENDED -> lines += "ShieldLark found this in the check it runs when a phone call ends. $advice"
                callEndedAt > 0 && at >= callEndedAt && at - callEndedAt <= Policy.AFTER_CALL_WINDOW_MS ->
                    lines += "ShieldLark found this ${if (minutes < 1) "less than a minute" else if (minutes == 1L) "1 minute" else "$minutes minutes"} after a phone call ended (${timeText(callEndedAt)}). $advice"
                trigger == Trigger.AFTER_CALL -> lines += "ShieldLark found this a few minutes after a phone call ended. $advice"
            }
        }
        if (item.pkg.isNotEmpty()) lines += "App ID: ${item.pkg}"
        return lines.joinToString("\n").take(Limits.MAX_TEXT)
    }

    /** One short sentence for the notification: the power, then where to go. */
    fun alertText(facet: Facet, change: Change, why: String, old: Item?, item: Item): String =
        words(facet, change, why, old, item, emptyList()).power + " Tap to review."

    fun groupTitle(facet: Facet, members: List<Member>, more: Int): String {
        val n = members.size + more
        return when (facet) {
            Facet.APPS -> "$n apps changed at once"
            else -> "$n changes at once: ${facetTitle(facet)}"
        }
    }

    fun groupDetail(facet: Facet, members: List<Member>, more: Int, review: Boolean, at: Long, since: Long, timeText: (Long) -> String): String {
        val lines = ArrayList<String>()
        lines += "Noticed ${timeText(at)}." + if (since > 0) " ShieldLark's check before that was ${timeText(since)}." else ""
        val added = members.count { it.change == Change.ADDED }
        val removed = members.count { it.change == Change.REMOVED }
        val changed = members.count { it.change == Change.CHANGED }
        val parts = listOfNotNull(
            if (added > 0) "$added added" else null,
            if (changed > 0) "$changed changed" else null,
            if (removed > 0) "$removed removed" else null,
            if (more > 0) "$more more not listed" else null,
        )
        lines += "${facetTitle(facet)}: ${parts.joinToString(", ")}."
        if (review) {
            val flagged = members.filter { it.severity >= Severity.MEDIUM }
            if (flagged.isNotEmpty()) lines += "Worth a look: " + flagged.take(12).joinToString(", ") { "${it.label} (${it.note})" } +
                (if (flagged.size > 12) " and ${flagged.size - 12} more" else "") + "."
            lines += "Many changes at once usually means you restored or set up the phone, or several apps updated together."
            lines += "If you did that, tap \"This was me\". If not, open the list and remove what you do not know."
        } else {
            lines += "These are routine changes (store installs and updates, or removals). Nothing to do."
        }
        return lines.joinToString("\n").take(Limits.MAX_TEXT)
    }

    fun systemUpdateDetail(at: Long, count: Int, timeText: (Long) -> String): String =
        "Noticed ${timeText(at)}.\nAndroid was updated." +
            (if (count > 0) " $count built-in ${if (count == 1) "item" else "items"} changed with it." else "") +
            "\nVigil learned the built-in apps again without flagging them. Apps you installed yourself are still checked as usual.\nNothing to do."
}
