package app.vigil.security.baseline

import app.vigil.security.core.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Every row of the severity policy, and the words that go with it. */
class BaselinePolicyTest {
    private val own = "app.vigil.security"
    private val play = "com.android.vending"

    private fun app(
        pkg: String, installer: String = play, system: Boolean = false, version: String = "1", signer: String = "aa",
        risky: String = "", hidden: Boolean = false, lineage: String = "", label: String = pkg.substringAfterLast('.'),
    ) = Item(pkg, label, pkg, buildMap {
        put(Attr.VERSION, version); put(Attr.SIGNER, signer); put(Attr.INSTALLER, installer)
        put(Attr.SYSTEM, if (system) "1" else "0"); put(Attr.RISKY, risky); put(Attr.HIDDEN, if (hidden) "1" else "0")
        if (lineage.isNotEmpty()) put(Attr.LINEAGE, lineage)
    })

    private fun svc(pkg: String, installer: String = "", system: Boolean = false) =
        Item("$pkg/$pkg.Service", pkg.substringAfterLast('.'), pkg, mapOf(Attr.INSTALLER to installer, Attr.SYSTEM to if (system) "1" else "0"))

    private fun setting(key: String, value: String, pkg: String = "", system: Boolean = false, installer: String = "") =
        Item(key, key, pkg, mapOf(Attr.VALUE to value, Attr.VALUE_LABEL to value, Attr.SYSTEM to if (system) "1" else "0", Attr.INSTALLER to installer))

    private fun added(facet: Facet, item: Item, lock: Set<String>? = null) = Policy.rate(facet, Change.ADDED, null, item, emptyList(), lock, own)!!
    private fun changed(facet: Facet, old: Item, new: Item, lock: Set<String>? = null): Rating {
        val attrs = Policy.tracked(facet).filter { old.attr(it) != new.attr(it) }
        return Policy.rate(facet, Change.CHANGED, old, new, attrs, lock, own)!!
    }
    private fun assertRated(severity: Severity, why: String, r: Rating) { assertEquals(why, r.why); assertEquals(severity, r.severity) }

    // ---- accessibility ----

    @Test fun newAccessibilityServiceIsHigh() {
        assertRated(Severity.HIGH, "accessibility.new", added(Facet.ACCESSIBILITY, svc("com.some.app", installer = play)))
        assertRated(Severity.HIGH, "accessibility.new", added(Facet.ACCESSIBILITY, svc("com.some.app")))
    }

    @Test fun accessibilityOfABuiltInOrKnownAssistiveAppIsLow() {
        assertRated(Severity.LOW, "accessibility.system", added(Facet.ACCESSIBILITY, svc("com.vendor.builtin", system = true)))
        assertRated(Severity.LOW, "accessibility.known", added(Facet.ACCESSIBILITY, svc("com.google.android.marvin.talkback", installer = play)))
        assertRated(Severity.LOW, "accessibility.known", added(Facet.ACCESSIBILITY, svc("com.x8bit.bitwarden", installer = play)))
    }

    @Test fun aKnownNameInstalledFromAFileIsNotBelieved() {
        // Anyone can give a file any unused package name, so the name alone lowers nothing.
        assertRated(Severity.HIGH, "accessibility.new", added(Facet.ACCESSIBILITY, svc("com.google.android.marvin.talkback", installer = "")))
        assertRated(Severity.HIGH, "accessibility.new", added(Facet.ACCESSIBILITY, svc("com.x8bit.bitwarden", installer = "com.some.browser")))
    }

    @Test fun remoteControlToolsAreNeverTreatedAsAssistive() {
        for (pkg in listOf("com.anydesk.anydeskandroid", "com.teamviewer.quicksupport.market", "com.teamviewer.host.market", "com.carriez.flutter_hbb", "com.sand.airsos")) {
            assertTrue(pkg, Policy.isRemoteTool(pkg))
            assertRated(Severity.HIGH, "accessibility.remote_tool", added(Facet.ACCESSIBILITY, svc(pkg, installer = play)))
            assertFalse(pkg, pkg in Policy.KNOWN_ACCESSIBILITY)
        }
        assertFalse(Policy.isRemoteTool("com.whatsapp"))
    }

    // ---- device admin, notification access ----

    @Test fun newDeviceAdminIsHighUnlessBuiltIn() {
        assertRated(Severity.HIGH, "device_admin.new", added(Facet.DEVICE_ADMIN, svc("com.some.mdm", installer = play)))
        assertRated(Severity.LOW, "device_admin.system", added(Facet.DEVICE_ADMIN, svc("com.google.android.gms", system = true)))
    }

    @Test fun newNotificationReaderIsMediumFromAStoreAndHighOtherwise() {
        assertRated(Severity.MEDIUM, "notification_listener.store", added(Facet.NOTIFICATION_LISTENER, svc("com.watch.companion", installer = play)))
        assertRated(Severity.HIGH, "notification_listener.sideload", added(Facet.NOTIFICATION_LISTENER, svc("com.unknown.reader")))
        assertRated(Severity.HIGH, "notification_listener.remote_tool", added(Facet.NOTIFICATION_LISTENER, svc("com.anydesk.anydeskandroid", installer = play)))
        assertRated(Severity.LOW, "notification_listener.system", added(Facet.NOTIFICATION_LISTENER, svc("com.vendor.launcher", system = true)))
    }

    // ---- default apps ----

    @Test fun defaultTextingOrPhoneAppChangedIsHigh() {
        for (f in listOf(Facet.DEFAULT_SMS, Facet.DEFAULT_DIALER)) {
            val old = setting(Policy.DEFAULT_KEY, "com.vendor.builtin", pkg = "com.vendor.builtin", system = true)
            assertRated(Severity.HIGH, "${f.key}.changed", changed(f, old, setting(Policy.DEFAULT_KEY, "com.other.app", pkg = "com.other.app", installer = play)))
            assertRated(Severity.HIGH, "${f.key}.changed", changed(f, old, setting(Policy.DEFAULT_KEY, "com.other.app", pkg = "com.other.app")))
            // Switching between two apps that are part of the phone cannot be an attacker's app.
            assertRated(Severity.LOW, "${f.key}.system", changed(f, old, setting(Policy.DEFAULT_KEY, "com.google.builtin", pkg = "com.google.builtin", system = true)))
            assertRated(Severity.LOW, "${f.key}.cleared", changed(f, old, setting(Policy.DEFAULT_KEY, "")))
        }
    }

    // ---- certificates, VPN, DNS, debugging ----

    @Test fun userCertificateAddedIsHigh() {
        assertRated(Severity.HIGH, "ca_certs.new", added(Facet.CA_CERTS, Item("ab12", "Some CA")))
    }

    @Test fun vpnRows() {
        assertRated(Severity.MEDIUM, "vpn.new_app", added(Facet.VPN, Item(Policy.VPN_APP_PREFIX + "com.some.vpn", "Some VPN", "com.some.vpn", mapOf(Attr.INSTALLER to play))))
        assertRated(Severity.LOW, "vpn.system", added(Facet.VPN, Item(Policy.VPN_APP_PREFIX + "com.vendor.vpn", "Vendor", "com.vendor.vpn", mapOf(Attr.SYSTEM to "1"))))
        assertRated(Severity.MEDIUM, "vpn.always_on", changed(Facet.VPN, setting(Policy.VPN_ALWAYS_ON, ""), setting(Policy.VPN_ALWAYS_ON, "com.some.vpn", pkg = "com.some.vpn")))
        assertRated(Severity.LOW, "vpn.always_on_off", changed(Facet.VPN, setting(Policy.VPN_ALWAYS_ON, "com.some.vpn", pkg = "com.some.vpn"), setting(Policy.VPN_ALWAYS_ON, "")))
        assertRated(Severity.MEDIUM, "vpn.lockdown_on", changed(Facet.VPN, setting(Policy.VPN_LOCKDOWN, "off"), setting(Policy.VPN_LOCKDOWN, "on")))
        assertRated(Severity.INFO, "vpn.lockdown_off", changed(Facet.VPN, setting(Policy.VPN_LOCKDOWN, "on"), setting(Policy.VPN_LOCKDOWN, "off")))
    }

    @Test fun privateDnsRows() {
        val off = setting(Policy.DNS_KEY, "off"); val auto = setting(Policy.DNS_KEY, "automatic")
        val host = setting(Policy.DNS_KEY, Policy.DNS_HOST + "dns.example.net"); val other = setting(Policy.DNS_KEY, Policy.DNS_HOST + "other.example.org")
        assertRated(Severity.MEDIUM, "private_dns.host", changed(Facet.PRIVATE_DNS, auto, host))
        assertRated(Severity.MEDIUM, "private_dns.host", changed(Facet.PRIVATE_DNS, host, other))
        assertRated(Severity.LOW, "private_dns.host_removed", changed(Facet.PRIVATE_DNS, host, auto))
        assertRated(Severity.INFO, "private_dns.mode", changed(Facet.PRIVATE_DNS, off, auto))
    }

    @Test fun debuggingRows() {
        val on = { k: String -> setting(k, "on") }; val off = { k: String -> setting(k, "off") }
        assertRated(Severity.MEDIUM, "usb_debug.on", changed(Facet.USB_DEBUG, off(Policy.USB), on(Policy.USB)))
        assertRated(Severity.MEDIUM, "usb_debug.wireless_on", changed(Facet.USB_DEBUG, off(Policy.USB_WIRELESS), on(Policy.USB_WIRELESS)))
        assertRated(Severity.LOW, "usb_debug.developer_on", changed(Facet.USB_DEBUG, off(Policy.USB_DEVELOPER), on(Policy.USB_DEVELOPER)))
        for (k in listOf(Policy.USB, Policy.USB_WIRELESS, Policy.USB_DEVELOPER))
            assertRated(Severity.INFO, "usb_debug.off", changed(Facet.USB_DEBUG, on(k), off(k)))
    }

    // ---- special access ----

    @Test fun appThatCanInstallOtherAppsIsMediumWhateverItsSource() {
        assertRated(Severity.MEDIUM, "install_sources.new", added(Facet.INSTALL_SOURCES, app("com.android.chrome", system = true)))
        assertRated(Severity.MEDIUM, "install_sources.new", added(Facet.INSTALL_SOURCES, app("com.some.browser")))
        assertRated(Severity.MEDIUM, "install_sources.new", added(Facet.INSTALL_SOURCES, app("side.loaded", installer = "")))
    }

    @Test fun appThatCanDrawOverOthersIsMediumWhenNotFromAStore() {
        assertRated(Severity.MEDIUM, "overlay.sideload", added(Facet.OVERLAY, app("side.loaded", installer = "")))
        assertRated(Severity.LOW, "overlay.store", added(Facet.OVERLAY, app("com.chat.app")))
        assertRated(Severity.INFO, "overlay.system", added(Facet.OVERLAY, app("com.vendor.builtin", system = true, installer = "")))
    }

    // ---- apps ----

    @Test fun sideloadedAppIsMediumAndStoreInstallIsSilent() {
        assertRated(Severity.MEDIUM, "apps.sideload", added(Facet.APPS, app("side.loaded", installer = "")))
        assertRated(Severity.MEDIUM, "apps.sideload", added(Facet.APPS, app("side.loaded", installer = "com.google.android.packageinstaller")))
        assertRated(Severity.MEDIUM, "apps.sideload", added(Facet.APPS, app("side.loaded", installer = "com.some.browser")))
        for (store in Policy.KNOWN_STORES.keys) assertRated(Severity.INFO, "apps.store", added(Facet.APPS, app("store.app", installer = store)))
        assertRated(Severity.INFO, "apps.system", added(Facet.APPS, app("com.vendor.builtin", system = true, installer = "")))
    }

    @Test fun storeUpdateIsSilent() {
        assertRated(Severity.INFO, "apps.updated", changed(Facet.APPS, app("store.app", version = "1"), app("store.app", version = "2")))
        assertRated(Severity.INFO, "apps.updated", changed(Facet.APPS, app("side.app", installer = "", version = "1"), app("side.app", installer = "", version = "2")))
    }

    @Test fun appRemovedIsInfo() {
        assertRated(Severity.INFO, "removed", Policy.rate(Facet.APPS, Change.REMOVED, app("any.app"), null, emptyList(), null, own)!!)
        assertRated(Severity.INFO, "removed", Policy.rate(Facet.ACCESSIBILITY, Change.REMOVED, svc("any.app"), null, emptyList(), setOf("x"), own)!!)
    }

    @Test fun signingCertificateChangedIsHigh() {
        assertRated(Severity.HIGH, "apps.signer", changed(Facet.APPS, app("com.bank.app", signer = "aa"), app("com.bank.app", signer = "bb", version = "9")))
        // Also for a built-in app and whatever store the copy claims to come from.
        assertRated(Severity.HIGH, "apps.signer", changed(Facet.APPS, app("com.vendor.builtin", system = true, signer = "aa"), app("com.vendor.builtin", system = true, signer = "bb")))
        // A lineage that names some other old key proves nothing about this one.
        assertRated(Severity.HIGH, "apps.signer", changed(Facet.APPS, app("com.bank.app", signer = "aa"), app("com.bank.app", signer = "bb", lineage = "cc,dd")))
    }

    @Test fun aProvenKeyRotationIsNotACertificateChange() {
        assertRated(Severity.INFO, "apps.signer_rotated", changed(Facet.APPS, app("com.some.app", signer = "aa"), app("com.some.app", signer = "bb", lineage = "aa", version = "2")))
        // If either side could not be read there is no evidence, so nothing is claimed.
        assertRated(Severity.INFO, "apps.updated", changed(Facet.APPS, app("com.some.app", signer = ""), app("com.some.app", signer = "bb")))
    }

    @Test fun hiddenSideloadWithSpyingPowersIsHigh() {
        assertRated(Severity.HIGH, "apps.hidden_sideload", added(Facet.APPS, app("side.loaded", installer = "", hidden = true, risky = "location,sms")))
        assertRated(Severity.HIGH, "apps.hidden_sideload", added(Facet.APPS, app("side.loaded", installer = "", hidden = true, risky = "accessibility")))
        // Any one of the three facts missing: not HIGH.
        assertRated(Severity.MEDIUM, "apps.sideload", added(Facet.APPS, app("side.loaded", installer = "", hidden = true, risky = "camera")))
        assertRated(Severity.MEDIUM, "apps.sideload", added(Facet.APPS, app("side.loaded", installer = "", hidden = false, risky = "sms")))
        assertRated(Severity.INFO, "apps.store", added(Facet.APPS, app("store.app", hidden = true, risky = "sms")))
    }

    @Test fun remoteControlAppInstalledIsMediumEvenFromAStore() {
        assertRated(Severity.MEDIUM, "apps.remote_tool", added(Facet.APPS, app("com.anydesk.anydeskandroid")))
        assertRated(Severity.MEDIUM, "apps.remote_tool", added(Facet.APPS, app("com.teamviewer.quicksupport.market")))
    }

    @Test fun otherAppChanges() {
        assertRated(Severity.MEDIUM, "apps.hid_icon_sideload", changed(Facet.APPS, app("side.app", installer = ""), app("side.app", installer = "", hidden = true)))
        assertRated(Severity.LOW, "apps.hid_icon", changed(Facet.APPS, app("store.app"), app("store.app", hidden = true)))
        assertRated(Severity.INFO, "apps.updated", changed(Facet.APPS, app("store.app", hidden = true), app("store.app", hidden = false)))
        assertRated(Severity.LOW, "apps.new_powers", changed(Facet.APPS, app("store.app", risky = "camera"), app("store.app", risky = "camera,sms", version = "2")))
        assertRated(Severity.MEDIUM, "apps.new_powers_sideload", changed(Facet.APPS, app("side.app", installer = "", risky = ""), app("side.app", installer = "", risky = "accessibility", version = "2")))
        assertRated(Severity.LOW, "apps.new_powers", changed(Facet.APPS, app("side.app", installer = "", risky = ""), app("side.app", installer = "", risky = "camera", version = "2")))
        assertRated(Severity.INFO, "apps.updated", changed(Facet.APPS, app("store.app", risky = "camera,sms"), app("store.app", risky = "camera", version = "2")))
        assertRated(Severity.LOW, "apps.installer", changed(Facet.APPS, app("store.app"), app("store.app", installer = "", version = "2")))
        assertRated(Severity.INFO, "apps.updated", changed(Facet.APPS, app("side.app", installer = ""), app("side.app", installer = play, version = "2")))
        // The most serious finding names the entry.
        assertRated(Severity.HIGH, "apps.signer", changed(Facet.APPS, app("store.app", signer = "aa"), app("store.app", signer = "bb", installer = "", hidden = true, risky = "sms", version = "2")))
    }

    // ---- locked lists and Vigil itself ----

    @Test fun anythingNotOnALockedListIsHigh() {
        val lock = setOf("com.allowed/com.allowed.Service")
        assertRated(Severity.HIGH, "locked", added(Facet.ACCESSIBILITY, svc("com.vendor.builtin", system = true), lock))
        assertRated(Severity.LOW, "accessibility.system", added(Facet.ACCESSIBILITY, svc("com.allowed", system = true), lock))
        assertRated(Severity.HIGH, "locked", changed(Facet.PRIVATE_DNS, setting(Policy.DNS_KEY, "automatic"), setting(Policy.DNS_KEY, "off"), setOf("private_dns=automatic")))
        assertRated(Severity.INFO, "usb_debug.off", changed(Facet.USB_DEBUG, setting(Policy.USB, "on"), setting(Policy.USB, "off"), setOf("usb=on")))
        assertRated(Severity.HIGH, "locked", changed(Facet.USB_DEBUG, setting(Policy.USB, "off"), setting(Policy.USB, "on"), setOf("usb=off")))
    }

    @Test fun vigilItselfIsNeverRated() {
        assertNull(Policy.rate(Facet.ACCESSIBILITY, Change.ADDED, null, svc(own), emptyList(), null, own))
        assertNull(Policy.rate(Facet.VPN, Change.CHANGED, setting(Policy.VPN_ALWAYS_ON, ""), setting(Policy.VPN_ALWAYS_ON, own, pkg = own), listOf(Attr.VALUE), setOf("x"), own))
        assertNull(Policy.rate(Facet.APPS, Change.ADDED, null, app(own, installer = ""), emptyList(), null, own))
    }

    @Test fun onlyRealChangesAreTracked() {
        assertEquals(listOf(Attr.VERSION, Attr.SIGNER, Attr.INSTALLER, Attr.RISKY, Attr.HIDDEN), Policy.tracked(Facet.APPS))
        for (f in Facet.entries.filter { it != Facet.APPS }) assertEquals(listOf(Attr.VALUE), Policy.tracked(f))
    }

    // ---- words ----

    private fun detail(facet: Facet, change: Change, old: Item?, item: Item, trigger: String = Trigger.SCHEDULED): Pair<Rating, List<String>> {
        val attrs = if (old == null) emptyList() else Policy.tracked(facet).filter { old.attr(it) != item.attr(it) }
        val rating = Policy.rate(facet, change, old, if (change == Change.REMOVED) null else item, attrs, null, own)!!
        return rating to Texts.detail(facet, change, rating, old, item, attrs, 2000L, 1000L, trigger) { "t$it" }.lines()
    }

    @Test fun everyDetailSaysWhenWhatWhyItMattersAndWhatToDo() {
        val cases = listOf(
            Triple(Facet.ACCESSIBILITY, null, svc("com.some.app")),
            Triple(Facet.DEVICE_ADMIN, null, svc("com.some.app")),
            Triple(Facet.NOTIFICATION_LISTENER, null, svc("com.some.app")),
            Triple(Facet.DEFAULT_SMS, setting(Policy.DEFAULT_KEY, "a.b", pkg = "a.b"), setting(Policy.DEFAULT_KEY, "c.d", pkg = "c.d")),
            Triple(Facet.DEFAULT_DIALER, setting(Policy.DEFAULT_KEY, "a.b", pkg = "a.b"), setting(Policy.DEFAULT_KEY, "c.d", pkg = "c.d")),
            Triple(Facet.VPN, null, Item(Policy.VPN_APP_PREFIX + "com.some.vpn", "Some VPN", "com.some.vpn")),
            Triple(Facet.VPN, setting(Policy.VPN_LOCKDOWN, "off"), setting(Policy.VPN_LOCKDOWN, "on")),
            Triple(Facet.VPN, setting(Policy.VPN_ALWAYS_ON, ""), setting(Policy.VPN_ALWAYS_ON, "com.some.vpn", pkg = "com.some.vpn")),
            Triple(Facet.PRIVATE_DNS, setting(Policy.DNS_KEY, "automatic"), setting(Policy.DNS_KEY, Policy.DNS_HOST + "dns.example.net")),
            Triple(Facet.PRIVATE_DNS, setting(Policy.DNS_KEY, Policy.DNS_HOST + "dns.example.net"), setting(Policy.DNS_KEY, "off")),
            Triple(Facet.CA_CERTS, null, Item("ab12", "Some CA", "", mapOf(Attr.SUBTITLE to "issued by Some Org"))),
            Triple(Facet.INSTALL_SOURCES, null, app("com.some.browser")),
            Triple(Facet.OVERLAY, null, app("side.loaded", installer = "")),
            Triple(Facet.USB_DEBUG, setting(Policy.USB, "off"), setting(Policy.USB, "on")),
            Triple(Facet.USB_DEBUG, setting(Policy.USB_WIRELESS, "off"), setting(Policy.USB_WIRELESS, "on")),
            Triple(Facet.USB_DEBUG, setting(Policy.USB_DEVELOPER, "off"), setting(Policy.USB_DEVELOPER, "on")),
            Triple(Facet.APPS, null, app("side.loaded", installer = "", risky = "sms,mic")),
            Triple(Facet.APPS, null, app("side.loaded", installer = "", hidden = true, risky = "sms")),
            Triple(Facet.APPS, null, app("com.anydesk.anydeskandroid")),
            Triple(Facet.APPS, null, app("store.app")),
            Triple(Facet.APPS, app("com.bank.app", signer = "aa"), app("com.bank.app", signer = "bb")),
            Triple(Facet.APPS, app("store.app", version = "1"), app("store.app", version = "2")),
            Triple(Facet.APPS, app("store.app"), app("store.app", hidden = true)),
            Triple(Facet.APPS, app("store.app", risky = ""), app("store.app", risky = "sms")),
            Triple(Facet.APPS, app("store.app"), app("store.app", installer = "")),
        )
        for ((facet, old, item) in cases) {
            val change = if (old == null) Change.ADDED else Change.CHANGED
            val (rating, lines) = detail(facet, change, old, item)
            val tag = "${facet.key}/${rating.why}"
            assertTrue(tag, lines.size >= 4)
            assertTrue(tag, lines[0].startsWith("Noticed t2000.") && lines[0].contains("t1000"))
            assertTrue(tag, lines.take(4).all { it.isNotBlank() && it.trim().endsWith(".") })
            assertFalse(tag, lines.any { it.contains("null") || it.contains("  ") })
            val title = Texts.title(facet, change, rating.why, old, item)
            assertTrue(tag, title.isNotBlank() && !title.contains("null"))
            assertTrue(tag, Texts.alertText(facet, change, rating.why, old, item).endsWith("Tap to review."))
            assertTrue(tag, Texts.memberNote(facet, change, rating.why).isNotBlank())
        }
    }

    @Test fun removalsAreDescribedPlainly() {
        for (f in listOf(Facet.APPS, Facet.ACCESSIBILITY, Facet.DEVICE_ADMIN, Facet.NOTIFICATION_LISTENER, Facet.VPN, Facet.CA_CERTS, Facet.INSTALL_SOURCES, Facet.OVERLAY)) {
            val (rating, lines) = detail(f, Change.REMOVED, Item("k", "Thing", "p.k"), Item("k", "Thing", "p.k"))
            assertEquals(Severity.INFO, rating.severity)
            assertTrue(f.key, Texts.title(f, Change.REMOVED, rating.why, null, Item("k", "Thing")).contains("Thing"))
            assertTrue(f.key, lines[0].contains("still there"))
        }
    }

    @Test fun aCheckThatRanBecauseACallEndedSaysSoOnlyForSeriousChanges() {
        val serious = detail(Facet.ACCESSIBILITY, Change.ADDED, null, svc("com.some.app"), Trigger.CALL_ENDED).second
        assertTrue(serious.any { it.contains("when a phone call ends") })
        val followUp = detail(Facet.ACCESSIBILITY, Change.ADDED, null, svc("com.some.app"), Trigger.AFTER_CALL).second
        assertTrue(followUp.any { it.contains("a few minutes after a phone call ended") })
        val routine = detail(Facet.APPS, Change.ADDED, null, app("store.app"), Trigger.CALL_ENDED).second
        assertFalse(routine.any { it.contains("phone call") })
        val other = detail(Facet.ACCESSIBILITY, Change.ADDED, null, svc("com.some.app"), Trigger.APP_OPENED).second
        assertFalse(other.any { it.contains("phone call") })
    }

    @Test fun aSeriousChangeFoundSoonAfterACallSaysHowLongAfter() {
        val item = svc("com.some.app")
        val rating = Policy.rate(Facet.ACCESSIBILITY, Change.ADDED, null, item, emptyList(), null, own)!!
        fun lines(trigger: String, at: Long, callEndedAt: Long) =
            Texts.detail(Facet.ACCESSIBILITY, Change.ADDED, rating, null, item, emptyList(), at, 0L, trigger, callEndedAt) { "t$it" }.lines()
        val minute = 60_000L
        // Whatever started the check: a setting changed five minutes after the call.
        assertTrue(lines(Trigger.SETTING_CHANGED, 100 * minute, 95 * minute).any { it.contains("5 minutes after a phone call ended (t${95 * minute})") })
        assertTrue(lines(Trigger.APP_OPENED, 100 * minute, 99 * minute).any { it.contains("1 minute after a phone call ended") })
        assertTrue(lines(Trigger.AFTER_CALL, 100 * minute, 100 * minute - 20_000).any { it.contains("less than a minute after a phone call ended") })
        // Outside the half hour, or with a call time that makes no sense, nothing is claimed.
        assertFalse(lines(Trigger.SETTING_CHANGED, 100 * minute, 100 * minute - Policy.AFTER_CALL_WINDOW_MS - 1).any { it.contains("phone call") })
        assertFalse(lines(Trigger.SETTING_CHANGED, 100 * minute, 101 * minute).any { it.contains("phone call") })
        assertFalse(lines(Trigger.SETTING_CHANGED, 100 * minute, 0).any { it.contains("phone call") })
        // The check that runs because the call ended keeps its own wording.
        assertTrue(lines(Trigger.CALL_ENDED, 100 * minute, 100 * minute - 20_000).any { it.contains("when a phone call ends") })
    }

    @Test fun wordsNameTheSourceAndThePowersAsked() {
        val (_, store) = detail(Facet.APPS, Change.ADDED, null, app("store.app"))
        assertTrue(store[1].contains("installed from Google Play"))
        val (_, file) = detail(Facet.APPS, Change.ADDED, null, app("side.app", installer = "", risky = "sms,mic"))
        assertTrue(file[1].contains("from a file, not from an app store"))
        assertTrue(file[1].contains("It asks for: text messages, the microphone."))
        val by = app("side.app", installer = "com.some.browser").let { it.copy(attrs = it.attrs + (Attr.INSTALLER_LABEL to "Some Browser") + (Attr.INSTALLED_AT to "1500")) }
        val (_, other) = detail(Facet.APPS, Change.ADDED, null, by)
        assertTrue(other[1].contains("installed by Some Browser, not by an app store"))
        assertTrue(other[1].contains("Android recorded the install at t1500."))
        val (_, builtin) = detail(Facet.ACCESSIBILITY, Change.ADDED, null, svc("com.vendor.thing", system = true))
        assertTrue(builtin[1].contains("came with the phone"))
        val (_, update) = detail(Facet.APPS, Change.CHANGED,
            app("store.app", version = "1").let { it.copy(attrs = it.attrs + (Attr.VERSION_NAME to "1.0")) },
            app("store.app", version = "2").let { it.copy(attrs = it.attrs + (Attr.VERSION_NAME to "1.1")) })
        assertTrue(update[1].contains("from version 1.0 to 1.1"))
    }

    @Test fun everyFacetHasATitleAndADescription() {
        for (f in Facet.entries) {
            assertTrue(Texts.facetTitle(f).isNotBlank())
            assertTrue(Texts.facetAbout(f).endsWith("."))
            assertTrue(Texts.countNoun(f, 1).startsWith("1 ") && !Texts.countNoun(f, 1).endsWith("s"))
            assertTrue(Texts.countNoun(f, 2).endsWith("s"))
        }
        for (code in listOf("accessibility", "admin", "notifications", "sms", "vpn", "overlay", "install", "phone", "contacts", "location", "mic", "camera"))
            assertTrue(code, Policy.RISKY_LABELS.containsKey(code))
    }

    @Test fun groupAndSystemUpdateWords() {
        val members = listOf(
            Member("a", "Alpha", "a", Change.ADDED, Severity.MEDIUM, "from outside an app store"),
            Member("b", "Beta", "b", Change.CHANGED, Severity.LOW, "asks for more"),
            Member("c", "Gamma", "c", Change.REMOVED, Severity.INFO, "removed"),
        )
        assertEquals("5 apps changed at once", Texts.groupTitle(Facet.APPS, members, 2))
        assertEquals("3 changes at once: Accessibility services", Texts.groupTitle(Facet.ACCESSIBILITY, members, 0))
        val review = Texts.groupDetail(Facet.APPS, members, 2, true, 2000L, 1000L) { "t$it" }.lines()
        assertTrue(review[1].contains("1 added, 1 changed, 1 removed, 2 more not listed"))
        assertTrue(review[2].startsWith("Worth a look: Alpha (from outside an app store)."))
        val routine = Texts.groupDetail(Facet.APPS, members, 0, false, 2000L, 0L) { "t$it" }
        assertTrue(routine.contains("routine changes"))
        assertFalse(routine.contains("Worth a look"))
        assertTrue(Texts.systemUpdateDetail(2000L, 0) { "t$it" }.contains("Android was updated."))
        assertTrue(Texts.systemUpdateDetail(2000L, 1) { "t$it" }.contains("1 built-in item changed"))
    }
}
