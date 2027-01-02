package app.vigil.security.parental

import app.vigil.security.vpnguard.FilterState
import app.vigil.security.vpnguard.GuardState
import app.vigil.security.vpnguard.GuardStatus
import app.vigil.security.vpnguard.SelfCheck
import app.vigil.security.vpnguard.VpnState
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.security.SecureRandom

/** Gap G5: dead categories, PIN reset, the Settings way out, telling the parent, and an honest filter status. */
class ParentalSafetyTest {
    private val assets = listOf(File("src/main/assets/parental"), File("app/src/main/assets/parental")).first { it.isDirectory }
    private fun list(name: String) = SiteList.parse(File(assets, "$name.bin").readBytes())!!

    /* ── Lists ── */

    @Test fun shippedListsBlockWhatTheySayAndLeaveOrdinarySitesAlone() {
        val adult = list("adult"); val gambling = list("gambling"); val social = list("social_media")
        for (s in listOf("pornhub.com", "de.pornhub.com", "XVIDEOS.com.", "chaturbate.com")) assertTrue(s, adult.contains(s))
        for (s in listOf("fanduel.com", "bet365.com", "pokerstars.com", "www.draftkings.com")) assertTrue(s, gambling.contains(s))
        for (s in listOf("facebook.com", "www.tiktok.com", "i.instagram.com", "web.whatsapp.com")) assertTrue(s, social.contains(s))
        for (s in listOf("google.com", "wikipedia.org", "khanacademy.org", "kidshealth.org", "plannedparenthood.org", "thetrevorproject.org", "b-cdn.net", "abc.b-cdn.net",
            "yandex.by", "lanl.gov", "xxx.lanl.gov", "youtube.com", "github.com", "amazonaws.com", "cloudfront.net", "com", "co.uk", "vigil.getonthejob.com"))
            for (l in listOf(adult, gambling, social)) assertFalse(s, l.contains(s))
        assertFalse(adult.contains("facebook.com")); assertFalse(gambling.contains("pornhub.com"))
    }

    @Test fun everyShippedListHasASourceADateACreditAndTheRightCount() {
        val index = File(assets, "index.json").readText(); val credits = File(assets, "CREDITS.txt").readText()
        for (cat in listOf("ADULT", "GAMBLING", "SOCIAL_MEDIA")) {
            val bytes = File(assets, cat.lowercase() + ".bin").readBytes()
            val part = index.substringAfter("\"$cat\"").substringBefore("}")
            assertTrue(cat, part.contains("\"count\": ${SiteList.parse(bytes)!!.size}"))
            assertTrue(cat, part.contains(java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }))
            assertTrue(cat, Regex("\"date\": \"\\d+ \\w+ 20\\d\\d").containsMatchIn(part))
        }
        for (w in listOf("StevenBlack/hosts", "Sinfonietta", "BigDargon", "tiuxo", "brijrajparmar27", "blocklistproject", "CC BY 4.0", "MIT License")) assertTrue(w, credits.contains(w))
    }

    @Test fun aDamagedListIsRefused() {
        val ok = File(assets, "social_media.bin").readBytes()
        assertNull(SiteList.parse(ok.copyOf(ok.size - 1))); assertNull(SiteList.parse(ByteArray(0)))
        assertNull(SiteList.parse(ok.copyOf().also { it[0] = 0 }))
        assertNull(SiteList.parse(ok.copyOf().also { it.fill(0, 8, 16) }))
    }

    /* ── Recovery code ── */

    @Test fun recoveryCodeIsKeptOnlyAsASlowSaltedHash() {
        val code = RecoveryCode.generate()
        assertTrue(code, Regex("([0-9A-HJKMNP-TV-Z]{4}-){4}[0-9A-HJKMNP-TV-Z]{4}").matches(code))
        val a = RecoveryCode.hash(code, iterations = 100_000); val b = RecoveryCode.hash(code, iterations = 100_000)
        assertNotEquals("salted", a, b)
        assertFalse(a.contains(code.replace("-", ""), ignoreCase = true))
        assertTrue(RecoveryCode.matches(code, a)); assertTrue(RecoveryCode.matches(" " + code.lowercase().replace("-", " "), b))
        assertFalse(RecoveryCode.matches(RecoveryCode.generate(), a)); assertFalse(RecoveryCode.matches("", a))
        assertFalse("a weakened hash is refused", RecoveryCode.matches(code, a.replace("$100000$", "$1$")))
        assertTrue(RecoveryCode.hash(code).startsWith("pbkdf2-sha256$600000$"))
    }

    @Test fun lookAlikeLettersAreRead() = assertEquals("0011", CodeText.clean("oO-iL").take(4))

    /* ── Parent's phone ── */

    @Test fun parentPhoneAnswersOnlyForItsOwnChildAndNumber() {
        val s = ParentPairing.newSecret(); val other = ParentPairing.newSecret()
        assertArrayEquals(s, ParentPairing.parse(ParentPairing.qrFor(s))); assertArrayEquals(s, ParentPairing.parse(ParentPairing.codeFor(s).lowercase()))
        val n = "12345678"; val ans = ParentPairing.answer(s, n)
        assertTrue(ParentPairing.same(ParentPairing.spaced(ans), ParentPairing.answer(s, "1234 5678")))
        assertNotEquals(ans, ParentPairing.answer(other, n)); assertNotEquals(ans, ParentPairing.answer(s, "12345679"))
        assertNotEquals("the pairing number can't be reused as an answer", ParentPairing.confirmNumber(s), ans)
        assertFalse(ParentPairing.same("", ans))
        repeat(200) { val r = ParentPairing.newRequest(); assertTrue(r, Regex("\\d{8}").matches(r)) }
    }

    @Test fun aMistypedOrForeignCodeIsRefused() {
        val code = CodeText.clean(ParentPairing.codeFor(ByteArray(15) { it.toByte() }))
        var caught = 0
        for (i in 0 until 24) { val c = if (code[i] == '7') '8' else '7'; if (ParentPairing.parse(code.replaceRange(i, i + 1, c.toString())) == null) caught++ }
        assertTrue("$caught of 24", caught >= 23)
        for (t in listOf("", "https://example.com", "VGL-1234", code.dropLast(1), code + "0")) assertNull(t, ParentPairing.parse(t))
    }

    /* ── Locks and waits ── */

    @Test fun lockDoesNotDependOnTheDateAndARestartDoesNotShortenIt() {
        var s = AttemptState(); val t = PhoneTime(1_000_000, 7)
        repeat(4) { s = AttemptRules.afterWrong(s, t); assertEquals(0, AttemptRules.waitMs(s, t)) }
        assertEquals(1, AttemptRules.left(s))
        s = AttemptRules.afterWrong(s, t)
        assertEquals(300_000, AttemptRules.waitMs(s, t))
        assertEquals(1, AttemptRules.waitMs(s, PhoneTime(1_299_999, 7)))
        assertEquals(290_000, AttemptRules.waitMs(s, PhoneTime(10_000, 8)))
        assertEquals(0, AttemptRules.waitMs(s, PhoneTime(1_300_000, 7)))
        assertEquals("a fresh set of tries", 1, AttemptRules.afterWrong(s, PhoneTime(1_300_000, 7)).wrong)
    }

    @Test fun slowResetExistsOnlyForOldInstallsAndNeedsTheFullRunningTime() {
        assertTrue("a parent from an older version is not locked out", SlowReset.offered(pinSet = true, hasRecoveryCode = false, pairedParents = 0))
        assertFalse(SlowReset.offered(true, true, 0)); assertFalse(SlowReset.offered(true, false, 1)); assertFalse(SlowReset.offered(false, false, 0))
        var w = SlowReset.start(PhoneTime(5_000, 1))
        w = SlowReset.tick(w, PhoneTime(5_000 + 3_600_000, 1)); assertEquals(23 * 3_600_000L, SlowReset.leftMs(w))
        w = SlowReset.tick(w, PhoneTime(60_000, 2)); assertEquals(23 * 3_600_000L - 60_000, SlowReset.leftMs(w))
        w = SlowReset.tick(w, PhoneTime(30 * 3_600_000L, 2)); assertEquals(0, SlowReset.leftMs(w))
    }

    /* ── Settings pages ── */

    private val vigil = setOf("ShieldLark")
    private fun page(pkg: String, activity: String = "", title: String? = null, vararg texts: ScreenText) = ScreenPage(pkg, activity, title, texts.toList())
    private fun t(text: String, id: String = "", editable: Boolean = false) = ScreenText(text, if (id.isEmpty()) "" else "com.android.settings:id/$id", editable)
    private fun ScreenPage.hit(admin: Boolean = true, vpn: Boolean = true) = SettingsPageRules.recognize(this, vigil, admin, vpn)

    @Test fun pagesThatSwitchVigilOffAreCaughtInAnyLanguage() {
        val s = "com.android.settings"
        assertEquals(VigilPage.SETTINGS, page(s, "$s.SubSettings", "ShieldLark", t("ShieldLark verwenden")).hit())
        assertEquals(VigilPage.SETTINGS, page(s, "$s.applications.InstalledAppDetails", "Infos sur l'appli", t("Infos sur l'appli"), t("ShieldLark", "entity_header_title"), t("Forcer l'arrêt")).hit())
        assertEquals(VigilPage.SETTINGS, page(s, "$s.spa.SpaActivity", null, t("App info"), t("ShieldLark"), t("Force stop")).hit())
        assertEquals(VigilPage.SETTINGS, page("com.samsung.accessibility", "x", null, t("", "toolbar"), t("ShieldLark"), t("On")).hit())
        assertEquals(VigilPage.DEVICE_ADMIN, page(s, "$s.applications.specialaccess.deviceadmin.DeviceAdminAdd", null, t("ShieldLark", "admin_name")).hit())
        assertEquals(VigilPage.VPN, page("com.android.vpndialogs", "android.app.Dialog", null, t("ShieldLark"), ScreenText("ShieldLark Network Guard", "com.android.vpndialogs:id/session"), ScreenText("00:01", "com.android.vpndialogs:id/duration")).hit())
        assertEquals(VigilPage.UNINSTALL, page("com.google.android.packageinstaller", "com.android.packageinstaller.UninstallerActivity", null, t("ShieldLark")).hit())
    }

    @Test fun ordinarySettingsEmergencyPagesAndSetupStayOpen() {
        val s = "com.android.settings"
        assertNull("list of services", page(s, "$s.SubSettings", "Accessibility", t("Accessibility"), t("TalkBack"), t("Off"), t("ShieldLark"), t("On")).hit())
        assertNull("list where ShieldLark is the only app", page("com.samsung.accessibility", "$s.SubSettings", "Installed apps", t("Installed apps"), t("ShieldLark"), t("On")).hit())
        assertNull("list that starts with ShieldLark under its own heading", page("com.samsung.accessibility", "$s.SubSettings", "Installed apps", t("ShieldLark"), t("On"), t("TalkBack")).hit())
        assertNull("another app", page(s, "$s.applications.InstalledAppDetails", "App info", t("App info"), t("Chrome", "entity_header_title")).hit())
        assertNull("searching Settings", page(s, "x", null, t("ShieldLark", "search_src_text", editable = true), t("ShieldLark")).hit())
        assertNull("emergency", page(s, "$s.emergency.EmergencyDashboard", "Safety & emergency", t("Safety & emergency"), t("Emergency SOS")).hit())
        assertNull("Wi-Fi", page(s, "x", "Internet", t("Vigilant Wi-Fi")).hit())
        assertNull("dialer", page("com.google.android.dialer", "x", "ShieldLark", t("ShieldLark")).hit())
        assertNull("turning device admin on", page(s, "$s.DeviceAdminAdd", null, t("ShieldLark", "admin_name")).hit(admin = false))
        assertNull("another app's device admin", page(s, "$s.DeviceAdminAdd", null, t("Find Hub", "admin_name"), t("ShieldLark")).hit())
        assertNull("the question that starts the VPN", page("com.android.vpndialogs", "android.app.Dialog", null, t("ShieldLark"), ScreenText("wants to set up a VPN", "com.android.vpndialogs:id/warning")).hit())
        assertNull("another VPN", page("com.android.vpndialogs", "x", null, t("Other VPN"), ScreenText("Other", "com.android.vpndialogs:id/session")).hit())
        assertNull("updating ShieldLark", page("com.google.android.packageinstaller", "com.android.packageinstaller.PackageInstallerActivity", null, t("ShieldLark")).hit())
    }

    /* ── What is reported ── */

    private val on = PhoneState(true, true, true, true, webFilterWanted = true, webFilterNetwork = true)
    private fun WatchMemory.next(s: PhoneState, at: Long = 1_000) = WatchRules.compare(this, s, at)

    @Test fun onlyRealChangesAreReported() {
        val (first, m) = WatchMemory().next(on)
        assertEquals(listOf(ParentEvent.CONTROLS_ON), first)
        assertEquals(emptyList<ParentEvent>(), m.next(on).first)
        assertEquals(listOf(ParentEvent.ACCESSIBILITY_OFF), m.next(on.copy(accessibility = false)).first)
        assertEquals(listOf(ParentEvent.USAGE_ACCESS_OFF, ParentEvent.DEVICE_ADMIN_OFF), m.next(on.copy(usageAccess = false, deviceAdmin = false)).first)
        val (off, gone) = m.next(PhoneState(false, false, false, false, false, false))
        assertEquals("one message, not five", listOf(ParentEvent.CONTROLS_OFF), off)
        assertEquals(emptyList<ParentEvent>(), gone.next(PhoneState(false, false, false, false, false, false)).first)
        val (_, never) = WatchMemory().next(on.copy(deviceAdmin = false, accessibility = false))
        assertEquals("never on is not turned off", emptyList<ParentEvent>(), never.next(on.copy(deviceAdmin = false, accessibility = false)).first)
    }

    @Test fun aShortVpnDropIsNotReportedAndALongOneIsReportedOnce() {
        val down = on.copy(webFilterNetwork = false)
        var m = WatchMemory().next(on, 0).second
        var r = m.next(down, 60_000); assertEquals(emptyList<ParentEvent>(), r.first)
        assertEquals("back in time", emptyList<ParentEvent>(), r.second.next(on, 120_000).second.next(down, 900_000).first)
        m = r.second; r = m.next(down, 660_000); assertEquals(listOf(ParentEvent.WEB_FILTER_OFF), r.first)
        assertEquals(emptyList<ParentEvent>(), r.second.next(down, 5_000_000).first)
    }

    /** Airplane mode, a restart and the guard's own test are not "switched off"; Private DNS and a pause are. */
    @Test fun onlyARealGapInTheWebFilterReachesTheParent() {
        fun phone(s: GuardState) = on.copy(webFilterNetwork = FilterState(GuardStatus(s), s != GuardState.OFF, VpnState.DISCONNECTED).inPlace)
        fun after(s: GuardState): List<ParentEvent> {
            var m = WatchMemory().next(phone(GuardState.ACTIVE), 0).second; val out = ArrayList<ParentEvent>()
            for (i in 1..32) { val r = m.next(phone(s), i * 900_000L); out += r.first; m = r.second }
            return out
        }
        for (s in listOf(GuardState.ACTIVE, GuardState.NO_NETWORK, GuardState.CHECKING, GuardState.STARTING, GuardState.LOCKDOWN)) assertEquals("$s", emptyList<ParentEvent>(), after(s))
        for (s in listOf(GuardState.OFF, GuardState.PRIVATE_DNS, GuardState.PAUSED)) assertEquals("$s", listOf(ParentEvent.WEB_FILTER_OFF), after(s))
    }

    @Test fun theWebFilterTestIsNotAnsweredByTheGuardsOwnTest() {
        val name = FilterProbe.newName()
        assertTrue(FilterProbe.isProbe(name)); assertNotEquals(name, FilterProbe.newName())
        val self = SelfCheck { 7L }
        assertNull("the guard must pass this name on to the web filter check", self.answer(name, ByteArray(0)))
        assertFalse(FilterProbe.isProbe(self.newName()))
    }

    @Test fun repeatsAreHeldBack() {
        assertTrue(WatchRules.mayRepeat(null, 5)); assertFalse(WatchRules.mayRepeat(1_000, 2_000)); assertTrue(WatchRules.mayRepeat(1_000, 601_000)); assertTrue(WatchRules.mayRepeat(9_000, 1_000))
    }

    @Test fun phoneAndServerKnowTheSameEvents() {
        val ts = listOf(File("../server/src/routes/parental.ts"), File("server/src/routes/parental.ts")).firstOrNull { it.isFile } ?: return
        val server = Regex("^  ([A-Z_]+): \\[\"", RegexOption.MULTILINE).findAll(ts.readText()).map { it.groupValues[1] }.toSet()
        val phone = ParentEvent.entries.map { it.name }.toSet()
        assertEquals("the server knows a kind the phone does not", emptySet<String>(), server - phone)
        // New on the phone. A server without it answers "unknown event", and the phone then keeps it in its own log and goes on.
        assertEquals(emptySet<String>(), phone - server - setOf(ParentEvent.CLOCK_CHANGED.name))
        assertTrue("it.message == \"unknown event\"" in File("src/main/kotlin/app/vigil/security/parental/ParentalWatch.kt").readText())
    }

    /* ── Web filter status ── */

    @Test fun filteringIsShownOnlyWithProof() {
        fun s(a11y: Boolean = false, net: Boolean = true, seen: Boolean? = true, dns: Boolean = false, on: Boolean = true, plan: Boolean = true) = WebFilterRules.state(on, plan, a11y, net, seen, dns)
        assertEquals(WebFilterState.EVERY_APP, s())
        assertEquals("a guard that sees nothing is not filtering", WebFilterState.NOT_FILTERING, s(seen = false))
        assertEquals(WebFilterState.BROWSERS, s(seen = false, a11y = true))
        assertEquals(WebFilterState.CHECKING, s(seen = null))
        assertEquals("private DNS goes around it", WebFilterState.NOT_FILTERING, s(dns = true))
        assertEquals(WebFilterState.BROWSERS, s(net = false, a11y = true)); assertEquals(WebFilterState.OFF, s(on = false)); assertEquals(WebFilterState.NOT_IN_PLAN, s(plan = false))
    }
}
