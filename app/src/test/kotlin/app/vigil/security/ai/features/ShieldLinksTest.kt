package app.vigil.security.ai.features

import app.vigil.security.i18n.Catalog
import app.vigil.security.i18n.Translator
import app.vigil.security.malware.AppCheck
import app.vigil.security.malware.AppLevel
import app.vigil.security.radar.StalkerwareScanner
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.util.Locale

class ShieldLinksTest {
    private val routes = ("protect proof scan sensor_vision cases log screening callerid links email payment receipt scam_intel deepfake deepfake_shield ai_gateway " +
        "privacy ransomware honeypot breach hacked_sites identity look safe_share motion app_check filescan live_traffic vpn browser threat_intel baseline guardian").split(' ')

    @Test fun everyShieldFeatureHasOneLink() = assertEquals(routes.sorted(), ShieldLinks.all.map { it.route }.sorted())

    @Test fun onlyHarmlessSwitchesGoOffWithoutTheScreen() = assertEquals(setOf("vpn:mobile", "threat_intel:kev"),
        ShieldLinks.all.flatMap { f -> f.switches.filter { it.turnOff != null }.map { "${f.route}:${it.key}" } }.toSet())

    @Test fun namesAreSmallLetters() = ShieldLinks.all.forEach { f ->
        (f.names + f.switches.flatMap { it.names } + f.actions.flatMap { it.names }).forEach { assertEquals(f.route, it.lowercase(), it) }
    }

    @Test fun ordersReachTheRightPlace() {
        fun p(s: String) = FeatureBrain.ask(s)?.let { "${it.verb} ${it.route}:${it.key}" }
        assertEquals("RUN live_traffic:rates", p("check my network traffic"))
        assertEquals("ON motion:snatch", p("Turn on snatch lock"))
        assertEquals("OFF vpn:ads", p("turn the ad blocker off"))
        assertEquals("RUN app_check:all", p("scan all my apps") ?: p("scan all apps"))
        assertEquals("RUN baseline:check", p("check for changes"))
        assertEquals("ON scam_intel:romance", p("enable romance scam checks"))
        assertEquals("ON scam_intel:lottery", p("turn on lottery scam checks"))
        assertEquals("RUN sensor_vision:thermal", p("start the thermal camera"))
        // Reading mail and ordinary questions stay with the assistant.
        for (s in listOf("check my email", "read my email", "check my messages", "what is a scam")) assertNull(s, FeatureBrain.ask(s))
    }

    // ── A listed spy app is never named or counted in an answer, which may be read out loud ──

    private fun finding(level: AppLevel, spying: Boolean = false, pkg: String = "a.b") =
        AppCheck.Finding(pkg, "SecretSpy", level, "", emptyList(), finished = true, fromStore = false, spying = spying)

    @Test fun allAppsAnswer() {
        fun r(vararg f: AppCheck.Finding) = ShieldPhone.allApps(AppCheck.Report(1, 40, 0, f.toList(), "2026-12-01"), setOf("known"))
        val spy = r(finding(AppLevel.KNOWN_HARMFUL, spying = true))
        assertEquals(Outcome.NeedsYou(ShieldKit.PRIVATE, "app_check"), spy)
        assertTrue(r() is Outcome.Done)
        assertTrue(r(finding(AppLevel.BEHAVES_LIKE_HARMFUL, pkg = "known")) is Outcome.Done)
        val bad = r(finding(AppLevel.KNOWN_HARMFUL))
        assertTrue(bad is Outcome.NeedsYou && "1 known harmful" in bad.text && "SecretSpy" !in bad.text)
    }

    @Test fun spyScanAnswer() {
        fun t(category: String, pkg: String = "a.b") = StalkerwareScanner.AppThreat(pkg, "SecretSpy", StalkerwareScanner.ThreatLevel.SUSPICIOUS, category, emptyList())
        fun r(list: String, vararg x: StalkerwareScanner.AppThreat) = StalkerwareScanner.ScanResult(x.toList(), 50, false, emptyList(), 1, 1, listDate = list)
        assertTrue(ShieldKit.spyScan(r("2026-12-01"), emptySet()) is Outcome.Done)
        assertTrue(ShieldKit.spyScan(r("2026-12-01", t("behavioral", "known")), setOf("known")) is Outcome.Done)
        assertTrue("names were not compared" in ShieldKit.spyScan(r(""), emptySet()).text)
    }

    private val es by lazy { Catalog.parse((File("src/main/assets/i18n/es.json").takeIf { it.exists() } ?: File("app/src/main/assets/i18n/es.json")).readText()) }

    @Test fun answersComeOutInSpanish() {
        val t = Translator(es, Locale.forLanguageTag("es-US"))
        val r = StalkerwareScanner.ScanResult(emptyList(), 50, false, emptyList(), 1, 1, listDate = "2026-12-01")
        assertEquals("Apps revisadas: 50. No se encontró nada sospechoso. Eso no prueba que el teléfono esté limpio.", t.tr(ShieldKit.spyScan(r, emptySet()).text))
        assertEquals("Enlaces revisados en los últimos 7 días: 3", t.tr(ShieldKit.count("Links checked in the last 7 days", 3).text))
        assertEquals("Esto necesita el plan Premium o uno superior.", t.tr("This needs the Premium plan or higher."))
        assertEquals("Detenido: Filtrado de llamadas y Network Guard", t.tr("Stopped: Call screening and Network Guard"))
        assertEquals("Network Guard: Desactivado", t.tr("Network Guard: Off"))
        assertEquals("Pausa bancaria: desactivada", t.tr("Bank pause: Switched off"))
        assertEquals("La IA de ShieldLark lee mensajes en este teléfono.", t.tr("ShieldLark's AI reads messages on this phone."))
    }

    @Test fun recoveryInSpanish() {
        val t = Translator(es, Locale.forLanguageTag("es-US"))
        val report = app.vigil.security.guardian.SelfCare.Report(listOf("Email screening is scheduled",
            "Message model passed both local checks"),0,3,0)
        assertEquals("El análisis del correo está programado\nEl modelo de mensajes pasó ambas pruebas locales\nTengo 3 ejemplos de mensajes locales.",t.tr(report.summary()))
        val ask = app.vigil.security.i18n.AskLanguage.parse(File("src/main/assets/i18n/ask-es.json").readText())
        assertEquals("repair",FeatureBrain.ask(ask.toEnglish("Revisa y repara"))?.key)
    }

    @Test fun labelsAreInSpanish() {
        assertEquals(emptyList<String>(), ShieldLinks.all.flatMap { l -> l.switches.map { it.label } + l.actions.map { it.label } }.filter { it !in es.exact })
    }
}
