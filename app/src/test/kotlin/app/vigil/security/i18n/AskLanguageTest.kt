package app.vigil.security.i18n

import app.vigil.security.ai.AskRouting
import app.vigil.security.ai.AssistantIntents
import app.vigil.security.ai.AssistantPlan
import app.vigil.security.ai.AssistantPlan.Kind
import app.vigil.security.ai.PersonalAi
import app.vigil.security.knowledge.KnowledgeSearch
import app.vigil.security.knowledge.PackCheck
import app.vigil.security.knowledge.PackVerifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Questions in Spanish, the way people type them (often without accents), against the knowledge the app ships. */
class AskLanguageTest {
    private fun asset(name: String) = listOf("src/main/assets/$name", "app/src/main/assets/$name").map(::File).first { it.exists() }
    private val ask = AskLanguage.parse(asset("i18n/ask-es.json").readText())
    private val knowledge = KnowledgeSearch((PackVerifier.checkSeed(asset("knowledge/seed.json").readBytes()) as PackCheck.Accepted).pack.playbooks)
    private fun route(q: String) = AssistantPlan.tools(ask.toEnglish(q), false) { knowledge.search(it, "US") }

    @Test fun smartDeviceCredentialQuestionsInSpanish() {
        for (q in listOf("contraseña de fábrica", "credenciales de fábrica", "contraseñas predeterminadas"))
            assertEquals("iot", app.vigil.security.ai.FeatureGuide.find(ask.toEnglish(q))?.route)
    }

    @Test fun spanishQuestionsFindTheRightPlaybook() {
        val cases = mapOf(
            "¿Qué es el phishing?" to "scam-phishing",
            "¿Cómo reporto una estafa?" to "howto-report-scam",
            "donde denuncio una estafa" to "howto-report-scam",
            "Mi jefe me pide comprar tarjetas de regalo" to "scam-gift-card",
            "Me llegó un mensaje de un peaje sin pagar" to "scam-unpaid-toll",
            "Me robaron el celular, ¿qué hago?" to "incident-phone-stolen",
            "perdi mi telefono" to "incident-phone-stolen",
            "Me hackearon la cuenta de Facebook" to "incident-account-hacked",
            "hackearon mi whatsapp" to "incident-account-hacked",
            "Le envié dinero a un estafador, ¿cómo recupero mi dinero?" to "incident-paid-scammer",
            "¿Qué es la autenticación de dos factores?" to "topic-two-factor",
            "Me piden el código de verificación" to "scam-verification-code",
            "Me amenazan con publicar mis fotos íntimas" to "scam-sextortion",
            "¿Qué es la web oscura?" to "topic-dark-web",
            "robaron mi identidad" to "incident-identity-stolen",
            "¿Cómo congelo mi crédito?" to "howto-freeze-credit",
            "Me clonaron el chip, ¿qué hago?" to "incident-sim-swapped",
            "¿Qué es un keylogger?" to "term-keylogger",
            "estafa de número equivocado" to "scam-wrong-number",
            "¿Es seguro el wifi público?" to "topic-wifi",
            "Me llegó un mensaje de un paquete que no se pudo entregar" to "scam-package-delivery",
            "estafa romántica" to "scam-romance",
        )
        val wrong = cases.mapNotNull { (q, id) ->
            val r = route(q); val got = r.hits.firstOrNull()?.playbook?.id ?: r.playbookId ?: r.kind.name
            if (got == id) null else "$q -> \"${ask.toEnglish(q)}\" gave $got, not $id"
        }
        assertEquals("", wrong.joinToString("\n"))
    }

    @Test fun spanishCommandsReachThePhonesOwnTools() {
        assertEquals("show alerts", ask.toEnglish("Mostrar alertas"))
        assertEquals("protection gaps", ask.toEnglish("Protecciones desactivadas"))
        assertEquals("daily briefing", ask.toEnglish("Resumen diario"))
        assertEquals(AssistantIntents.Intent.VPN_STATUS, AssistantIntents.classify(ask.toEnglish("¿Está conectada la VPN?")))
        assertEquals(Kind.NEWEST, route("¿Cuáles son las últimas estafas?").kind)
        assertEquals(AskRouting.PhoneFact.ATTACK, AskRouting.phoneFact(ask.toEnglish("¿Estoy bajo ataque?")))
        assertEquals(AskRouting.PhoneFact.CHANGES, AskRouting.phoneFact(ask.toEnglish("¿Qué cambió en mi teléfono?")))
        assertEquals(AskRouting.PhoneFact.MONEY, AskRouting.phoneFact(ask.toEnglish("¿Quién me pidió dinero?")))
        assertEquals(AskRouting.PhoneFact.NUMBER, AskRouting.phoneFact(ask.toEnglish("¿Es seguro este número: +1 555 010 0199?")))
        assertEquals("+15550100199", AskRouting.numberIn(ask.toEnglish("¿Es seguro el número +1 555 010 0199?")))
    }

    @Test fun aPastedMessageIsNeverTouched() {
        val body = "Hola mamá, este es mi número nuevo. ¿Me envías $500 por Zelle? No llames."
        for (opener in listOf("Revisar mensaje:", "revise este mensaje:", "¿Es una estafa?:")) {
            val q = ask.toEnglish("$opener $body")
            assertEquals(body, AssistantPlan.pastedBody(q))
            assertTrue(PersonalAi.isInput(q))
        }
        assertTrue(PersonalAi.isInput(ask.toEnglish("Revisar enlace: https://example.test/Entrar")))
        assertTrue("https://example.test/Entrar" in ask.toEnglish("Revisar enlace: https://example.test/Entrar"))
    }

    @Test fun otherTextIsPassedOnAsItWasTyped() {
        for (q in listOf("Escribe un poema sobre la lluvia en primavera", "What is phishing?", "https://example.test/a", "", "???")) assertEquals(q, ask.toEnglish(q))
        val q = "¿Qué es el phishing?"
        assertEquals(q, ask.original(ask.toEnglish(q)))
        val address = "https://Bank-Login.example.test/SSL?next=Https"
        assertTrue(address in ask.toEnglish("¿Es seguro este enlace? $address"))
        assertEquals("something else", ask.original("something else"))
    }
}
