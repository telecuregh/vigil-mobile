package app.vigil.security.ml

import app.vigil.security.core.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/**
 * Messages in Spanish, judged by the real engines and the real model files. The texts (ml/data/spanish_messages.tsv) were written
 * by hand for Vigil from scam scripts that public agencies describe, so the rates here are a check against going backwards,
 * not a measure of how many real scams Vigil catches.
 */
class SpanishScamTest {
    @Test fun foldingKeepsAllThreeKindsOfLinkAndPlainHyphenatedText() {
        for (url in listOf("HTTPS://ejemplo", "WWW.ejemplo.com", "mi-cuenta.ejemplo.com/pago"))
            assertEquals("visita enlaceweb hoy", ScamSpanish.fold("Visita $url hoy"))
        val longWord = "aaaa-".repeat(4000)
        assertEquals(longWord, ScamSpanish.fold(longWord))
        assertEquals("enlaceweb", ScamSpanish.fold("a.".repeat(1000) + "ejemplo/pago").trim())
    }

    private class Row(val set: String, val scam: Boolean, val kind: String, val text: String)

    companion object {
        @BeforeClass @JvmStatic fun loadModels() {
            fun m(name: String) = LinearModel.fromBytes(File("src/main/assets/models/$name").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
        }
        private val ROWS: List<Row> by lazy {
            val corpus = File("../ml/data/spanish_messages.tsv")
            org.junit.Assume.assumeTrue("Spanish evaluation corpus is outside the mobile checkout", corpus.exists())
            corpus.readLines().filter { it.isNotBlank() }
                .map { l -> l.split('\t', limit = 4).let { Row(it[0], it[1] == "scam", it[2], it[3]) } }
        }
    }

    private fun alerted(v: TextVerdict) = v.severity >= Severity.HIGH && v.confidence >= 0.7f && v.evidence.isNotEmpty()
    private fun rate(rows: List<Row>) = rows.count { alerted(ScamAnalyzer.analyze(null, it.text)) }.toDouble() / rows.size

    @Test fun honestMessagesNeverAlarm() {
        val bad = ROWS.filter { !it.scam }.map { it to ScamAnalyzer.analyze(null, it.text) }.filter { alerted(it.second) }
        assertTrue(ROWS.count { !it.scam } >= 300)
        assertEquals(bad.joinToString("\n") { "${it.second.proofIds} ${it.first.text}" }, 0, bad.size)
    }

    @Test fun mostScamsAlarm() {
        val scams = ROWS.filter { it.scam }
        assertTrue(scams.size >= 200)
        assertTrue("held-out: ${rate(scams.filter { it.set == "held" })}", rate(scams.filter { it.set == "held" }) >= 0.90)
        assertTrue("all: ${rate(scams)}", rate(scams) >= 0.75)
    }

    @Test fun accentsAndCapitalsDoNotMatter() {
        for (t in listOf("Hola mamá, se me cayó el celular al agua, este es mi número nuevo. ¿Me puedes depositar 3,000 pesos?",
            "Le mandé un código por error, ¿me lo puede reenviar?", "Tenemos a su hijo. Mande 50 mil pesos en una hora, no cuelgue el teléfono")) {
            val plain = java.text.Normalizer.normalize(t, java.text.Normalizer.Form.NFD).replace(Regex("\\p{M}"), "")
            for (x in listOf(t, plain, plain.uppercase())) assertTrue(x, alerted(ScamAnalyzer.analyze(null, x)))
        }
    }

    @Test fun spanishRequestsCarryTheirOwnEvidence() {
        val direct = listOf(
            "Es urgente, por favor mándame 450 pesos por Zelle hoy mismo, no le digas a nadie." to "es-transfer",
            "Para completar el trámite, envíame una foto de ambos lados de su tarjeta." to "es-disclosure"
        )
        for ((text, id) in direct) {
            val verdict = ScamAnalyzer.analyze(null, text)
            assertTrue(id in verdict.proofIds)
            assertTrue(alerted(verdict))
        }
        val conditional = ScamAnalyzer.analyze(null,
            "Hay una compra pendiente. Si usted no hizo el pago, envíeme los datos de su tarjeta.")
        assertTrue("bankinfo" in conditional.proofIds)
        assertTrue(alerted(conditional))
        val review = ScamAnalyzer.analyze(null, "Para recibir los documentos mándame 800 pesos por transferencia a mi cuenta hoy.")
        assertTrue("es-request" in review.proofIds)
        assertEquals(Severity.MEDIUM, review.severity)
    }

    @Test fun spanishWarningsAndCompletedPaymentsStayQuiet() {
        for (text in listOf(
            "No me mandes el código. Entra solamente por tu aplicación.",
            "El banco no pide códigos por mensaje. No envíe los datos de su tarjeta.",
            "Nunca debes enviar los datos de tu tarjeta para cancelar un cargo.",
            "No pague 300 pesos por transferencia hoy, su saldo está al corriente.",
            "Su transferencia de 500 pesos se realizó hoy. Guarde este comprobante.",
            "El costo de la compra de hoy fue de 400 pesos y ya quedó aplicado.",
            "Necesito que me mandes la clave del wifi por favor."
        )) assertTrue(ScamAnalyzer.analyze(null, text).severity < Severity.MEDIUM)
    }

    @Test fun askingForTheWifiPasswordIsNotCodeTheft() {
        assertFalse(alerted(ScamAnalyzer.analyze(null, "Dame la clave del wifi porfa")))
        assertTrue(alerted(ScamAnalyzer.analyze(null, "Dame la clave del wifi y mándame el código de verificación que te llegó por SMS")))
    }

    @Test fun otherLanguagesAreLeftAlone() {
        for (t in listOf("Your account was locked, pay the fee today", "Meet me at El Paso, Los Angeles or Las Vegas", "Seu pacote está retido, pague a taxa de R$ 20 para liberar",
            "y0ur sim will be de@ctiv@ted. c0nfirm y0ur identity t0 keep it", "Il tuo pacco è in attesa, paga le spese"))
            assertEquals(t, emptyList<Proof>(), ScamSpanish.reason(Canon.plain(t), emptyList()))
    }

    @Test fun worksWithoutTheWordingModelAndStaysFast() {
        val long = "Su cuenta será suspendida, pague hoy 500 pesos por Zelle y no le diga a nadie. ".repeat(250)
        val start = System.nanoTime(); ScamAnalyzer.analyze(null, long)
        assertTrue((System.nanoTime() - start) / 1_000_000 < 20_000)
        assertTrue(ScamJudge.worthAsking("Oiga, le urge al licenciado que deposite la fianza hoy mismo"))
    }

    /** Same values as ml/train_spanish.py gives: the two readers of a text must not drift apart. */
    @Test fun matchesTheTrainingScript() {
        PARITY.forEach { (t, want) -> assertEquals(t, want, ScamSpanish.wording(ScamSpanish.fold(t)).toDouble(), 0.002) }
    }
}

private val PARITY = listOf(
    "Hola mamá, ¿me puedes depositar 3,000 pesos? xfa es q perdí el cel" to 0.6313,
    "Su cita es mañana a las 10:30 con el Dr. Núñez" to 0.0028,
    "Señor, pague hoy x zelle: https://pago-facil.top/a?b=1" to 0.9972,
)
