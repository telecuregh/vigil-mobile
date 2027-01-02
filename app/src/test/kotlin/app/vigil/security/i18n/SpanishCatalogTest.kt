package app.vigil.security.i18n

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.Locale

/** Checks the shipped Spanish file itself: every entry, not a sample. */
class SpanishCatalogTest {
    private fun asset(name: String) = File("src/main/assets/i18n/$name").takeIf { it.exists() } ?: File("app/src/main/assets/i18n/$name")
    private val catalog by lazy { Catalog.parse(asset("es.json").readText()) }
    private val t by lazy { Translator(catalog, Locale.forLanguageTag("es-US")) }
    private val hole = Regex("\\{\\d+\\}")

    @Test fun everyTranslationKeepsEveryPlaceholder() {
        val json = kotlinx.serialization.json.Json.parseToJsonElement(asset("es.json").readText()) as kotlinx.serialization.json.JsonObject
        val text = json["text"] as kotlinx.serialization.json.JsonObject
        assertTrue(text.size > 1_000)
        val wrong = text.entries.filter { (k, v) ->
            val out = (v as kotlinx.serialization.json.JsonPrimitive).content
            out.isBlank() || hole.findAll(k).map { it.value }.toSet() != hole.findAll(out).map { it.value }.toSet()
        }
        assertEquals(emptyList<String>(), wrong.map { it.key })
    }

    @Test fun webAddressesPhoneNumbersAndCodesAreUnchanged() {
        val keep = Regex("https?://\\S+|\\b[\\w-]+\\.(?:gov|com|org|net|uk|gh)\\b(?:/[\\w/.-]*)?|\\b\\d{3}[- ]\\d{3}[- ]\\d{4}\\b|\\b1-\\d{3}-\\d{3}-\\d{4}\\b|\\b911\\b|\\b988\\b")
        val json = kotlinx.serialization.json.Json.parseToJsonElement(asset("es.json").readText()) as kotlinx.serialization.json.JsonObject
        val wrong = (json["text"] as kotlinx.serialization.json.JsonObject).entries.filter { (k, v) ->
            val out = (v as kotlinx.serialization.json.JsonPrimitive).content
            keep.findAll(k).any { it.value.trimEnd('.', '/') !in out }
        }
        assertEquals(emptyList<String>(), wrong.map { it.key })
    }

    @Test fun termsAreAllTranslated() {
        assertEquals(emptyList<String>(), catalog.terms.filter { it !in catalog.exact && !hole.containsMatchIn(it) })
        assertEquals(catalog.terms.count { hole.containsMatchIn(it) }, catalog.phrases.size)
    }

    private fun check(vararg pairs: Pair<String, String>) = pairs.forEach { (en, es) -> assertEquals(es, t.tr(en)) }

    @Test fun realAlertsComeOutInSpanish() = check(
        "Suspicious SMS from +1 555 010 0199" to "SMS sospechoso de +1 555 010 0199",
        "Suspicious WhatsApp message from Ana" to "Mensaje de WhatsApp sospechoso de Ana",
        "ShieldLark blocked a call" to "ShieldLark bloqueó una llamada",
        "High risk" to "Alto riesgo",
        "Tap to resume Call screening and Download checks" to "Toque para reanudar: Filtrado de llamadas y Revisión de descargas",
        "ShieldLark is no longer your call screening app, so calls are not being checked. Tap to fix it." to
            "ShieldLark ya no es su app de filtrado de llamadas, así que las llamadas no se están revisando. Toque para corregirlo.",
        "A scam message from +1 555 010 0199 was followed 6 minutes later by a new accessibility service for QuickHelp." to
            "Un mensaje de estafa de +1 555 010 0199; 6 minutos después, un nuevo servicio de accesibilidad para QuickHelp.",
        "Says it's from the IRS and demands payment and threatens you. Government agencies never ask for payment that way." to
            "Dice ser del IRS y exige un pago y lo amenaza. Las agencias del gobierno nunca piden pagos de esa forma.",
        "Do not send money. Check with the company using the number on its real website or on your card." to
            "No envíe dinero. Consulte a la empresa con el número de su sitio web real o el de su tarjeta.",
    )

    @Test fun namesInsideAWarningStayAsTheyAre() = check(
        // "Home" and "Family" are Vigil labels too, but here they are how somebody saved a contact.
        "Call Home on the number you saved before you pay or change anything. Don't use a number from the message." to
            "Llame a Home al número que usted guardó antes de pagar o cambiar algo. No use un número del mensaje.",
        "Suspicious SMS from your contact Family" to "SMS sospechoso de su contacto Family",
        "The message comes from an account named \"High risk\", and a name can be copied by anyone." to
            "El mensaje viene de una cuenta llamada \"High risk\", y cualquiera puede copiar un nombre.",
    )

    @Test fun aMessageIsShownExactlyAsItWasSent() {
        val scam = "This is the IRS. Do not send money. Call your bank. High risk"
        assertEquals(scam, t.tr(Raw.mark(scam)))
    }

    @Test fun nothingThatWarnsIsLeftHalfEnglish() {
        val left = listOf("Do not", "Don't", "never ", "scam", "ShieldLark can't", "Call the", "Hang up")
        val quoted = Regex("\"[^\"]*\"") // the words on an English web page's own button stay English
        val wrong = catalog.exact.values.map { quoted.replace(it, "") }.filter { v -> left.any { Regex("(?<![\\w'])" + Regex.escape(it) + "\\b").containsMatchIn(v) } }
        assertEquals(emptyList<String>(), wrong)
    }
}
