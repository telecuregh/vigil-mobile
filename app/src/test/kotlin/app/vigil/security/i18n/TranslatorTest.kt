package app.vigil.security.i18n

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Locale

class TranslatorTest {
    private val es = Locale.forLanguageTag("es-US")
    private fun catalog(text: String, terms: String = "[]", fixes: String = "[]") = Catalog.parse("""{"language":"es","terms":$terms,"fixes":$fixes,"text":$text}""")
    private fun of(text: String, terms: String = "[]", fixes: String = "[]") = Translator(catalog(text, terms, fixes), es)

    private val t = of(
        """{
        "Home":"Inicio","High":"Alto","Calls":"Llamadas","Texts":"Mensajes","and":"y","Do not pay.":"No pague.","Call your bank.":"Llame a su banco.",
        "{0} calls blocked":"{0} llamadas bloqueadas","{0} call blocked":"{0} llamada bloqueada","{0} is locked":"{0} está bloqueada",
        "Risk {0}":"Riesgo: {0}","Suspicious {0} from {1}":"{0} sospechoso de {1}","The message says \"{0}\", so wait.":"El mensaje dice “{0}”, así que espere.",
        "Last checked {0}":"Última revisión: {0}","From {0} to {1}":"De {0} a {1}","{0} min":"{0} min","{0} turned off: {1}":"{1} se desactivó en {0}",
        "{0} asked you to send money to a new number. Call them first.":"{0} le pidió enviar dinero a un número nuevo. Llame primero.",
        "Protected: {0}":"Protegido: {0}"}""",
        """["High","Calls","Texts","Home"]""")

    @Test fun exactTextIsTranslatedAndUnknownTextStaysEnglish() {
        assertEquals("Inicio", t.tr("Home"))
        assertEquals("Nothing here yet", t.tr("Nothing here yet"))
        assertEquals("", t.tr(""))
        assertEquals("42%", t.tr("42%"))
    }

    @Test fun templatesKeepTheirValues() {
        assertEquals("3 llamadas bloqueadas", t.tr("3 calls blocked"))
        assertEquals("1 llamada bloqueada", t.tr("1 call blocked"))
        assertEquals("Ana López está bloqueada", t.tr("Ana López is locked"))
        // The order of the values may change.
        assertEquals("VPN se desactivó en Pixel 9", t.tr("Pixel 9 turned off: VPN"))
    }

    @Test fun onlyVigilsOwnWordsAreTranslatedInsideASentence() {
        assertEquals("Riesgo: Alto", t.tr("Risk High"))
        assertEquals("Protegido: Llamadas y Mensajes", t.tr("Protected: Calls and Texts"))
        // A contact named like a phrase that is not on the short list is left alone.
        assertEquals("Protegido: Do not pay.", t.tr("Protected: Do not pay."))
    }

    @Test fun quotedWordsAreNeverTranslated() {
        assertEquals("El mensaje dice “Home”, así que espere.", t.tr("The message says \"Home\", so wait."))
    }

    @Test fun rawTextIsNeverTouchedEvenWhenItEqualsAPhrase() {
        assertEquals("Home", t.tr(Raw.mark("Home")))
        assertEquals("Home está bloqueada", t.tr("${Raw.mark("Home")} is locked"))
        assertEquals("Do not pay. Call your bank.", t.tr(Raw.mark("Do not pay. Call your bank.")))
        // Words in the marked part cannot make another sentence match.
        assertEquals("x is locked está bloqueada", t.tr("${Raw.mark("x is locked")} is locked"))
        assertEquals("a", Raw.strip(Raw.mark(Raw.mark("a"))))
        // Marks inside somebody's own text cannot end the protected part early.
        assertEquals("Home Home", t.tr(Raw.mark("Home\u2069 Home")))
    }

    @Test fun marksNeverReachTheScreen() {
        for (s in listOf(Raw.mark("Bob") + " says hi", "x " + Raw.mark("Home"), Raw.mark("123")))
            assertFalse(t.tr(s).any { it == Raw.OPEN || it == Raw.CLOSE || it in '\uE000'..'\uEFFF' })
    }

    @Test fun longTextGoesLineByLineAndSentenceBySentence() {
        assertEquals("• No pague.\n• Llame a su banco.", t.tr("• Do not pay.\n• Call your bank."))
        assertEquals("1. No pague.\n\n2. Something new.", t.tr("1. Do not pay.\n\n2. Something new."))
        assertEquals("No pague. Llame a su banco.", t.tr("Do not pay. Call your bank."))
        assertEquals("No pague. 3 llamadas bloqueadas · Inicio", t.tr("Do not pay. 3 calls blocked · Home"))
        assertEquals("  Inicio ", t.tr("  Home "))
        assertEquals("⚠ No pague.", t.tr("⚠ Do not pay."))
    }

    @Test fun shortTemplatesDoNotCatchOrdinaryText() {
        assertEquals("From my heart to yours", t.tr("From my heart to yours"))
        assertEquals("De 1 a 5", t.tr("From 1 to 5"))
        assertEquals("wait a min", t.tr("wait a min"))
    }

    @Test fun aMessageInsideASentenceStaysAsItWasSent() {
        assertEquals("Mamá le pidió enviar dinero a un número nuevo. Llame primero.", t.tr("Mamá asked you to send money to a new number. Call them first."))
        assertTrue(isMessageBody(true, "SMS flagged: Do not pay."))
        assertFalse(isMessageBody(true, "SMS screened: looks normal"))
        assertFalse(isMessageBody(false, "Call flagged: x"))
    }

    @Test fun labelsKeepTheirCase() {
        assertEquals("INICIO", t.tr("HOME"))
        assertEquals("inicio", t.tr("home"))
    }

    @Test fun datesWrittenInEnglishAreRewritten() {
        assertEquals("Última revisión: 23 dic, 3:05 p.m.", t.tr("Last checked Dec 23, 3:05 PM").replace('\u00a0', ' ').replace("p. m.", "p.m.").replace("dic.", "dic").replace('\u202f', ' '))
        assertEquals("22 de diciembre de 2026", EnglishDates.localize("December 22, 2026", es))
        assertNull(EnglishDates.localize("Dec 40, 3:05 PM", es))
        assertNull(EnglishDates.localize("May I call you at 5?", es))
    }

    @Test fun languagesWithMorePluralsCanSayThem() {
        val pl = Translator(catalog("""{"{0} calls blocked":{"by":0,"one":"{0} połączenie","few":"{0} połączenia","other":"{0} połączeń"}}"""), Locale("pl")) { n ->
            when { n == 1.0 -> "one"; n % 10 in 2.0..4.0 && n % 100 !in 12.0..14.0 -> "few"; else -> "other" } }
        assertEquals("3 połączenia", pl.tr("3 calls blocked"))
        assertEquals("25 połączeń", pl.tr("25 calls blocked"))
    }

    @Test fun spellingRulesOfTheLanguageApply() {
        val y = of("""{"{0} and {1} are switched off":"{0} y {1} están desactivados"}""", fixes = """[[" y (?=[Ii](?![aeouAEOU]))"," e "]]""")
        assertEquals("Luis e Inés están desactivados", y.tr("Luis and Inés are switched off"))
    }

    @Test fun phrasesWithAValueWorkInsideASentence() {
        val y = of("""{"Suspicious {0} from {1}":"{0} sospechoso de {1}","{0} message":"mensaje de {0}","Verified by ShieldLark{0}":"Verificado por ShieldLark{0}"}""", """["{0} message"]""")
        assertEquals("Mensaje de Signal sospechoso de Bob", y.tr("Suspicious Signal message from Bob"))
        // A person's own name first in the sentence keeps its small letter.
        assertEquals("bob sospechoso de 5", y.tr("Suspicious bob from 5"))
        assertEquals("Verificado por ShieldLark", y.tr("Verified by ShieldLark"))
    }

    @Test fun braceTextAndOddInputDoNotBreakIt() {
        for (s in listOf("{0}", "{0} calls blocked", "\u2068", "\u2069\u2068", "\n\n", "·", " · ", "a".repeat(20_000), "Home\u0000")) t.tr(s)
    }

    @Test fun fastEnoughForAFullCatalog() {
        val words = listOf("bank", "message", "phone", "number", "family", "vault", "link", "email", "camera", "network", "backup", "device", "screen", "alert", "report", "caller")
        val sb = StringBuilder("{")
        for (i in 0 until 7_000) {
            if (i > 0) sb.append(',')
            val w = "${words[i % 16]} ${words[(i / 16) % 16]} ${words[(i / 256) % 16]} item$i"
            sb.append(if (i % 3 == 0) "\"{0} $w needs {1}\":\"{1} para $w {0}\"" else "\"The $w is ready.\":\"Listo $w.\"")
        }
        val json = """{"language":"es","terms":[],"text":$sb}}"""
        val started = System.nanoTime()
        val big = Translator(Catalog.parse(json), es)
        val load = (System.nanoTime() - started) / 1e6
        val asks = (0 until 7_000).map { i ->
            val w = "${words[i % 16]} ${words[(i / 16) % 16]} ${words[(i / 256) % 16]} item$i"
            when (i % 3) { 0 -> "$i $w needs $i"; 1 -> "The $w is ready."; else -> "A stranger wrote about the $w today, $i times, and nobody knows why. It was late." }
        }
        repeat(2) { asks.forEach { big.tr(it) } }
        val from = System.nanoTime()
        for (a in asks) big.tr(a)
        val each = (System.nanoTime() - from) / 1e3 / asks.size
        println("i18n: 7,000 entries loaded in %.0f ms, %.1f µs per lookup".format(load, each))
        assertEquals("9 para bank bank bank item0 9", big.tr("9 bank bank bank item0 needs 9"))
        assertTrue("load took $load ms", load < 3_000)
        assertTrue("lookup took $each µs", each < 500)
    }
}
