package app.vigil.security.train

import app.vigil.security.ml.ModelRules
import app.vigil.security.train.ExampleRules.Outcome
import app.vigil.security.ui.HelpWords
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64
import java.util.UUID

class ExampleShareTest {
    @Test fun theBodyIsWhatWasAgreedAndNothingElse() {
        val e = ExampleRules.make(1, "SMS", "Your card is locked, call us now", "es", 1, 167)!!
        val o = Json.parseToJsonElement(ExampleRules.body(e)).jsonObject
        assertEquals(listOf("id", "delete_key", "label", "channel", "lang", "text", "model", "app", "consent"), o.keys.toList())
        java.io.File("build/example.json").writeText(ExampleRules.body(e))
        assertEquals(4, UUID.fromString(e.id).version()); assertEquals(32, Base64.getUrlDecoder().decode(e.delete_key).size); assertFalse('=' in e.delete_key)
        assertEquals("scam", e.label); assertEquals("safe", ExampleRules.make(0, "SMS", "hello", "en", 1, 1)!!.label); assertEquals("en", e.lang); assertEquals(1, o["consent"]!!.jsonPrimitive.int)
        val two = ExampleRules.make(1, "SMS", "Your card is locked, call us now", "es", 1, 167)!!; assertNotEquals(e.id, two.id); assertNotEquals(e.delete_key, two.delete_key)
    }
    @Test fun emptyTextIsNotSent() { assertNull(ExampleRules.make(1, "SMS", " \n\t\u0000 ", "en", 1, 1)); assertNull(ExampleRules.make(2, "SMS", "hello", "en", 1, 1)) }
    @Test fun channelsAndLanguages() {
        assertEquals(listOf("sms", "chat", "email", "call", "other", "other"), listOf("SMS", "MESSAGE", "EMAIL", "CALL", "TRAIN", "LINK").map(ExampleRules::channel))
        val es = "Su paquete no pudo ser entregado, pague la tarifa hoy mismo"
        assertEquals(listOf("es", "xx", "xx"), listOf("es", "en", "fil").map { ExampleRules.lang(es, it) })
    }
    @Test fun longTextIsCutWithoutBreakingACharacter() {
        val t = ExampleRules.fit("a".repeat(1499) + "\uD83D\uDE00 end"); assertEquals(1499, t.length)
        assertEquals("ab", ExampleRules.fit("a\uD83Db")); assertEquals("a b", ExampleRules.fit(" a\nb\u0007 ")); assertEquals("ok \uD83D\uDE00", ExampleRules.fit("ok \uD83D\uDE00"))
    }
    @Test fun theSuggestionHasNoPersonalDetailsVigilKnows() {
        val s = ExampleRules.suggestion("Hi Abena, your card 4111 1111 1111 1111 is locked. Call +1 413 555 0142 or write to abena.k@mail.com, http://bad.top/u/abena?x=99", listOf("Abena Kusi"))
        for (w in listOf("Abena", "abena", "4111", "0142", "x=99")) assertFalse("$w in $s", w in s)
        assertTrue("bad.top" in s)
    }
    @Test fun onlyToVigilsOwnServer() {
        assertTrue(ExampleRules.mayGoTo("https://vigil.getonthejob.com"))
        for (u in listOf("http://vigil.getonthejob.com", "https://console.example.com", "https://vigil.getonthejob.com.evil.example", "https://vigil.getonthejob.com@evil.example")) assertFalse(u, ExampleRules.mayGoTo(u))
    }
    @Test fun answersMeanWhatTheySay() {
        assertEquals(listOf(Outcome.SENT, Outcome.SENT, Outcome.REFUSED, Outcome.REFUSED, Outcome.LIMIT, Outcome.UNSURE), listOf(200, 201, 302, 400, 429, 500).map { ExampleRules.outcome(it) })
        assertEquals(Outcome.OFFLINE, ExampleRules.outcome(java.net.UnknownHostException())); assertEquals(Outcome.UNSURE, ExampleRules.outcome(java.net.SocketTimeoutException()))
    }
    @Test fun deletingFallsBackOnlyWhenTheServerDoesNotKnowTheNewWay() {
        assertEquals("""{"id":"a-1"}""", ExampleRules.deletion("a-1"))
        for ((new, old, end) in listOf(Triple(204, 500, 204), Triple(404, 204, 204), Triple(404, 404, 404), Triple(500, 204, 500), Triple(429, 204, 429))) {
            var asked = false
            assertEquals(end, ExampleRules.delete({ new }, { asked = true; old })); assertEquals(new == 404, asked)
        }
    }
    @Test fun offInTheGooglePlayEdition() {
        val build = java.io.File("/mnt/user-data/uploads/vigil/app/build.gradle.kts").takeIf { it.exists() } ?: java.io.File("build.gradle.kts")
        val source = java.io.File("src/main/kotlin/app/vigil/security/train/ExampleShare.kt").readText()
        assertTrue("const val IN_THIS_EDITION = Edition.FULL" in source)
        val play = build.readText().substringAfter("create(\"play\")", "").substringBefore("create(\"galaxy\")")
        assertTrue(play.isEmpty() || "\"FULL_EDITION\", \"false\"" in play)
    }
    @Test fun theWordsArePlain() {
        for (w in HelpWords.ALL) assertFalse(w, w.any { it in "\u2013\u2014;" })
        val all = HelpWords.ALL.joinToString(" ")
        for (w in listOf("exactly what will be sent", "took out", "can still be in the text", "take it back", "are not sent")) assertTrue(w, w in all)
        assertEquals(64, ModelRules.sha256(ByteArray(0)).length)
    }
}
