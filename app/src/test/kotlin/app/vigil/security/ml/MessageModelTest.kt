package app.vigil.security.ml

import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/** Runs the model file that ships in the app, and holds its Kotlin text reader to the one it was trained with (ml/message/norm.py). */
class MessageModelTest {
    companion object {
        @BeforeClass @JvmStatic fun load() = MessageModel.load(File("src/main/assets/models/message.onnx").readBytes(), File("src/main/assets/models/message_words.txt").readLines())
    }

    @Test fun failedReplacementPreservesWorkingModel() {
        assertEquals(true,MessageModel.healthy())
        val bytes = File("src/main/assets/models/message.onnx").readBytes()
        assertTrue(runCatching { MessageModel.load(bytes,emptyList()) }.isFailure)
        assertEquals(true,MessageModel.healthy())
        load()
        assertEquals(true,MessageModel.healthy())
    }

    @Test fun readsTextExactlyAsInTraining() {
        for (e in Json.parseToJsonElement(File("src/test/resources/message-model.json").readText()).jsonArray.map { it.jsonObject }) {
            val t = e["text"]!!.jsonPrimitive.content
            assertEquals(t, e["ids"]!!.jsonArray.map { it.jsonPrimitive.long }, MessageModel.tokens(MessageModel.clean(t)).toList())
            MessageModel.score(null, t)?.let { assertEquals(t, e["p"]!!.jsonPrimitive.float, it, 0.02f) }
        }
    }

    @Test fun onlyEnglishIsRead() {
        assertNull(MessageModel.score(null, "ok")); assertNull(MessageModel.score(null, "Su paquete no pudo ser entregado, pague la tarifa hoy mismo en nuestro sitio"))
        assertNull(MessageModel.score(null, "您的包裹已到达，请点击链接支付费用"))
        assertNotNull(MessageModel.score(null, "Your package could not be delivered, please pay the fee today"))
    }
}

/** Tone alone is never proof: a scam needs a way to get at the person. */
class WordingProofTest {
    private fun v(t: String, at: Float = 0.8f) = ScamAnalyzer.wordingProof(0.96f, at, t, ScamAnalyzer.extractUrls(t).map { UrlAnalyzer.analyze(null, it) })
    @Test fun aLinkOrANumberIsNeeded() {
        assertNull(v("I owe the IRS $1500 this year, ugh")); assertNull(v("DMV: Your registration expires soon. Renew at dmv.ca.gov"))
        assertNull(v("You earned a reward. Redeem at starbucks.com"))
        assertTrue(v("Your package is held. Update your address at http://kvrelto.com/x")!!.strong)
        assertTrue(v("Your account is locked, call 702-388-0143 now")!!.strong)
        assertTrue("a form anyone can make is not Google's own word", v("Confirm your details at https://docs.google.com/forms/d/abc")!!.strong)
        assertNotNull(ScamAnalyzer.wordingProof(0.96f, 0.6f, "Kindly process the attached invoice", emptyList(), email = true))
    }
}
