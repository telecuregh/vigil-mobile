package app.vigil.security.proof

import app.vigil.security.ml.LinearModel
import app.vigil.security.ml.MessageModel
import app.vigil.security.ml.Models
import app.vigil.security.ml.ScamAnalyzer
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/** The score follows what the detectors found. It never raises an alarm of its own and never clears one. */
class RiskScoreTest {
    companion object {
        @BeforeClass @JvmStatic fun load() {
            fun m(name: String) = LinearModel.fromBytes(File("src/main/assets/models/$name").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            MessageModel.load(File("src/main/assets/models/message.onnx").readBytes(), File("src/main/assets/models/message_words.txt").readLines())
        }
    }
    private fun file(text: String) = Proofs.message(null, text, ScamAnalyzer.analyze(null, text))
    private fun clue(kind: String, strong: Boolean = true) = Clue(Place.MESSAGE, "found", Why.kind(kind), strong)

    @Test fun nothingFoundIsLowAndNeverCalledSafe() {
        val k = RiskScore.card(file("Running late, I'll be home by 7. Can you pick up milk?"))
        assertEquals(Decision.ALLOW, k.decision); assertTrue(k.score < 20); assertEquals("", k.wants)
        assertTrue("not proof" in RiskScore.spoken(k))
    }
    @Test fun askingForACodeIsNeverLessThanDoNotAct() {
        val k = RiskScore.card(file("This is Chase fraud department. To stop a \$900 transfer, reply with the verification code we just sent you."))
        assertEquals(k.toString(), Decision.BLOCK, k.decision); assertTrue("code" in k.wants)
        assertTrue(k.next.startsWith("Do not tap, reply, pay or share a code."))
    }
    @Test fun everyWarningAnswersTheFourQuestions() {
        for (t in listOf("Your boss here. I am in a meeting. Buy 5 Apple gift cards and text me the codes. Keep this between us.",
            "IRS final notice: you owe \$1500. Pay today with gift cards or a warrant will be issued.",
            "Enter your 12 word recovery phrase to keep your wallet active.")) {
            val k = RiskScore.card(file(t))
            assertTrue("$t $k", k.score >= 60)
            for (x in listOf(k.saw, k.why, k.wants, k.next)) assertTrue("$t $k", x.isNotBlank())
            assertFalse("$t $k", k.wants.startsWith("ShieldLark cannot tell"))
        }
    }
    @Test fun moreMarksOfOneTrickAddALittle() {
        val one = CaseFile(Sure.STRONG, clues = listOf(clue("fee")))
        val many = CaseFile(Sure.STRONG, clues = List(12) { clue("fee") }, tactics = List(9) { clue("sign-want", false) })
        assertTrue(RiskScore.score(many) > RiskScore.score(one)); assertTrue(RiskScore.score(many) - RiskScore.score(one) <= 14)
    }
    @Test fun aWeakReasonIsAQuestionNotAVerdict() {
        val s = RiskScore.score(CaseFile(Sure.POSSIBLE, clues = listOf(clue("riskylink", false))))
        assertEquals(Decision.WARN, RiskScore.decision(s))
    }
    @Test fun strongerEvidenceNeverScoresLower() {
        fun s(x: Sure) = RiskScore.score(CaseFile(x, clues = listOf(clue("fee"))))
        assertEquals(Sure.entries.map(::s), Sure.entries.map(::s).sorted())
    }
    @Test fun bandsMeetWithoutAGap() {
        assertEquals(listOf(Decision.ALLOW, Decision.WARN, Decision.WARN, Decision.VERIFY, Decision.VERIFY, Decision.BLOCK), listOf(19, 20, 39, 40, 79, 80).map(RiskScore::decision))
    }
    @Test fun noLongDashInWhatPeopleRead() {
        val src = listOf("proof/RiskScore.kt", "ui/screens/RiskCardView.kt", "family/CodeWordScreen.kt", "family/CodeWord.kt", "agent/Outbox.kt", "agent/OutboxScreen.kt", "guardian/SimWatch.kt", "guardian/SimRules.kt", "train/Scrub.kt")
        for (f in src) assertFalse(f, Regex("[\u2013\u2014]").containsMatchIn(File("src/main/kotlin/app/vigil/security/$f").readText()))
    }
}
