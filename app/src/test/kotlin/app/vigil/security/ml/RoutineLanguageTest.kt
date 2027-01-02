package app.vigil.security.ml

import app.vigil.security.core.Severity
import app.vigil.security.email.EmailScanner
import app.vigil.security.email.SenderCheck
import java.io.File
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

class RoutineLanguageTest {
    companion object {
        @BeforeClass @JvmStatic fun initialize() = FreshMessagesTest.load()
    }

    // Isolated feature tokens from the released weights, never sample correspondence or training rows.
    private val features = "a change / a good / a list / a very / a way / all i / am i / am trying / am using / an example / and i / and it"
    private val stage = "routine-discussion"

    @Test fun integrityAndDuplicateChecks() {
        val data = File("src/main/assets/models/routine_mail.txt").readText()
        assertEquals(1631, RoutineLanguage.parse(data).size)
        assertTrue(RoutineLanguage.parse("").isEmpty())
        assertTrue(RoutineLanguage.parse(data.trim() + "\na change 6").isEmpty())
        assertTrue(RoutineLanguage.parse(data.replace("a change 6", "a change 7")).isEmpty())
        assertTrue(RoutineLanguage.parse(data.substringAfter('\n')).isEmpty())
        assertFalse(RoutineLanguage.matches(null, "a change ".repeat(20)))
        assertFalse(RoutineLanguage.matches(null, "x".repeat(3000) + features))
        assertTrue(RoutineLanguage.matches(null, features.uppercase()))
        assertFalse(RoutineLanguage.matches(null, "$features / all your / and any / and may / and your / any time / from you / get your / from your"))
    }

    @Test fun ordinaryIsAStyleObservationOnly() {
        assertTrue(MailContextModel.discussionStyle(null, features))
        val report = EmailScanner.scanRaw(null, "", "", features)
        assertEquals(Severity.INFO, report.severity)
        assertEquals("UNCHECKED", report.senderCheck)
        assertEquals(stage, report.verdictStage)
        assertEquals("Reads like a routine discussion.", report.summary)
    }

    @Test fun cannotHideDangerOrMissingCoverage() {
        for (term in listOf("password", "wire", "OTP", "invoice", "bank", "verify", "gift card", "click")) {
            assertFalse(MailContextModel.discussionStyle(null, "$features $term"))
            assertNotEquals(stage, EmailScanner.scanRaw(null, "", "", "$features $term").verdictStage)
        }
        val forged = EmailScanner.scanRaw(null, "", "", features, senderCheck = SenderCheck.FORGED)
        assertNotEquals(stage, forged.verdictStage)
        assertTrue(forged.severity >= Severity.MEDIUM)
        assertNotEquals(stage, EmailScanner.scanRaw(null, "", "", features, attachments = listOf("doc.pdf")).verdictStage)
        assertNotEquals(stage, EmailScanner.scanRaw(null, "", "", "$features https://example.org/").verdictStage)
        assertNotEquals(stage, EmailScanner.scanRaw(null, "", "", features, htmlIn = "<p>$features</p>").verdictStage)
        assertNotEquals(stage, EmailScanner.scanRaw(null, "", "", "x".repeat(3000) + features).verdictStage)
    }
}
