package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.ml.FreshMessagesTest
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class MailCorpusTest {
    @Test fun scanAllExamplesWithoutPreassignedRisk() {
        FreshMessagesTest.load()
        val missed = mutableListOf<String>()
        val alarms = mutableListOf<String>()
        val reviews = mutableListOf<String>()
        for (line in File("src/test/resources/mail_examples.tsv").readLines()) {
            val (category,subject,body) = line.split('\t')
            val report = EmailScanner.scanMail(null, subject,"Sam <sam@vendor.org>",body)
            if (category == "Needs review") {
                if (report.severity < Severity.MEDIUM) missed += subject + " " + body
            } else if (report.severity >= Severity.HIGH) alarms += subject
            else if (report.severity == Severity.MEDIUM) reviews += "$subject | $body | ${report.verdictStage} | ${report.evidence}"
        }
        assertTrue(reviews.toString(), reviews.isEmpty())
        assertTrue(missed.toString(), missed.isEmpty())
        assertTrue(alarms.toString(),alarms.isEmpty())
    }
}
