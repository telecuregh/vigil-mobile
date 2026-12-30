package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.ai.phone.*
import app.vigil.security.ml.*
import app.vigil.security.email.memory.*
import java.time.LocalDateTime
import java.time.ZoneId
import java.io.File
import org.junit.Assert.*
import org.junit.Test

class OriginalExamplesTest {
    private fun rows(name:String) = File("src/test/resources/original_$name.tsv").readLines().map { it.split('\t') }

    @Test fun suppliedMessages() {
        FreshMessagesTest.load()
        val mail = rows("mail")
        assertEquals(220, mail.distinct().size)
        val errors = mutableListOf<String>()
        mail.forEachIndexed { i, (category,subject,body) ->
            val report = EmailScanner.scanMail(null,subject,"Sam <sam@vendor.org>",body)
            // Advertising, chain letters and exaggerated product claims need separate treatment.
            val review = category == "UNWANTED AND SUSPICIOUS" && subject !in
                setOf("Unrequested advertising","Chain letter","Unwanted miracle product ad")
            if ((report.severity >= Severity.MEDIUM) != review) errors += "$i $subject ${report.severity} ${report.evidence}"
        }
        val sms = rows("sms")
        assertEquals(20,sms.size)
        for ((label,body) in sms) {
            val result = ScamAnalyzer.analyze(null,body,stranger=label!="Known sender with unusual behavior")
            if (label == "Known sender with unusual behavior") assertTrue(result.severity>=Severity.MEDIUM)
            else assertTrue(label,result.severity<Severity.HIGH)
        }
        assertEquals(emptyList<String>(),errors)
    }

    @Test fun addedRequestsChangeTheVerdict() {
        FreshMessagesTest.load()
        val pairs = File("src/test/resources/expanded_pairs.tsv").readLines()
        assertEquals(80,pairs.distinct().size)
        val errors = mutableListOf<String>()
        for (row in pairs) {
            val (channel,topic,label,body) = row.split('\t')
            val level = if (channel=="SMS") ScamAnalyzer.analyze(null,body,stranger=true).severity
                else EmailScanner.scanMail(null,topic,"Alex <alex@vendor.org>",body).severity
            if ((level>=Severity.MEDIUM) != (label=="review")) errors += "$channel $topic $label $level "+(if(channel=="SMS") ScamAnalyzer.analyze(null,body,stranger=true).proofs else EmailScanner.scanMail(null,topic,"Alex <alex@vendor.org>",body).evidence)
        }
        assertEquals(emptyList<String>(),errors)
    }

    @Test fun originalThreads() {
        val common = listOf("unit is unchanged","Payment instructions changed","Date mentioned","Time changed","Writing style",
            "negative","time pressure","duplicate","overnight","sign-off","File type","domain changed","extension changed",
            "extra charge","similar request","commitment","different instructions")
        val errors = mutableListOf<String>()
        for (sms in listOf(true,false)) {
            val patterns = listOf(if(sms) "+20.0%" else "Up $30.00") + common +
                listOf(if(sms) "codes private" else "gift card", "Billing was still")
            val records = rows(if(sms) "sms_threads" else "threads")
            assertEquals(60,records.size)
            for ((i,thread) in records.chunked(3).withIndex()) {
                fun at(row:List<String>) = LocalDateTime.parse(row[2]).atZone(ZoneId.systemDefault()).toInstant().toEpochMilli()
                val notes = if (sms) {
                    val texts = thread.map { Found(it[1],"",it[3],at(it),"SMS",it[1]) }
                    SmsHistory.describe(texts.last(),texts,null)
                } else {
                    val items = thread.map { MailItem(it[2],"me@example.org",it[1],it[1],"",it[3],it[4],at(it)) }
                    SenderHistory.compare(items.last(),items.take(2)).joinToString()
                }
                if (!notes.contains(patterns[i],true)) errors += "SMS=$sms ${thread[0][0]} $notes"
            }
        }
        assertEquals(emptyList<String>(),errors)
    }
}
