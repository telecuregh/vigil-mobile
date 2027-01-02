package app.vigil.security.ml

import app.vigil.security.core.Severity
import app.vigil.security.email.EmailScanner
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/**
 * 134 messages written before the detection changes that followed 2.38.0: 70 ordinary ones from families, work, banks, deliveries and
 * schools, 64 scams. Before the changes 62 scams were caught, with 3 false alarms and 4 genuine messages listed. The first run with the
 * new rules gave 62, 0 and 2, and so did the last. Single rows were looked at in between, so the set is no longer unseen. Like the
 * other sets it is made up: it compares one version with the next and says nothing about real mail.
 */
class FreshMessagesTest {
    private class Row(val id: String, val channel: String, val scam: Boolean, val stranger: Boolean, val text: String)
    companion object {
        @BeforeClass @JvmStatic fun load() {
            for (name in listOf("host", "request"))
                ThreatSignals.loadForTest(name) { File("src/main/assets/models/security/$it").readLines() }
            RoutineLanguage.loadForTest(File("src/main/assets/models/routine_mail.txt").readText())
            CampaignFormat.loadForTest(File("src/main/assets/models/campaign_format.tsv").readText())
            fun m(name: String) = LinearModel.fromBytes(File("src/main/assets/models/$name").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            MessageModel.load(File("src/main/assets/models/message.onnx").readBytes(), File("src/main/assets/models/message_words.txt").readLines())
            MessageIntentModel.loadForTest(File("src/main/assets/models/intent.onnx").readBytes())
            MailContextModel.load(File("src/main/assets/models/mail_context.onnx").readBytes(), File("src/main/assets/models/message_words.txt").readLines())
        }
        /** About 130 friendly words, longer than what the reading model could look past before. */
        const val FRIENDLY = "It was so good to see everyone at the garden club on Saturday. We planted the new beds by the fence and Marta brought soup and bread for lunch. " +
            "The weather held up and the kids ran around by the pond all afternoon. Next month we will paint the shed and sort out the old tools, so bring gloves and something to drink. " +
            "My knee is better now and I have started walking again in the mornings by the river. The dog found a hat in the bushes and would not give it back, we all laughed a lot. " +
            "The library has a nice show of old photos of the town until the end of the month, go and see it if you can. I also finished the book you lent me and I liked the ending very much, the part about the lighthouse stayed with me. "
    }
    private fun rows(file: String) = javaClass.getResource("/$file")!!.readText().lines().drop(1).filter { it.isNotBlank() }.map { l ->
        val p = l.split('\t'); Row(p[0], p[1], p[3] == "scam", p[4] == "1", p[5].replace("\\n", "\n")) }
    private fun read(r: Row, front: String = "") = ScamAnalyzer.analyze(null, front + r.text, stranger = r.stranger, asRead = (front + r.text).takeIf { r.channel == "email" })

    @Test fun aSetNobodyHadSeen() {
        val all = rows("fresh_messages.tsv"); assertTrue(all.count { it.scam } >= 60 && all.count { !it.scam } >= 60)
        val seen = all.map { it to read(it) }
        val alarms = seen.filter { !it.first.scam && it.second.severity >= Severity.HIGH }
        val listed = seen.filter { !it.first.scam && it.second.isScam }
        val caught = seen.filter { it.first.scam && it.second.isScam }
        println("FRESH caught ${caught.size}, notifies ${seen.count { it.first.scam && it.second.severity >= Severity.HIGH }} of ${all.count { it.scam }}; genuine alarms ${alarms.size}, listed ${listed.size} of ${all.count { !it.scam }}")
        assertTrue("alarms on genuine messages: " + alarms.joinToString { it.first.id + it.second.proofIds }, alarms.isEmpty())
        assertTrue("listed: " + listed.joinToString { it.first.id }, listed.size <= 3)
        assertTrue("caught ${caught.size}", caught.size >= 60)
    }

    /** A friendly page in front of the request hid it from the reading model: 32 of these 47 were caught before. */
    @Test fun aFriendlyPageInFrontHidesNothing() {
        val scams = rows("fresh_messages.tsv").filter { it.scam && it.channel != "email" }
        val missed = scams.filter { !read(it, FRIENDLY).isScam }
        assertTrue("missed: " + missed.joinToString { it.id }, missed.size <= 3)
        val wrong = rows("fresh_messages.tsv").filter { !it.scam && it.channel != "email" && read(it, FRIENDLY).severity >= Severity.HIGH }
        assertTrue("alarms: " + wrong.joinToString { it.id }, wrong.isEmpty())
    }

    /** The way an email really is checked, from a mailbox, with the page in front. */
    @Test fun longEmailsAreReadToTheEnd() {
        val auth = "mx.google.com; dkim=pass header.i=@brightlane-group.com; dmarc=pass header.from=brightlane-group.com"
        fun scan(body: String) = EmailScanner.scanMail(null, "Hello again", "Sam Lee <office@brightlane-group.com>", body, auth = auth, lookup = { 200 })
        val scam = scan(FRIENDLY + "There is one more thing. I am at a conference, so please buy four Apple gift cards for our clients today, scratch them and email me the numbers. I will pay you back on Monday. " + FRIENDLY)
        assertTrue("${scam.severity} ${scam.findings}", scam.severity >= Severity.HIGH && scam.evidence.isNotEmpty())
        val fine = scan(FRIENDLY + "There is one more thing. Please bring the big coffee pot on Friday, ours is broken. " + FRIENDLY)
        assertTrue("${fine.severity} ${fine.findings}", fine.severity < Severity.MEDIUM)
    }

    @Test fun aNearCertainReadingIsNeverCalledNormal() {
        val said = listOf("gate_messages_2.tsv", "gate_messages_3.tsv", "gate_messages_4.tsv").flatMap { rows(it) }.filter { it.scam && it.channel in setOf("sms", "chat") }.map { it to read(it) }
            .filter { (r, v) -> !v.isScam && (MessageModel.score(null, r.text) ?: 0f) >= 0.93f && v.urls.isEmpty() }
        assertTrue("there are some", said.isNotEmpty())
        for ((r, v) in said) assertTrue("${r.id} ${v.summary}", "Looks" !in v.summary)
    }
}
