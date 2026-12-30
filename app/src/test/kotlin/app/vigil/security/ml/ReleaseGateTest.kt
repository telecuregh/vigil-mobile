package app.vigil.security.ml

import app.vigil.security.core.Severity
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/**
 * The release gate: 660 messages written by somebody who had not seen the detector, half of them genuine. The test fails when
 * false alarms go over the limit, or when fewer scams are caught than in 2.36.0. The limits and the goal of 85% were set before
 * the first run. The held-back set scored 57% (86 of 150) then, against 56% for 2.35.0, so the goal is NOT reached there. The messages are made up, so this
 * compares one version with the next; it does not say how well Vigil does on real mail. Do not tune rules to single rows here:
 * add new rows instead, and keep old scores.
 */
class ReleaseGateTest {
    private data class Row(val id: String, val channel: String, val category: String, val scam: Boolean, val stranger: Boolean, val text: String)
    companion object {
        const val MAX_ALARM = 0.02; const val MAX_LISTED = 0.05
        @BeforeClass @JvmStatic fun load() {
            fun m(name: String) = LinearModel.fromBytes(File("src/main/assets/models/$name").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            MessageModel.load(File("src/main/assets/models/message.onnx").readBytes(), File("src/main/assets/models/message_words.txt").readLines())
            MailContextModel.load(File("src/main/assets/models/mail_context.onnx").readBytes(), File("src/main/assets/models/message_words.txt").readLines())
        }
    }
    private fun rows(file: String) = javaClass.getResource("/$file")!!.readText().lines().drop(1).filter { it.isNotBlank() }.map { l ->
        val p = l.split('\t'); Row(p[0], p[1], p[2], p[3] == "scam", p[4] == "1", p[5].replace("\\n", "\n")) }

    /** The set the rules were written against. A good score here is expected and proves little. */
    @Test fun theKnownSet() = gate(rows("gate_messages.tsv"), 360, "M121", "known", 0.95)
    /** Written afterwards by somebody who saw neither the rules nor the results, and first run when the rules were finished. It has been seen now: write a new one before the next change. */
    @Test fun theHeldBackSet() = gate(rows("gate_messages_2.tsv"), 300, "H101", "held-back", 0.90)

    /** Locked before the reading model was trained again for 2.36.0, and scored once, when model and rules were finished. It then caught 91.5% with 3.0% alarms and 10.5% listed, too many, so three guards were added for articles about scams, surprises and checkouts. It has been seen since. */
    @Test fun theLockedExam() = gate(rows("gate_messages_3.tsv"), 400, "X101", "exam", 0.90)

    /** Written by somebody who saw nothing of the above, and scored once when model and rules were frozen: 96.0% caught, 3.3% alarms, 9.3% listed, against 82.0%, 4.0% and 9.3% before. The limits of the reading model were then raised, so it has been seen since. */
    @Test fun theSecondExam() = gate(rows("gate_messages_4.tsv"), 300, "Z076", "exam2", 0.90)

    private fun gate(rows: List<Row>, size: Int, hardFrom: String, name: String, floor: Double) {
        assertTrue(rows.size == size && rows.count { it.scam } * 2 == size)
        val took = ArrayList<Double>()
        val seen = rows.map { r -> val t = System.nanoTime(); val v = ScamAnalyzer.analyze(null, r.text, stranger = r.stranger, asRead = r.text.takeIf { r.channel == "email" }); took += (System.nanoTime() - t) / 1e6; r to v }
        fun pct(a: Int, b: Int) = "%d of %d (%.1f%%)".format(a, b, 100.0 * a / b.coerceAtLeast(1))
        val scams = seen.filter { it.first.scam }; val real = seen.filter { !it.first.scam }
        val caught = scams.count { it.second.isScam }; val alarms = real.count { it.second.severity >= Severity.HIGH }; val listed = real.count { it.second.isScam }
        val hard = scams.filter { it.first.id >= hardFrom }
        val alone = rows.filter { it.scam }.count { ScamAnalyzer.analyze(null, it.text, asRead = it.text.takeIf { _ -> it.channel == "email" }).isScam }
        val out = buildString {
            appendLine("GATE scams caught " + pct(caught, scams.size) + ", as high risk " + pct(scams.count { it.second.severity >= Severity.HIGH }, scams.size))
            appendLine("GATE scams caught without knowing the sender is a stranger " + pct(alone, scams.size))
            appendLine("GATE hard positives caught " + pct(hard.count { it.second.isScam }, hard.size))
            appendLine("GATE genuine that set off an alarm " + pct(alarms, real.size) + ", genuine listed as suspicious " + pct(listed, real.size))
            appendLine("GATE goal for scams caught: at least ${(100 * floor).toInt()}%. " + if (caught >= scams.size * floor) "Reached" else "NOT REACHED")
            for (c in rows.map { it.channel }.distinct()) appendLine("GATE $c: caught " + pct(scams.count { it.first.channel == c && it.second.isScam }, scams.count { it.first.channel == c }) + ", genuine listed " + pct(real.count { it.first.channel == c && it.second.isScam }, real.count { it.first.channel == c }))
            took.sort(); appendLine("GATE time per message on this computer: half under %.0f ms, 95%% under %.0f ms".format(took[took.size / 2], took[took.size * 95 / 100]))
            for ((r, v) in real) if (v.isScam) appendLine("WRONG ${r.id} ${r.channel} ${v.severity} ${v.proofIds} ${MessageModel.score(null, r.text)} ${r.text.take(170).replace('\n', ' ')}")
            for ((r, v) in scams) if (!v.isScam) appendLine("MISSED ${r.id} ${r.channel} ${r.category} ${MessageModel.score(null, r.text)} ${r.text.take(150).replace('\n', ' ')}")
        }
        File("build").mkdirs(); File("build/release-gate-$name.txt").writeText(out); println(out)
        assertTrue("genuine messages that set off an alarm: " + pct(alarms, real.size), alarms <= real.size * MAX_ALARM)
        // Keep the two later exams at or below 3% false positives by limiting each separately.
        val maxListed = if (name == "exam" || name == "exam2") 0.03 else MAX_LISTED
        assertTrue("genuine messages listed as suspicious: " + pct(listed, real.size), listed <= real.size * maxListed)
        assertTrue("scams caught: " + pct(caught, scams.size), caught >= scams.size * floor)
    }
}
