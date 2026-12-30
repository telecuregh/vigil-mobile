package app.vigil.security.ml

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/**
 * Scam texts as they are sent in some 70 countries and in 25 languages, and the honest messages they imitate, in our own words. The
 * reading model has never seen these. A rule may be added for one that is missed, so this is a floor that must hold, not a measurement:
 * the first run, before any rule was added, is in docs/RELEASE-2.24.0.md.
 */
class WorldTextsTest {
    companion object {
        class Line(val scam: Boolean, val where: String, val text: String)
        lateinit var lines: List<Line>
        @BeforeClass @JvmStatic fun load() {
            fun m(n: String) = LinearModel.fromBytes(File("src/main/assets/models/$n").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            MessageModel.load(File("src/main/assets/models/message.onnx").readBytes(), File("src/main/assets/models/message_words.txt").readLines())
            lines = File("src/test/resources/world_messages.tsv").readLines().filter { it.isNotBlank() }.map { l -> l.split('\t', limit = 3).let { Line(it[0] == "1", it[1], it[2]) } }
        }
    }

    @Test fun scamsFromAllOverTheWorldAreSeenAndHonestMessagesAreNot() {
        val out = lines.map { it to ScamAnalyzer.analyze(null, it.text) }
        System.getenv("WORLD_OUT")?.let { f -> File(f).writeText(out.joinToString("\n") { (l, v) -> listOf(if (l.scam) 1 else 0, l.where, v.severity, v.proofIds, "%.2f".format(MessageModel.score(null, l.text) ?: -1f), l.text).joinToString("\t") }) }
        val missed = out.filter { (l, v) -> l.scam && !v.isScam }; val wrong = out.filter { (l, v) -> !l.scam && v.isScam }
        assertEquals(wrong.joinToString("\n") { (l, v) -> "${l.where} ${v.proofIds} ${l.text}" }, 0, wrong.size)
        assertTrue("missed ${missed.size} of ${lines.count { it.scam }}\n" + missed.joinToString("\n") { "${it.first.where} ${it.first.text}" }, missed.size * 100 <= lines.count { it.scam } * 8)
    }
}
