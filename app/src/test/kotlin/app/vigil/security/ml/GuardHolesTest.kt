package app.vigil.security.ml

import org.junit.Assert.assertEquals
import org.junit.Test

/** The guards that keep honest messages quiet must not be a place for a scam to hide. Cases from a review made to break them. */
class GuardHolesTest {
    @Test fun aScamCannotHideBehindAGuard() {
        val wrong = javaClass.getResource("/guard_cases.tsv")!!.readText().lines().drop(1).filter { it.isNotBlank() }.mapNotNull { l ->
            val (raw, want) = l.split('\t'); val text = raw.replace("\\n", "\n"); val (guard, on) = want.split('=')
            val reach = ScamAnalyzer.reaches(text, ScamAnalyzer.extractUrls(text).map { UrlAnalyzer.analyze(null, it) })
            val got = when (guard) {
                "lesson" -> QuietRequest.lesson(text, reach); "surprise" -> QuietRequest.surprise(text, reach)
                "everyday" -> QuietRequest.everyday(text, reach); "ownWay" -> QuietRequest.ownWay(text, reach)
                "aboutScams" -> QuietRequest.aboutScams(text); else -> return@mapNotNull null
            }
            if (got.toString() == on) null else "$want $text"
        }
        assertEquals(wrong.joinToString("\n"), 0, wrong.size)
    }
}
