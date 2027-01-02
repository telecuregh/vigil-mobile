package app.vigil.security.screening

import android.content.Context
import android.content.ContextWrapper
import app.vigil.security.core.AlertDedup
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import app.vigil.security.knowledge.PackVerdict
import app.vigil.security.knowledge.PatternHit
import app.vigil.security.knowledge.PatternMatch
import app.vigil.security.ml.ScamAnalyzer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** How the pieces of a message verdict are put together. (Uses Android classes, so it runs with the app's unit tests.) */
class MessageScreenerTest {
    private val alertHit = PatternMatch(listOf(PatternHit("new-number", "New number story", "family", "alert", listOf("new number"))), emptyList())
    private fun level(text: String, forced: Boolean = false) =
        PackVerdict.level(alertHit, MessageScreener.provenWithoutPack(ScamAnalyzer.analyze(null, text).severity, forced))

    @Test fun aFindingTheRulesCallNotProofDoesNotLetAPackPatternAlert() {
        val friend = "hi it's sam, i got a new number, please save it"
        val rules = ScamAnalyzer.analyze(null, friend)
        assertTrue("the rules note it: ${rules.evidence}", rules.evidence.isNotEmpty())
        assertTrue("and keep it low: ${rules.severity}", rules.severity < Severity.MEDIUM)
        assertEquals(PackVerdict.Level.CHECK, level(friend))
        assertEquals("a sender known to be bad is proof", PackVerdict.Level.ALERT, level(friend, forced = true))
        assertEquals(PackVerdict.Level.ALERT, level("Pay the IRS \$1,500 with Apple gift cards today and text me the codes"))
    }

    @Test fun aPackPatternCannotLiftTheSavedContactCap() {
        assertEquals(Severity.MEDIUM, MessageScreener.joinPack(PackVerdict.Level.ALERT, Severity.HIGH, 0.9f, Severity.MEDIUM).first)
        assertEquals(Severity.MEDIUM, MessageScreener.joinPack(PackVerdict.Level.NONE, Severity.CRITICAL, 0.9f, Severity.MEDIUM).first)
        assertEquals(Severity.HIGH to 0.8f, MessageScreener.joinPack(PackVerdict.Level.ALERT, Severity.MEDIUM, 0.5f, null))
        // Without a cap nothing is ever lowered.
        for (l in PackVerdict.Level.entries) for (s in Severity.entries) assertTrue(MessageScreener.joinPack(l, s, 0.3f, null).first >= s)
    }

    @Test fun aTextAnotherCheckAlreadyNotifiedAboutIsStillRecordedAsWhatItIs() {
        val text = "Hi mum it's me, I broke my phone, this is my new number. Can you send \$850 to account 11223344 today?"
        AlertDedup.firstMessage("SMS", "+12025550199", text)   // the trusted-payee check notified about this same text a moment ago
        val v = ScamAnalyzer.analyze(null, text)
        // No second notification is tried: this context can do nothing, so trying one would fail.
        val flagged = MessageScreener.report(bareContext(), EventKind.SMS, "SMS", "+12025550199", false, text, v, Severity.HIGH, listOf("family"), true, null)
        assertTrue(flagged)
        val e = EventLog.events.value.first { it.source == "+12025550199" }
        assertEquals(Severity.HIGH, e.severity)
        assertTrue(e.title, e.title.startsWith("SMS flagged: "))
    }

    private fun bareContext(): Context {
        // Reached by reflection only: the Android compiler does not offer this class, the test JVM does.
        val c = Class.forName("sun.misc.Unsafe")
        val unsafe = c.getDeclaredField("theUnsafe").apply { isAccessible = true }.get(null)
        return c.getMethod("allocateInstance", Class::class.java).invoke(unsafe, ContextWrapper::class.java) as Context
    }
}
