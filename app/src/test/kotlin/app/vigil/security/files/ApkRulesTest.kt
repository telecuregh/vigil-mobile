package app.vigil.security.files

import app.vigil.security.radar.SpyList
import org.junit.Assert.*
import org.junit.Test

class ApkRulesTest {
    private val sms = "android.permission.RECEIVE_SMS"; private val overlay = "android.permission.SYSTEM_ALERT_WINDOW"
    private fun signers(vararg k: String) = Signers(setOf(k.last()), k.toList(), false)
    private fun facts(perms: Set<String> = emptySet(), a11y: Boolean = false, admin: Boolean = false, signers: Signers = signers("AA"),
                      spy: SpyList.Match? = null, installed: String? = null, maker: SameMaker = SameMaker.UNKNOWN) =
        ApkFacts("com.example.app", perms, a11y, admin, signers, spy, "2026-10-20", installed, maker)

    @Test fun `one permission or two is never a finding`() {
        val every = listOf(sms, overlay, "android.permission.READ_SMS", "android.permission.RECORD_AUDIO", "android.permission.CAMERA", "android.permission.REQUEST_INSTALL_PACKAGES")
        for (p in every) assertTrue(p, ApkRules.notes(facts(setOf(p))).isEmpty())
        assertTrue(ApkRules.notes(facts(a11y = true)).isEmpty())
        assertTrue(ApkRules.notes(facts(admin = true)).isEmpty())
        assertTrue(ApkRules.notes(facts(setOf(sms, overlay))).isEmpty())
        assertTrue(ApkRules.notes(facts(setOf(overlay), a11y = true)).isEmpty())
        assertTrue(ApkRules.notes(facts(setOf(sms), a11y = true)).isEmpty())
        assertTrue("many permissions are still no pattern", ApkRules.notes(facts(every.toSet())).isEmpty())
    }

    @Test fun `the full set that theft apps need is one caution and not proof`() {
        val n = ApkRules.notes(facts(setOf(sms, overlay), a11y = true, admin = true))
        assertEquals(1, n.size); assertFalse(n.single().proof)
        assertEquals(1, ApkRules.notes(facts(setOf(sms), a11y = true, admin = true)).size)
    }

    @Test fun `an update from the same maker is not questioned but a listed one still is`() {
        assertTrue(ApkRules.notes(facts(setOf(sms, overlay), a11y = true, installed = "ShieldLark", maker = SameMaker.YES)).isEmpty())
        val spy = SpyList.Match("mSpy", false, SpyList.How.BOTH)
        assertTrue(ApkRules.notes(facts(spy = spy, installed = "System", maker = SameMaker.YES)).single().proof)
        assertTrue("a visible family app is not a finding", ApkRules.notes(facts(spy = spy.copy(visible = true))).isEmpty())
    }

    @Test fun `a stranger's file for an app on this phone is a caution`() {
        val n = ApkRules.notes(facts(installed = "My Bank", maker = SameMaker.NO)).single()
        assertTrue("My Bank" in n.text && !n.proof)
        for (m in listOf(SameMaker.OLDER_KEY, SameMaker.UNKNOWN)) assertTrue(ApkRules.notes(facts(installed = "My Bank", maker = m)).isEmpty())
    }

    @Test fun `a public example key matters only with control of the phone`() {
        val test = signers(SpyList.PUBLIC_TEST_KEYS.first())
        assertTrue(ApkRules.notes(facts(signers = test)).isEmpty())
        assertEquals(1, ApkRules.notes(facts(a11y = true, signers = test)).size)
    }

    @Test fun `makers are compared across key changes`() {
        assertEquals(SameMaker.YES, ApkRules.sameMaker(signers("A"), signers("A")))
        assertEquals(SameMaker.YES, ApkRules.sameMaker(signers("A", "B"), signers("A")))
        assertEquals(SameMaker.OLDER_KEY, ApkRules.sameMaker(signers("A"), signers("A", "B")))
        assertEquals(SameMaker.NO, ApkRules.sameMaker(signers("C"), signers("A", "B")))
        assertEquals(SameMaker.UNKNOWN, ApkRules.sameMaker(Signers(emptySet(), emptyList(), false), signers("A")))
        val two = Signers(setOf("A", "B"), listOf("A", "B"), true)
        assertEquals(SameMaker.YES, ApkRules.sameMaker(two, two))
        assertEquals("one of two signers is not the same maker", SameMaker.NO, ApkRules.sameMaker(signers("A"), two))
    }
}
