package app.vigil.security.overlay

import app.vigil.security.agent.UiNode
import app.vigil.security.agent.UiScreen
import app.vigil.security.core.Severity
import app.vigil.security.ml.TextVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ScreenRulesTest {
    private val sms = "com.google.android.apps.messaging"
    private fun screen(vararg nodes: UiNode, pkg: String = sms, app: String = "Messages") = UiScreen(pkg, app, nodes.toList())
    private fun text(id: Int, s: String) = UiNode(id, label = s)
    private fun blocked(s: UiScreen, kind: ScreenRules.Kind = ScreenRules.Kind.SMS) = ScreenRules.blocked(s, "app.vigil.security", emptySet(), kind)

    @Test fun banksAndPasswordBoxesAreNeverRead() {
        assertEquals(ScreenRules.Cant.MONEY_APP, blocked(screen(pkg = "com.chase.sig.android", app = "Chase"), ScreenRules.Kind.OTHER))
        assertEquals(ScreenRules.Cant.MONEY_APP, blocked(screen(pkg = "com.x8bit.bitwarden", app = "Bitwarden"), ScreenRules.Kind.OTHER))
        assertEquals(ScreenRules.Cant.SECRET, blocked(screen(UiNode(0, password = true, editable = true))))
    }

    @Test fun aScamThatAsksForAPasswordIsStillRead() {
        val s = screen(text(0, "Confirm your password now"))
        assertNull(blocked(s))
        assertEquals(ScreenRules.Cant.SECRET, blocked(s.copy(pkg = "com.example.other"), ScreenRules.Kind.OTHER))
    }

    @Test fun whatThePersonIsTypingIsLeftOut() {
        val s = screen(text(0, "Your parcel is on hold"), UiNode(1, label = "I am typing this now", editable = true), text(2, "OK"))
        assertEquals(listOf("Your parcel is on hold"), ScreenRules.chunks(s))
    }

    private fun verdict(sev: Severity, proof: List<String> = emptyList()) = TextVerdict(0.5f, sev, emptyList(), emptyList(), "", evidence = proof)

    @Test fun eachMessageThenTheConversation() {
        val analyze = { s: String -> if ("IRS" in s && "owe" in s) verdict(Severity.HIGH, listOf("Demands money")) else verdict(Severity.LOW) }
        val parts = listOf("This is the IRS office", "you owe us 1500 today")
        assertEquals(ScreenRules.Level.RISK, ScreenRules.judge(parts, true, analyze).level)
        // A list of different conversations is never joined.
        assertEquals(ScreenRules.Level.OK, ScreenRules.judge(parts, false, analyze).level)
        assertEquals(ScreenRules.Level.OK, ScreenRules.judge(emptyList(), true, analyze).level)
    }

    @Test fun codesAreBlankedBeforeJudging() {
        var seen = ""
        ScreenRules.judge(listOf("Your verification code is 482913"), false) { seen = it; verdict(Severity.LOW) }
        assertEquals(false, "482913" in seen)
    }

    @Test fun otherAppsRequireExplicitCoverageAndAnUnlockedPhone() {
        for (kind in ScreenRules.Kind.entries) for (mask in 0..15) {
            val result = ScreenRules.extraAllowed(kind,mask and 1 != 0,mask and 2 != 0,mask and 4 != 0,mask and 8 != 0)
            assertEquals(kind==ScreenRules.Kind.OTHER && mask==7,result)
        }
    }

    @Test fun extraTextExcludesInputsAndRespectsPrivateApps() {
        val s=screen(text(0,"claim your prize now"),UiNode(1,label="my account",editable=true),
            UiNode(2,label="secret",password=true),text(3,"claim your prize now"),pkg="org.example.reader",app="News")
        assertEquals("claim your prize now",ScreenRules.visibleText(s))
        assertEquals(ScreenRules.Cant.MONEY_APP,ScreenRules.blocked(s,"vigil",setOf(s.pkg),ScreenRules.Kind.OTHER))
        assertEquals(ScreenRules.Cant.SECRET,blocked(s,ScreenRules.Kind.OTHER))
    }
}
