package app.vigil.security.identity

import java.net.InetAddress
import org.junit.Assert.*
import org.junit.Test

class AppNoticeTest {
    @Test fun disclosureIsDifferentFromAnOptOutLink() {
        // T-Mobile's published Do Not Sell or Share guidance.
        val text = "If you want us to limit the data we sell or share about you with other companies"
        assertEquals("Possible sale or sharing",AppNotice.review(text).single().tag)
        assertEquals("Privacy control",AppNotice.review("Do Not Sell or Share My Personal Information").single().tag)
        assertTrue(AppNotice.review("Privacy Policy").isEmpty())
    }
    @Test fun languageGuards() {
        assertEquals("Denial in this passage",AppNotice.review("we do not sell personal data").single().tag)
        assertEquals("Mixed terms or exceptions", AppNotice.review("we do not sell personal data but we share data").single().tag)
        assertTrue(AppNotice.review("sale of products").isEmpty())
        assertTrue(AppNotice.review("sharing data by default").single().tag.contains("verify scope"))
    }
    @Test fun ignoreThePlayFooterAndUnsafeLinks() {
        assertNull(AppNotice.policyLink("""<a href="https://policies.google.com/privacy">Privacy Policy</a>"""))
        fun find(url: String) = AppNotice.policyLink("""<a aria-label="Privacy Policy $url" href="$url"><div>Privacy Policy</div></a>""")
        assertEquals(AppNotice.TM_NOTICE,find(AppNotice.TM_NOTICE))
        assertEquals("https://example.org/privacy",find("http://example.org/privacy"))
        assertNull(find("http://user@example.org/privacy"))
        assertNull(find("http://localhost/privacy"))
        for (url in listOf("http://example.org/","https://127.0.0.1/","https://user@example.org/","https://localhost/","https://example.org:8443/")) assertNull(find(url))
        for (ip in listOf("10.1.0.1","172.16.0.1","192.168.1.1","169.254.1.1","100.64.0.1","127.0.0.1","::1","fd00::1")) assertFalse(AppNotice.publicAddress(InetAddress.getByName(ip)))
        assertTrue(runCatching { AppNotice.play("com.example&x=1") }.isFailure)
    }
    @Test fun keepOnlyRecognizedSwitchNames() {
        assertEquals("Do not sell or share",PrivacySwitches.known(" Do Not Sell or Share "))
        assertNull(PrivacySwitches.known("Account email"))
        assertNull(PrivacySwitches.known("Data sharing for someone@example.org"))
        assertNull(PrivacySwitches.known("Not personalized ads"))
    }
}
