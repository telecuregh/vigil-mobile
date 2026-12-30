package app.vigil.security.autofill

import org.junit.Assert.assertEquals
import org.junit.Test

class AutofillUserPagesTest {
    private val suffixes = PublicSuffixes.parse("com\nco.uk\n")
    private fun offered(page: String) = AutofillPolicy.matches(AutofillPolicy.Target.Site(page, true),
        listOf(AutofillPolicy.Login("1", "https://google.com", "a", "b")), suffixes).map { it.id }

    @Test fun aPageAnyoneCanPublishGetsNoCompanyLogin() {
        assertEquals(listOf("1"), offered("accounts.google.com"))
        assertEquals(emptyList<String>(), offered("sites.google.com"))
        assertEquals(emptyList<String>(), offered("docs.google.com"))
    }
}
