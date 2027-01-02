package app.vigil.security.ml

import app.vigil.security.ai.InternationalRequest
import app.vigil.security.ai.VigilAutoReview
import app.vigil.security.core.Severity
import app.vigil.security.email.EmailScanner
import app.vigil.security.email.LinkText
import app.vigil.security.email.MailIntent
import app.vigil.security.email.SenderCheck
import app.vigil.security.gateway.UserAiPolicy
import org.junit.Assert.*
import org.junit.Test

/** Structural checks on tokens and host boundaries only. Excluded from field scores. */
class DetectionAccuracyTest {
    @Test fun sharedProvidersNeverSupplyTheirOwnTrustToATenant() {
        for (host in listOf("sites.google.com", "a.sites.google.com", "a.github.io",
            "a.b.blob.core.windows.net", "a.storage.googleapis.com", "a.s3.amazonaws.com")) {
            assertTrue(host, UrlFeaturizer.sharedHost(host))
            assertFalse(host, UrlFeaturizer.isAllowlisted(UrlFeaturizer.parse(host)))
            assertEquals(host, UrlFeaturizer.ReputationTier.UNKNOWN, UrlFeaturizer.hostReputationTier(host))
            assertEquals(host, UrlFeaturizer.linkSite(host))
        }
        assertFalse(UrlFeaturizer.sharedHost("othersites.google.com"))
        assertFalse(UrlFeaturizer.sharedHost("sites.google.com.example.org"))
        assertTrue(UrlFeaturizer.isAllowlisted(UrlFeaturizer.parse("accounts.google.com")))
        val page = UrlAnalyzer.analyze(null, "https://sites.google.com/view/gallery")
        assertTrue(page.safe)
        assertTrue(page.reasons.none { "allowlist" in it })
        assertFalse(BrandNames.imitated(UrlFeaturizer.parse("storage.googleapis.com/file")))
        assertFalse(BrandNames.imitated(UrlFeaturizer.parse("gallery.storage.googleapis.com/file")))
        assertTrue(BrandNames.imitated(UrlFeaturizer.parse("paypal-login.storage.googleapis.com/")))
    }

    @Test fun aProviderInCommonDoesNotMakeTwoWebsitesIdentical() {
        fun compare(a: String, b: String) = LinkText.judge(a, b, "https://$b/", true, true, true)
        assertEquals(LinkText.Verdict.MISMATCH, compare("a.github.io", "b.github.io"))
        assertEquals(LinkText.Verdict.MISMATCH, compare("a.sites.google.com", "b.sites.google.com"))
        assertEquals(LinkText.Verdict.SAME, compare("a.github.io", "a.github.io"))
        assertEquals(LinkText.Verdict.SAME, compare("www.google.com", "accounts.google.com"))
        val mismatch = EmailScanner.scanRaw(null, "", "", "", htmlIn =
            """<a href="https://b.github.io/">https://a.github.io</a>""")
        assertTrue(mismatch.findings.any { it.startsWith("Link text shows") })
        assertTrue(mismatch.severity >= Severity.MEDIUM)
    }

    @Test fun maskedLabelsStayLocalWithoutCountingParametersAsInstructions() {
        for (fields in listOf("u*****me: x p****rrd: y", "u****me: x pa*****d: y")) {
            assertTrue(UserAiPolicy.localOnly(fields, emptyList()))
            assertNull(CredentialLure.review(fields))
            val request = "$fields https://example.test/"
            val vote = VigilAutoReview.signals(request).single { it.id == "loginfields" }
            assertFalse(vote.strong)
            assertFalse(vote.text.contains('*'))
            assertNull(CredentialLure.review("https://example.test/?user=x&password=y"))
            assertNull(CredentialLure.review("$fields https://accounts.google.com/"))
        }
    }

    @Test fun serviceRequestsNeedTheirOwnDestination() {
        for ((tokens, official) in listOf(
            "carte Vitale / expiration / renouveler" to "ameli.fr",
            "Assurance Maladie / nouvelle carte Vitale / formulaire" to "www.ameli.fr",
            "ANTAI / paiement / retard" to "amendes.gouv.fr",
            "colis / adresse / mettre à jour" to "chronopost.fr"
        )) {
            val url = "https://example.test/"
            assertNotNull(tokens, InternationalRequest.review("$tokens $url"))
            assertNull(tokens, InternationalRequest.review(tokens))
            assertNull(tokens, InternationalRequest.review("$tokens https://$official/ $url"))
            assertNull(tokens, InternationalRequest.review("arnaque / $tokens $url"))
            assertNull(tokens, InternationalRequest.review("$url $tokens"))
        }
    }

    @Test fun referencesCannotSuppressRequestsOrTechnicalEvidence() {
        val reference = UrlAnalyzer.analyze(null, "Example.ORG/Sale")
        assertTrue(PublicationMail.direct(reference))
        assertFalse(PublicationMail.direct(reference.copy(finalUrl = "http://example.org/sale")))
        val url = "https://example.org/"
        val links = listOf(UrlAnalyzer.analyze(null, url))
        for (label in listOf("leave a review", "newsletter / unsubscribe")) {
            val text = "feedback / $label / $url"
            assertTrue(MailIntent.referenceOnly(text, links))
            assertFalse(MailIntent.referenceOnly("$text / password", links))
            assertFalse(MailIntent.referenceOnly("$text / pay now", links))
            assertFalse(MailIntent.referenceOnly(text, listOf(links.single().copy(severity = Severity.MEDIUM))))
            assertFalse(MailIntent.referenceOnly(text, listOf(links.single().copy(hosts = listOf("a","b")))))
            val failed = EmailScanner.scanRaw(null, "", "", text, senderCheck = SenderCheck.FORGED)
            assertTrue(failed.severity >= Severity.MEDIUM)
        }
    }
}
