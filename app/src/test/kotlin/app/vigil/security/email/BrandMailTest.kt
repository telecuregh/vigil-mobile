package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.ml.BrandList
import app.vigil.security.ml.FreshMessagesTest
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

class BrandMailTest {
    companion object {
        @BeforeClass @JvmStatic fun load() = FreshMessagesTest.load()
    }

    @Test fun listedMailDomainsAreExactAndSeparateFromWebsites() {
        for ((name, host) in listOf(
            "Dropbox" to "dropboxmail.com",
            "Dropbox" to "dropbox.zendesk.com",
            "Shopify" to "shopify-billpay.melio.com",
            "Airbnb" to "airbnb.zendesk.com",
            "Netflix" to "mailer.netflix.com",
            "OpenAI" to "tm1.openai.com",
            "Facebook" to "go.metamail.com",
            "Microsoft" to "accountprotection.microsoft.com",
            "Coinbase" to "updates.coinbase.com",
            "Creative Fabrica" to "creativefabrica.com"
        )) {
            val brand = requireNotNull(BrandMail.named(name)) { name }
            assertTrue(name, BrandMail.represents(brand,host))
            assertNotNull(BrandMail.exact(host.uppercase()))
            assertNull(BrandMail.exact("other." + host))
            assertNull(BrandMail.exact(host + ".example.org"))
            assertFalse(BrandMail.represents(brand,host + ".example.org"))
        }
        val shop = requireNotNull(BrandMail.named("Shopify Billing"))
        assertFalse(shop.owns("shopify-billpay.melio.com"))
        assertFalse(BrandMail.represents(shop, "melio.com"))
        assertFalse(BrandMail.represents(shop, "other.melio.com"))
        assertFalse(BrandMail.represents(shop, "dropbox.zendesk.com"))
        assertFalse(BrandMail.represents(shop, "billing.shopify-billpay.melio.com"))
        assertFalse("melio.com" in BrandList.sites)
    }

    @Test fun publicMailboxDisplayNamesCannotEstablishACompanyIdentity() {
        assertFalse(BrandMail.represents(requireNotNull(BrandList.named("Google")), "gmail.com"))
        assertFalse(BrandMail.represents(requireNotNull(BrandList.named("Microsoft")), "outlook.com"))
        assertNull(BrandMail.find("a@gmail.com","a@gmail.com"))
        assertNull(BrandMail.find("a@one.example.org <info@mailer.netflix.com>", "info@mailer.netflix.com"))
        assertNull(BrandMail.find("a@mailer.netflix.com.example.org","a@mailer.netflix.com.example.org"))
        assertEquals("Apple", BrandList.primaryName("apple.com"))
        assertEquals("Amazon", BrandList.primaryName("amazon.com"))
        assertNull(BrandList.primaryName("apple.com.example.org"))
    }

    @Test fun billingVendorIsOnlyRecognizedAsTheListedSender() {
        val domain = "shopify-billpay.melio.com"
        val from = "Shopify Billing <billing@$domain>"
        val result = EmailScanner.scanRaw(null, "", from, "")
        val row = SenderVerification.rows(result).single { it.label == "Published sender domain" }
        assertTrue(row.note.contains("unavailable"))
        assertFalse(row.good || result.vouched)
        assertTrue(result.findings.toString(), result.findings.none {
            it.startsWith("Brand name used") || it.contains("Calls itself") || it.startsWith("Display name says")
        })
        assertFalse(BrandMail.represents(requireNotNull(BrandMail.named("Dropbox")),domain))
        assertNull(BrandMail.find("a@other.melio.com","a@other.melio.com"))
        assertNull(BrandMail.find("a@other.zendesk.com","a@other.zendesk.com"))
    }

    @Test fun publishedSenderCanStillFailAuthenticationAndAttachmentsAreIndependent() {
        // Public sender from https://help.netflix.com/en/node/48042
        val account = "Netflix <info@mailer.netflix.com>"
        val unchecked = EmailScanner.scanRaw(null, "",account,"")
        assertFalse(unchecked.vouched)
        val pass = EmailScanner.scanMail(null, "",account,"",auth="mx.example; dmarc=pass header.from=mailer.netflix.com")
        val row = SenderVerification.rows(pass).single { it.label == "Published sender domain" }
        assertTrue(row.note.contains("passed"))
        assertFalse(row.good || row.bad)
        val fail = EmailScanner.scanMail(null,"",account,"",auth="mx.example; dmarc=fail header.from=mailer.netflix.com")
        assertTrue(fail.severity >= Severity.MEDIUM)
        assertFalse(fail.vouched)
        assertTrue(SenderVerification.rows(fail).single { it.label == "Published sender domain" }.note.contains("failed"))
        val file = EmailScanner.scanRaw(null,"",account,"",attachments=listOf("attachment.exe"),senderCheck=SenderCheck.VERIFIED)
        assertTrue(file.findings.any { it.startsWith("Risky attachment") })
    }

    @Test fun officialBillingDomainDoesNotCreateAMismatchOrAuthorizeAFreeMailboxReply() {
        // Published OpenAI billing address. The Reply-To test is an independent routing check.
        val account = "OpenAI <billing@tm1.openai.com>"
        val r = EmailScanner.scanMail(null,"",account,"",auth="mx.example; dmarc=pass header.from=tm1.openai.com")
        assertTrue(r.findings.toString(),r.findings.none { it.contains("Calls itself") || it.startsWith("Display name says") })
        assertTrue(r.severity < Severity.MEDIUM)
        assertTrue(EmailScanner.replyLooksOff("openai.com","gmail.com"))
        val dropbox = EmailIdentity.check("", "Dropbox", "a@dropboxmail.com", "", "", SenderCheck.VERIFIED, false)
        assertTrue(dropbox.toString(),dropbox.none { it.text.startsWith("Calls itself") })
        val impostor = EmailIdentity.check("", "Dropbox", "a@dropboxmail.com.example.org", "", "", SenderCheck.VERIFIED, false)
        assertTrue(impostor.any { it.text.startsWith("Calls itself") })
    }
}
