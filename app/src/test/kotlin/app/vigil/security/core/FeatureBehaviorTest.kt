package app.vigil.security.core

import app.vigil.security.parental.ContentFilter
import app.vigil.security.driving.probableStop
import app.vigil.security.email.EmailScanner
import app.vigil.security.email.SenderCheck
import app.vigil.security.radar.NetworkThreatDetector
import app.vigil.security.sos.SosManager
import app.vigil.security.receipt.ReceiptVerifier
import app.vigil.security.vpnguard.*
import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress

class FeatureBehaviorTest {
    private val query = ByteArray(12).apply { this[0]=42; this[2]=1; this[5]=1 } +
        byteArrayOf(3) + "www".toByteArray() + byteArrayOf(4) + "test".toByteArray() + byteArrayOf(0,0,1,0,1)

    @Test fun refusesIncompleteQueries() {
        for (n in query.indices) {
            val short = query.copyOf(n)
            assertNull(DnsQuery.extractQuestionName(short))
            assertNull(DnsQuery.buildNxdomain(short))
        }
    }
    @Test fun refusesAmbiguousQuestions() {
        for ((offset, value) in listOf(2 to 128, 2 to 2, 5 to 2, 12 to 192, 13 to 46)) {
            val bad = query.clone().apply { this[offset] = value.toByte() }
            assertNull(DnsQuery.extractQuestionName(bad))
            assertNull(DnsQuery.questionType(bad))
            assertNull(DnsQuery.buildNxdomain(bad))
        }
    }
    @Test fun negativeResponsePreservesQuestion() {
        assertEquals("www.test", DnsQuery.extractQuestionName(query))
        val blocked = DnsQuery.buildNxdomain(query)!!
        assertEquals(42,blocked[0].toInt())
        assertEquals(131,blocked[3].toInt() and 255)
        assertArrayEquals(query.copyOfRange(12,query.size),blocked.copyOfRange(12,blocked.size))
    }
    @Test fun positiveResponseMatchesAddressFamily() {
        val addresses = listOf(InetAddress.getByName("127.0.0.1"), InetAddress.getByName("::1"))
        assertNull(DnsQuery.buildAnswer(query,28,addresses))
        val reply = DnsQuery.buildAnswer(query,1,addresses)!!
        assertEquals(1,reply[7].toInt())
        assertArrayEquals(addresses.first().address,reply.takeLast(4).toByteArray())
    }
    @Test fun domainBoundaries() {
        val trie = DomainTrie()
        trie.insert("example.test")
        assertTrue(trie.contains("a.example.test"))
        assertFalse(trie.contains("notexample.test"))
        assertFalse(trie.contains("example.test.other"))
    }
    @Test fun filtersUseActualHost() {
        assertEquals("example.test",ContentFilter.extractDomain("https://name.test:p@Example.TEST:443/path"))
        assertEquals("example.test",ContentFilter.extractDomain("//example.test#@other.test"))
        assertEquals("example.test",ContentFilter.extractDomain("example.test.?redirect=other.test"))
    }
    @Test fun emergencyContactFormatting() {
        assertEquals("+12025550122",SosManager.normalizeNumber("+1 (202) 555-0122"))
        listOf("++12025550122","120+25550122","12025550122;123","123","1234567890123456").forEach {
            assertNull(SosManager.normalizeNumber(it))
        }
    }

    @Test fun crashNeedsMovementAndAFreshStopAfterImpact() {
        val speeds = listOf(8000L to 9.0)
        assertTrue(probableStop(speeds, 10000, 11000, 0.0, 11500))
        assertFalse(probableStop(speeds, 10000, 9500, 0.0, 11500))
        assertFalse(probableStop(speeds, 10000, 11000, 0.0, 17000))
        assertFalse(probableStop(speeds, 10000, 11000, 2.0, 11500))
        assertFalse(probableStop(speeds, 12000, 13000, 1.0, 13000))
        assertFalse(probableStop(emptyList(), 10000, 11000, 0.0, 11500))
    }

    @Test fun transitionFlagAloneDoesNotGuaranteeWifiEncryption() {
        assertEquals("OPEN", NetworkThreatDetector.classifyEncryption("[OWE_TRANSITION][ESS]"))
        assertEquals("OWE", NetworkThreatDetector.classifyEncryption("[RSN-OWE-CCMP][ESS]"))
        assertEquals("WPA3", NetworkThreatDetector.classifyEncryption("[RSN-SAE-CCMP][ESS]"))
    }

    @Test fun senderVerificationRequiresAnAlignedResult() {
        fun check(auth: String) = EmailScanner.checkSender("name@example.com", auth).first
        assertEquals(SenderCheck.UNCHECKED, check("mx; dmarc=pass"))
        assertEquals(SenderCheck.UNCHECKED, check("mx; dkim=passing header.d=example.com"))
        assertEquals(SenderCheck.UNCHECKED, check("mx; dkim=pass header.d=other.test header.i=@example.com"))
        assertEquals(SenderCheck.FORGED, check("mx; dmarc=fail header.from=example.com\nmx; dmarc=pass header.from=example.com"))
        assertEquals(SenderCheck.VERIFIED, check("mx; dmarc=pass header.from=example.com"))
    }

    @Test fun conversationIsNotAReceipt() {
        for (text in listOf("See you tomorrow.", "Wave to my friend", "Orange juice", "PayPal support")) {
            val result = ReceiptVerifier.verifyText(text)
            assertNull(result.provider)
            assertEquals(ReceiptVerifier.Authenticity.INCONCLUSIVE, result.authenticity)
        }
    }

    @Test fun receiptsNeedUnambiguousProviderEvidence() {
        for (text in listOf("GHS 250.00", "Transaction ID 123456789012", "MoMo GHS 250.00",
            "MTN MoMo to Vodafone Cash GHS 250.00", "XOF 1000", "Amount: 300", "USD 100.00")) {
            assertNull(text, ReceiptVerifier.verifyText(text).provider)
        }
        assertEquals("Orange Money", ReceiptVerifier.verifyText("Orange Money XOF 1000").provider)
    }

    @Test fun receiptCurrencyAndLeapYears() {
        for (currency in listOf("GHS", "GH₵", "GHC")) {
            val text = "MTN MoMo $currency 250.00 Transaction ID 123456789012"
            val valid = ReceiptVerifier.verifyText("$text 2024-02-29")
            assertEquals("MTN MoMo", valid.provider)
            assertTrue(valid.findings.none { "Impossible date" in it.description })
            assertTrue(ReceiptVerifier.verifyText("$text 2025-02-29").findings.any { "Impossible date" in it.description })
        }
    }
}
