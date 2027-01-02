package app.vigil.security.money

import app.vigil.security.ai.Milestone
import app.vigil.security.ai.Subscription
import java.net.InetAddress
import java.time.LocalDate
import okio.Buffer
import org.junit.Assert.*
import org.junit.Test

class SubscriptionActionsTest {
    private val today = LocalDate.of(2027,1,1)
    private val l = MailList("List","news@example.org", url = "https://example.org/u?a=1&b=2",
        via = "test@example.net", receivedMs = 40, lastSeen = "2027-01-01")
    private fun routes(service: String, source: String = "Manual") = CancelRoutes.forItem(MoneyHub.items(
        listOf(Subscription(service, "", Milestone.END, source, price = 99)),
        emptyList(), emptyList(), today).single())

    @Test fun billsHaveManagementPagesEvenWithoutAnEmailAddress() {
        assertEquals("https://www.netflix.com/cancelplan", routes("Netflix").first().uri)
        assertEquals("https://www.creativefabrica.com/my-account/subscriptions/", routes("Creative Fabrica").first().uri)
        assertEquals("https://www.spotify.com/account/subscription/manage/", routes("Spotify Premium").first().uri)
        assertEquals(CancelRoutes.PLAY, routes("Netflix", "Google Play screen").first().uri)
        assertEquals(CancelRoutes.APPLE, routes("Netflix", "APPLE.COM/BILL").first().uri)
        val unknown = routes("Unlisted")
        assertEquals(listOf(CancelRoutes.PLAY, CancelRoutes.APPLE), unknown.filterNot { it.email }.map { it.uri })
        assertTrue(unknown.single { it.email }.recipient.isEmpty())
        assertTrue(CancelRoutes.validRecipient("support+account@example.org"))
        for (invalid in listOf("", "a@b", "a@b.org?bcc=c@d.org","a@b.org\r\nBcc:c@d.org","a@example.org,b@example.org"))
            assertFalse(CancelRoutes.validRecipient(invalid))
        assertTrue(CancelRoutes.draft("Netflix", "help@example.org").startsWith("mailto:help@example.org?subject=Cancel"))
    }

    @Test fun staleCancellationDoesNotCompleteANewAttempt() {
        val notice = Subscription("Netflix", "", Milestone.END, "Connected email", sender = "info@netflix.com",
            cancelNotice = true, seen = "2026-10-09")
        val mark = Mark("netflix", cancelAsked = "2026-12-02", sawConfirmation = "2026-11-01")
        val result = MoneyHub.items(listOf(notice), emptyList(), listOf(mark), today).single()
        assertEquals(Status.NOT_CONFIRMED, result.status)
        assertTrue(result.counted)
    }

    @Test fun newestLinkWinsRegardlessOfReadOrderAndRetainsProgress() {
        val old = l.copy(url = "https://example.org/old", receivedMs = 15, asked = "2026-12-12")
        assertEquals(l, ListDelivery.newest(old, l))
        assertEquals(l, ListDelivery.newest(l, old))
        assertEquals(l.copy(asked = old.asked), ListDelivery.refresh(old,l))
        assertEquals(l, ListDelivery.refresh(l,old))
        assertTrue(runCatching { ListDelivery.newest(l,old.copy(via = "other@example.org")) }.isFailure)
        assertFalse(l.toString().contains("example"))
    }

    @Test fun trustedProviderMustIdentifyTheSignatureCoveringBothHeaders() {
        // Structural header metadata only. The trusted provider supplies the result.
        val tags = "d=example.org; s=mail; h=from:subject:list-unsubscribe:\r\n list-unsubscribe-post; b=abcdefgh1234"
        val pass = "mx.google.com; dkim=pass header.i=@example.org header.s=mail header.b=abcdefgh"
        val header = "<https://example.org/u>"
        assertTrue(ListDelivery.oneClick("  List-Unsubscribe = One-Click "))
        assertFalse(ListDelivery.oneClick("x-List-Unsubscribe=One-Click"))
        assertFalse(ListDelivery.oneClick("List-Unsubscribe=One-Click;extra"))
        assertTrue(ListDelivery.covered(pass,listOf(tags),header))
        assertFalse(ListDelivery.covered(pass,listOf(tags,tags),header))
        assertFalse(ListDelivery.covered(pass,listOf(tags),header+", "+header))
        assertFalse(ListDelivery.covered(pass,listOf(tags.replace("list-unsubscribe-post","date")),header))
        assertFalse(ListDelivery.covered(pass.replace("pass","fail"),listOf(tags),header))
        assertFalse(ListDelivery.covered(pass.replace("abcdefgh","different"),listOf(tags),header))
        assertFalse(ListDelivery.covered(pass.replace("example.org","other.org"),listOf(tags),header))
        assertFalse(ListDelivery.covered("",listOf(tags),header))
    }

    @Test fun oneClickUsesTheExactEndpointWithNoCredentials() {
        val request = Unsubscriber.request(l.url)
        assertEquals(l.url, request.url.toString())
        assertEquals("POST", request.method)
        assertNull(request.header("Cookie"))
        assertNull(request.header("Authorization"))
        val body = Buffer()
        requireNotNull(request.body).writeTo(body)
        assertEquals("List-Unsubscribe=One-Click",body.readUtf8())
        for (bad in listOf("https://account:pass@example.org/u", "https://example.org:8443/u", "https://[::1]/",
                "https://127.1/u", "https://localhost./u", "https://10.0.0.1/u", "https://files.internal/u", "http://example.org/unsubscribe"))
            assertFalse(bad,Unsubscriber.fit(bad))
        for (bad in listOf("127.0.0.1","10.0.1.1","::1","fc00::5","fe80::1","100.64.0.1","169.254.1.1"))
            assertFalse(bad, Unsubscriber.publicAddress(InetAddress.getByName(bad)))
    }

    @Test fun manualLinksRemainBoundToTheirOriginalHeader() = kotlinx.coroutines.runBlocking {
        val original = l.copy(url = "https://example.org/unsubscribe")
        val route = requireNotNull(Unsubscriber.web(original))
        assertEquals(route, Unsubscriber.manual(original, route))
        assertEquals(Unsubscriber.Result.Unsafe, Unsubscriber.manual(l,route))
        assertEquals(Unsubscriber.Result.Unsafe, Unsubscriber.manual(l,route.copy(email=true)))
    }

    @Test fun manualAlternativesCannotSendAPostOrPretendAnEmailWentOut() {
        val candidate = l.copy(mailto = "mailto:remove@example.org?subject=leave")
        assertEquals(l.url, Unsubscriber.web(candidate)?.uri)
        val draft = requireNotNull(Unsubscriber.draft(candidate))
        assertTrue(draft.email)
        assertEquals("mailto:remove@example.org?subject=leave&body=unsubscribe",draft.uri)
        assertEquals(Unsubscriber.Result.Finish(l.url,false),Unsubscriber.go(candidate,{ fail(); true },null))
        assertTrue(Unsubscriber.ignored(candidate.copy(userFinished = "2026-11-01")))
    }
}
