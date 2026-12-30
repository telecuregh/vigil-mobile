package app.vigil.security.lookat

import org.junit.Assert.*
import org.junit.Test

class LookRulesTest {
    private fun report(text: String = "", codes: List<String> = emptyList(), hits: List<RuleHit> = emptyList(), receipt: Boolean = false, not: List<String> = emptyList()) =
        LookRules.report(text, codes.map(LookCodes::read), hits, receipt, not)

    @Test fun nothingFoundIsNeverCalledSafe() {
        val r = report("Hello neighbor, the block party is Saturday.")
        assertEquals(LookLevel.NOTHING_FOUND, r.level)
        assertEquals(LookRules.HEAD_NOTHING, r.headline)
        assertTrue(LookLevel.entries.none { it.name.contains("SAFE") })
    }
    @Test fun blankPictureSaysNothingWasChecked() {
        val r = report()
        assertEquals(LookLevel.NOTHING_READ, r.level)
        assertEquals(LookRules.HEAD_UNREAD, r.headline)
        assertFalse(LookRules.TODO_VERIFY in r.todo)
    }
    @Test fun aFailedCheckChangesTheHeadline() = assertEquals(LookRules.HEAD_UNCHECKED, report("hi", not = listOf("Scam wording")).headline)
    @Test fun worstHitWinsAndComesFirst() {
        val r = report("x", hits = listOf(RuleHit(LookLevel.CAUTION, "a", "a"), RuleHit(LookLevel.DANGER, "b", "b", todo = "do b")))
        assertEquals(LookLevel.DANGER, r.level)
        assertEquals("b", r.findings.first().title)
        assertEquals(LookRules.TODO_DANGER, r.todo.first())
        assertTrue("do b" in r.todo)
    }
    @Test fun noteDoesNotRaiseTheLevel() =
        assertEquals(LookLevel.NOTHING_FOUND, report("x", hits = listOf(RuleHit(LookLevel.NOTHING_FOUND, "a", "a"))).level)

    @Test fun parkingStickerAdvice() {
        assertTrue(LookRules.TODO_PARKING in report("PAY TO PARK zone 4411", listOf("https://parkfast-pay.example/z")).todo)
        assertFalse(LookRules.TODO_PARKING in report("Menu", listOf("https://cafe.example")).todo)
    }
    @Test fun billAndReceiptAdvice() {
        assertTrue(LookRules.TODO_BILL in report("Amount due: $41.20").todo)
        assertTrue(LookRules.TODO_RECEIPT in report("You sent $5", receipt = true).todo)
    }
    @Test fun signInSecretsAreNeverShown() {
        val c = LookCodes.read("otpauth://totp/Acme:me?secret=JBSWY3DPEHPK3PXP")
        assertEquals(CodeKind.SECRET, c.kind); assertEquals("", c.shown); assertEquals("", c.target)
        assertEquals("", LookCodes.read("FIDO:/123456").shown)
    }
    @Test fun wifiShowsNameNotPassword() {
        val c = LookCodes.read("WIFI:S:Cafe\\;Guest;T:WPA;P:hunter22;;")
        assertEquals("Cafe;Guest", c.shown); assertEquals("", c.target)
        assertFalse(c.toString().contains("hunter22"))
        assertEquals("open", LookCodes.read("WIFI:T:nopass;S:Free;;").target)
    }
    @Test fun codeKinds() {
        assertEquals(CodeKind.WEB, LookCodes.read("https://example.com/a").kind)
        assertEquals(CodeKind.PAY_APP, LookCodes.read("https://cash.app/\$bob").kind)
        assertEquals(CodeKind.WEB, LookCodes.read("https://cash.app.evil.example/x").kind)
        assertEquals(CodeKind.CRYPTO, LookCodes.read("bitcoin:1abc?amount=1").kind)
        assertEquals(CodeKind.APP, LookCodes.read("intent://x#Intent;end").kind)
        assertEquals("pay now", LookCodes.read("SMSTO:12345:pay now").target)
        assertEquals(CodeKind.PLAIN, LookCodes.read("012345678905").kind)
    }
    @Test fun cryptoAndPasskeyCodesAreCautions() {
        assertEquals(LookLevel.CAUTION, report(codes = listOf("bitcoin:1abc")).level)
        assertEquals(LookLevel.CAUTION, report(codes = listOf("FIDO:/99")).level)
        assertEquals(LookLevel.NOTHING_FOUND, report(codes = listOf("tel:18005550100")).level)
    }
}
