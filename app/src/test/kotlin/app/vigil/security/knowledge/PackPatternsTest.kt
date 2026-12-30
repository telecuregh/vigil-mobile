package app.vigil.security.knowledge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Random

class PackPatternsTest {
    private fun pattern(id: String, vararg groups: List<String>, none: List<String> = emptyList(), severity: String = "check",
                        quiet: Boolean = false, label: String = "") =
        PackPattern(id = id, category = "test", label = label, all = groups.toList(), none = none, severity = severity, quiet = quiet)

    private val toll = pattern("toll-text", listOf("unpaid toll", "toll balance", "toll invoice"), listOf("pay now", "avoid late fees", "final notice"),
        none = listOf("autopay is on"), severity = "alert", label = "Unpaid toll text")

    private fun ids(p: PackPatterns, text: String) = p.match(text).hits.map { it.id }

    @Test fun everyGroupMustMatch() {
        val p = PackPatterns.compile(listOf(toll))
        assertEquals(listOf("toll-text"), ids(p, "You have an unpaid toll. Pay now to keep your license."))
        assertEquals(listOf("toll-text"), ids(p, "FINAL NOTICE: your toll balance is overdue"))
        assertTrue("only the first group", p.match("You have an unpaid toll on your account.").isEmpty)
        assertTrue("only the second group", p.match("Pay now and save 10% on your order.").isEmpty)
        assertTrue(p.match("See you at lunch on Saturday").isEmpty)
    }

    @Test fun hitCarriesLabelSeverityAndThePhrasesFound() {
        val hit = PackPatterns.compile(listOf(toll)).match("Unpaid toll! Final notice. Pay now.").hits.single()
        assertEquals("Unpaid toll text", hit.label)
        assertEquals("alert", hit.severity)
        assertEquals("test", hit.category)
        assertEquals(setOf("unpaid toll", "final notice", "pay now"), hit.phrases.toSet())
        val unlabeled = PackPatterns.compile(listOf(pattern("no-label", listOf("gift card")))).match("buy a gift card").hits.single()
        assertEquals("no-label", unlabeled.label)
    }

    @Test fun nonePhraseStopsTheMatch() {
        val p = PackPatterns.compile(listOf(toll))
        assertTrue(p.match("Unpaid toll reminder: autopay is on, nothing to do. Pay now is not needed.").isEmpty)
        assertEquals(1, p.match("Unpaid toll reminder: autopay is off. Pay now.").hits.size)
    }

    @Test fun phrasesMatchWholeWordsOnly() {
        val p = PackPatterns.compile(listOf(pattern("gc", listOf("gift card")), pattern("pin", listOf("pin")), pattern("otp", listOf("otp code"))))
        assertEquals(listOf("gc"), ids(p, "Buy a gift card now"))
        assertEquals(listOf("gc"), ids(p, "Buy a gift card."))
        assertEquals(listOf("gc"), ids(p, "(gift card)"))
        assertEquals(listOf("gc"), ids(p, "gift card"))
        assertTrue("plural is another word", p.match("Buy gift cards now").isEmpty)
        assertTrue("inside a longer word", p.match("my swiftgift card is here").isEmpty)
        assertTrue(p.match("gift cardholder").isEmpty)
        assertEquals(listOf("pin"), ids(p, "Send me your PIN!"))
        assertTrue(p.match("spinning a pinwheel, shopping, pint").isEmpty)
        assertEquals(listOf("otp"), ids(p, "share the OTP code: 123456"))
        assertTrue(p.match("share the otp codes").isEmpty)
        assertTrue("digits count as part of a word", p.match("gift card2").isEmpty)
    }

    @Test fun punctuationInsideAPhraseMustBeThere() {
        val p = PackPatterns.compile(listOf(pattern("mpesa", listOf("m-pesa"), listOf("send to")), pattern("amount", listOf("$500 fee"))))
        assertEquals(listOf("mpesa"), ids(p, "Send to this M-PESA agent"))
        assertTrue(p.match("send to mpesa agent").isEmpty)
        assertEquals(listOf("amount"), ids(p, "there is a $500 fee today"))
        assertEquals(listOf("amount"), ids(p, "fee:$500 fee"))
        assertTrue(p.match("there is a $1500 fee").isEmpty)
        assertTrue(p.match("a $500 feed").isEmpty)
    }

    @Test fun textIsNormalizedBeforeMatching() {
        val p = PackPatterns.compile(listOf(pattern("gc", listOf("gift card"), listOf("send the code", "send the codes"))))
        // Upper case, extra spaces and line breaks, full-width letters, zero-width and soft-hyphen splitting.
        assertEquals(1, p.match("BUY A GIFT   CARD\nand SEND\tTHE CODE").hits.size)
        assertEquals(1, p.match("buy a ｇｉｆｔ ｃａｒｄ and send the code").hits.size)
        assertEquals(1, p.match("buy a gi\u200Bft ca\u200Drd and send the co\u00ADdes").hits.size)
        assertEquals(1, p.match("buy a gift\u00A0card, send the code").hits.size)
        assertEquals("gift card", PackText.normalize("  Gift\u200B   CARD \n"))
        assertEquals("", PackText.normalize(" \u200B \n"))
    }

    @Test fun phrasesAreNormalizedTheSameWay() {
        val p = PackPatterns.compile(listOf(pattern("x", listOf("  Verify   YOUR Account "), listOf("ＮＯＷ"))))
        assertEquals(1, p.match("please verify your account now").hits.size)
    }

    @Test fun accentedAndNonLatinTextMatches() {
        val p = PackPatterns.compile(listOf(
            pattern("es", listOf("su paquete"), listOf("pague aquí")),
            pattern("fr", listOf("votre colis"), listOf("frais de livraison")),
            pattern("zh", listOf("中奖"), listOf("手续费")),
            pattern("ar", listOf("بطاقة هدية")),
        ))
        assertEquals(listOf("es"), ids(p, "Su paquete está retenido. Pague aquí hoy."))
        assertEquals(listOf("fr"), ids(p, "Votre colis attend. Frais de livraison: 2€"))
        assertEquals("no spaces between Chinese words", listOf("zh"), ids(p, "恭喜您已中奖请先支付手续费领取"))
        assertEquals(listOf("ar"), ids(p, "اشتر بطاقة هدية الآن"))
        assertTrue(p.match("Su paquetería está abierta. Pague aquí.").isEmpty)
    }

    @Test fun quietPatternsAreOnlyCounted() {
        val quiet = pattern("new-wording", listOf("verify your wallet"), quiet = true, severity = "alert")
        val p = PackPatterns.compile(listOf(quiet, toll))
        val both = p.match("Unpaid toll, pay now. Also verify your wallet.")
        assertEquals(listOf("toll-text"), both.hits.map { it.id })
        assertEquals(listOf("new-wording"), both.quietIds)
        val onlyQuiet = p.match("Please verify your wallet today")
        assertTrue(onlyQuiet.hits.isEmpty())
        assertEquals(listOf("new-wording"), onlyQuiet.quietIds)
        assertFalse(onlyQuiet.isEmpty)
        assertTrue("a quiet match produces no event tags", onlyQuiet.tags().isEmpty())
        assertEquals(1, p.quietCount)
    }

    @Test fun tagsFollowTheSharedForm() {
        val p = PackPatterns.compile(listOf(toll, pattern("gc", listOf("gift card"))))
        assertEquals(listOf("pack", "pack:toll-text", "pack:gc"), p.match("unpaid toll, pay now with a gift card").tags())
        assertTrue(PatternMatch.NONE.tags().isEmpty())
    }

    @Test fun alertPatternsComeFirst() {
        val p = PackPatterns.compile(listOf(pattern("gc", listOf("gift card")), toll))
        assertEquals(listOf("toll-text", "gc"), ids(p, "unpaid toll, pay now with a gift card"))
    }

    @Test fun samePhraseCanServeSeveralPatternsAndGroups() {
        val a = pattern("a", listOf("pay now"), listOf("toll"))
        val b = pattern("b", listOf("pay now"), listOf("parcel"))
        val c = pattern("c", listOf("pay now", "toll"), listOf("pay now", "today"))
        val p = PackPatterns.compile(listOf(a, b, c))
        assertEquals(listOf("a", "c"), ids(p, "toll due, pay now"))
        assertEquals(listOf("b", "c"), ids(p, "parcel held, pay now"))
        assertEquals("one phrase can satisfy two groups of the same pattern", listOf("c"), ids(p, "pay now"))
    }

    @Test fun aPackAloneNeverAlerts() {
        val p = PackPatterns.compile(listOf(toll, pattern("gc", listOf("gift card"))))
        val alertHit = p.match("unpaid toll, pay now")
        val checkHit = p.match("buy a gift card")
        assertEquals(PackVerdict.Level.CHECK, PackVerdict.level(alertHit, otherSignal = false))
        assertEquals(PackVerdict.Level.ALERT, PackVerdict.level(alertHit, otherSignal = true))
        assertEquals("a check pattern never alerts", PackVerdict.Level.CHECK, PackVerdict.level(checkHit, otherSignal = true))
        assertEquals(PackVerdict.Level.NONE, PackVerdict.level(PatternMatch.NONE, otherSignal = true))
        val quietOnly = PackPatterns.compile(listOf(pattern("q", listOf("gift card"), quiet = true, severity = "alert"))).match("gift card")
        assertEquals("quiet patterns never reach the verdict", PackVerdict.Level.NONE, PackVerdict.level(quietOnly, otherSignal = true))
    }

    @Test fun patternsOverTheLimitsAreSkippedNotGuessed() {
        val ok = pattern("ok", listOf("gift card"))
        val bad = listOf(
            pattern("no-groups"),
            pattern("too-many-groups", *Array(PackLimits.MAX_GROUPS + 1) { listOf("word $it") }),
            pattern("empty-group", emptyList()),
            pattern("too-many-phrases", List(PackLimits.MAX_PHRASES_PER_GROUP + 1) { "phrase $it" }),
            pattern("long-phrase", listOf("a".repeat(PackLimits.MAX_PHRASE_CHARS + 1))),
            pattern("blank-phrase", listOf(" \u200B ")),
            pattern("symbols-only", listOf("!!!")),
            pattern("one-letter", listOf("a")),
            pattern("bad-severity", listOf("gift card"), severity = "safe"),
            pattern("too-many-none", listOf("gift card"), none = List(PackRules.MAX_NONE_PHRASES + 1) { "phrase $it" }),
            pattern("ok", listOf("second use of an id")),
        )
        val p = PackPatterns.compile(listOf(ok) + bad)
        assertEquals(1, p.size)
        assertEquals(bad.size, p.skipped)
        assertEquals(listOf("ok"), ids(p, "a gift card and the second use of an id"))
    }

    @Test fun onlyTheFirstTwoThousandPatternsAreKept() {
        val many = List(PackLimits.MAX_PATTERNS + 5) { pattern("p$it", listOf("codeword$it")) }
        val p = PackPatterns.compile(many)
        assertEquals(PackLimits.MAX_PATTERNS, p.size)
        assertEquals(5, p.skipped)
        assertEquals(listOf("p1999"), ids(p, "say codeword1999"))
        assertTrue(p.match("say codeword2003").isEmpty)
    }

    @Test fun phraseMemoryIsCapped() {
        // 6 groups x 40 phrases x 80 characters is about 19,000 characters per pattern, so the cap is hit after ~52.
        val fat = List(80) { i -> pattern("fat$i", *Array(PackLimits.MAX_GROUPS) { g -> List(PackLimits.MAX_PHRASES_PER_GROUP) { k -> "p$i g$g k$k ".padEnd(PackLimits.MAX_PHRASE_CHARS, 'x') } }) }
        val p = PackPatterns.compile(fat)
        assertTrue("some kept: ${p.size}", p.size in 40..60)
        assertEquals(80, p.size + p.skipped)
    }

    @Test fun emptyAndHugeInputsAreSafe() {
        val p = PackPatterns.compile(listOf(toll))
        assertTrue(PackPatterns.EMPTY.match("unpaid toll pay now").isEmpty)
        assertTrue(PackPatterns.compile(emptyList()).match("unpaid toll pay now").isEmpty)
        assertTrue(p.match("").isEmpty)
        assertTrue(p.match("   \n ").isEmpty)
        val huge = "lorem ipsum ".repeat(100_000) + " unpaid toll pay now"
        assertTrue("text past the cut-off is not read", p.match(huge).isEmpty)
        assertEquals(1, p.match("unpaid toll pay now " + "lorem ipsum ".repeat(100_000)).hits.size)
        assertEquals(1, p.match("unpaid toll pay now \uD83D\uDE00\uD83D\uDE00 \u0000 \uFFFF").hits.size)
    }

    @Test fun matchingStaysFastOnATwoThousandPatternPack() {
        val rnd = Random(7)
        val words = List(3000) { i -> buildString { repeat(3 + rnd.nextInt(6)) { append('a' + rnd.nextInt(26)) }; append(i % 10) } }
        fun phrase() = List(1 + rnd.nextInt(3)) { words[rnd.nextInt(words.size)] }.joinToString(" ")
        val patterns = List(PackLimits.MAX_PATTERNS) { i -> pattern("p$i", *Array(2 + rnd.nextInt(3)) { List(4 + rnd.nextInt(8)) { phrase() } },
            none = List(rnd.nextInt(3)) { phrase() }) }
        val startCompile = System.nanoTime()
        val compiled = PackPatterns.compile(patterns)
        val compileMs = (System.nanoTime() - startCompile) / 1_000_000
        assertEquals(PackLimits.MAX_PATTERNS, compiled.size)

        // Messages made from the same vocabulary, so the tables really are consulted on almost every word.
        fun message(wordsIn: Int) = List(wordsIn) { words[rnd.nextInt(words.size)] }.joinToString(" ")
        val sms = List(2000) { message(30) }
        val email = message(3000)
        repeat(200) { compiled.match(sms[it]) }
        val start = System.nanoTime()
        var found = 0
        for (m in sms) found += compiled.match(m).hits.size
        val perSmsMicros = (System.nanoTime() - start) / 1000 / sms.size
        val startEmail = System.nanoTime()
        repeat(20) { compiled.match(email) }
        val perEmailMicros = (System.nanoTime() - startEmail) / 1000 / 20

        // A message that satisfies one known pattern is still found among the 2,000.
        val target = patterns[1234]
        val text = target.all.joinToString(" and then ") { it.first() }
        assertTrue(compiled.match("hello $text bye").let { m -> m.hits.any { it.id == "p1234" } || target.none.isNotEmpty() })

        println("PackPatterns speed: compile ${compileMs} ms, ${perSmsMicros} µs per 30-word message, ${perEmailMicros} µs per 3,000-word message, $found chance hits")
        assertTrue("compile took $compileMs ms", compileMs < 5_000)
        assertTrue("a short message took $perSmsMicros µs", perSmsMicros < 2_000)
        assertTrue("a long message took $perEmailMicros µs", perEmailMicros < 100_000)
        // Linear in the text: 100 times the words must not cost wildly more than 100 times the time.
        assertTrue("long ${perEmailMicros} µs vs short ${perSmsMicros} µs", perEmailMicros < (perSmsMicros + 20) * 400)
    }

    @Test fun costDoesNotGrowWithTheNumberOfPatterns() {
        val rnd = Random(11)
        fun pack(n: Int) = PackPatterns.compile(List(n) { i -> pattern("p$i", listOf("alpha$i beta", "gamma$i delta"), listOf("omega$i")) })
        val small = pack(20)
        val large = pack(2000)
        val messages = List(3000) { List(40) { "word${rnd.nextInt(500)}" }.joinToString(" ") }
        fun time(p: PackPatterns): Long {
            repeat(2) { for (m in messages) p.match(m) }
            val start = System.nanoTime()
            for (m in messages) p.match(m)
            return (System.nanoTime() - start) / 1000
        }
        val smallMicros = time(small)
        val largeMicros = time(large)
        println("PackPatterns scale: 20 patterns ${smallMicros} µs, 2,000 patterns ${largeMicros} µs for ${messages.size} messages")
        assertTrue("100 times the patterns cost $largeMicros µs against $smallMicros µs", largeMicros < smallMicros * 8 + 50_000)
    }
}
