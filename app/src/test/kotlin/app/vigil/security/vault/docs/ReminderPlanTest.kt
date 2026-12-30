package app.vigil.security.vault.docs

import app.vigil.security.vault.ItemType
import app.vigil.security.vault.VaultItem
import app.vigil.security.vault.docs.ReminderPlan.Entry
import app.vigil.security.vault.docs.ReminderPlan.Sent
import org.junit.Assert.*
import org.junit.Test
import java.time.LocalDate

class ReminderPlanTest {
    private val due = LocalDate.of(2027, 10, 31)
    private fun entry(kind: DocKind = DocKind.PASSPORT, id: String = "a", on: LocalDate = due) = Entry(id, kind, on, ReminderPlan.usual(kind))
    /** Runs the daily look over [days] and gives the days on which something was said. */
    private fun run(entries: List<Entry>, days: Sequence<LocalDate>, start: List<Sent> = emptyList()): Pair<List<Pair<LocalDate, Long>>, List<Sent>> {
        var sent = start; val said = ArrayList<Pair<LocalDate, Long>>()
        for (d in days) { val t = ReminderPlan.turn(entries, sent, d); sent = t.sent; t.notices.forEach { said += d to it.days } }
        return said to sent
    }
    private fun every(from: String, to: String, step: Long = 1) = generateSequence(LocalDate.parse(from)) { it.plusDays(step) }.takeWhile { it <= LocalDate.parse(to) }

    @Test fun aPassportsWholeLife() = assertEquals(listOf("2027-01-31", "2027-04-30", "2027-09-01", "2027-10-31", "2027-11-01"),
        run(listOf(entry()), every("2026-12-01", "2028-03-01")).first.map { it.first.toString() })
    @Test fun usualTimes() {
        assertEquals(listOf(60L, 30L, 7L, 0L, -1L), run(listOf(entry(DocKind.LICENSE)), every("2027-01-01", "2028-01-01")).first.map { it.second })
        assertEquals(listOf(30L, 0L, -1L), run(listOf(entry(DocKind.CARD)), every("2027-01-01", "2028-01-01")).first.map { it.second })
        assertEquals(listOf(30L, 7L, 0L, -1L), run(listOf(entry(DocKind.INSURANCE)), every("2027-01-01", "2028-01-01")).first.map { it.second })
    }
    @Test fun aPhoneThatWasOffSaysTheNewestOnceAndNotTheRest() {
        val days = sequenceOf(LocalDate.of(2026, 12, 1), LocalDate.of(2027, 9, 20), LocalDate.of(2027, 9, 21), LocalDate.of(2027, 11, 5), LocalDate.of(2027, 11, 6))
        assertEquals(listOf(41L, -5L), run(listOf(entry()), days).first.map { it.second })
    }
    @Test fun looksSeveralTimesADayDoNotRepeat() = assertEquals(5, run(listOf(entry()), every("2026-12-01", "2028-03-01").flatMap { sequenceOf(it, it, it) }).first.size)
    @Test fun travelAndClockChangesDoNotRepeat() {
        // Back and forth over the date line for a week around each reminder.
        val days = every("2026-12-01", "2028-01-01").flatMap { sequenceOf(it, it.minusDays(1), it) }
        assertEquals(5, run(listOf(entry()), days).first.size)
    }
    @Test fun aClockThatRanAheadLosesNothing() {
        val (_, wrong) = run(listOf(entry()), sequenceOf(LocalDate.of(2027, 10, 31)))   // the clock is a year ahead for a moment
        assertEquals(listOf("2027-01-31", "2027-04-30", "2027-09-01", "2027-10-31", "2027-11-01"), run(listOf(entry()), every("2026-12-01", "2028-03-01"), wrong).first.map { it.first.toString() })
    }
    @Test fun afterAReinstallThereIsOneAndThenThePlanGoesOn() = assertEquals(listOf(50L, 0L, -1L), run(listOf(entry()), every("2027-09-11", "2028-01-01")).first.map { it.second })
    @Test fun longGoneIsNoNews() = assertTrue(run(listOf(entry()), every("2027-12-05", "2028-06-01")).first.isEmpty())
    @Test fun aRenewedDocumentStartsOver() {
        val (_, sent) = run(listOf(entry()), every("2026-12-01", "2027-09-15"))
        val renewed = entry(on = due.plusYears(10)); val t = ReminderPlan.turn(listOf(renewed), sent, LocalDate.of(2027, 9, 16))
        assertTrue(t.notices.isEmpty()); assertTrue("what belonged to the old date is forgotten", t.sent.isEmpty())
        assertEquals(5, run(listOf(renewed), every("2036-12-01", "2038-01-01"), t.sent).first.size)
    }
    @Test fun leapDaysAndMonthEnds() {
        assertEquals(LocalDate.of(2027, 2, 28), Lead(6, 0).on(LocalDate.of(2027, 8, 31))); assertEquals(LocalDate.of(2028, 2, 29), Lead(6, 0).on(LocalDate.of(2028, 8, 31)))
        assertEquals(listOf(30L, 7L, 0L, -1L), run(listOf(entry(DocKind.OTHER, on = LocalDate.of(2028, 2, 29))), every("2027-12-01", "2028-06-01")).first.map { it.second })
    }

    @Test fun choices() {
        assertNull(ReminderPlan.leads("off", DocKind.CARD)); assertEquals(ReminderPlan.usual(DocKind.CARD), ReminderPlan.leads("", DocKind.CARD)); assertEquals(ReminderPlan.usual(DocKind.CARD), ReminderPlan.leads("next week", DocKind.CARD))
        assertEquals(listOf(Lead(9, 0), Lead(0, 45)), ReminderPlan.leads("9m,45,0,-3,9999", DocKind.CARD))
        val own = listOf(Lead(0, 10), Lead(3, 0)); assertEquals("3m,10", ReminderPlan.choice(own)); assertEquals(own.toSet(), ReminderPlan.leads(ReminderPlan.choice(own), DocKind.CARD)!!.toSet())
    }
    @Test fun wordsNameTheKindOnly() {
        assertEquals("Your passport expires in 60 days", ReminderPlan.title(DocKind.PASSPORT, 60)); assertEquals("Your passport expires in about 9 months", ReminderPlan.title(DocKind.PASSPORT, 273))
        assertEquals("Your driver's license expires tomorrow", ReminderPlan.title(DocKind.LICENSE, 1)); assertEquals("A payment card in your vault expires today", ReminderPlan.title(DocKind.CARD, 0))
        assertEquals("A document in your vault has expired", ReminderPlan.title(DocKind.CONTRACT, -1))
    }

    @Test fun remindersInSpanish() {
        val f = java.io.File("src/main/assets/i18n/es.json").takeIf { it.exists() } ?: java.io.File("app/src/main/assets/i18n/es.json")
        val t = app.vigil.security.i18n.Translator(app.vigil.security.i18n.Catalog.parse(f.readText()), java.util.Locale.forLanguageTag("es-US"))
        assertEquals("Su pasaporte vence en 60 días", t.tr(ReminderPlan.title(DocKind.PASSPORT, 60))); assertEquals("Una tarjeta de pago de su bóveda vence mañana", t.tr(ReminderPlan.title(DocKind.CARD, 1)))
        assertEquals("Antes de la fecha: 9 meses, 6 meses, 60 días. También ese día y una vez después.", t.tr("Before the date: ${ReminderPlan.usual(DocKind.PASSPORT).joinToString(", ") { t.tr(it.label) }}. Also on the day and once after."))
        assertEquals("15 de marzo de 2031", t.tr(DocDates.show(LocalDate.of(2031, 3, 15))))
        for (k in DocKind.entries) for (d in listOf(-1L, 0L, 1L, 60L, 270L)) for (s in listOf(ReminderPlan.title(k, d), ReminderPlan.advice(k, d), ReminderPlan.left(d), k.label)) assertNotEquals(s, t.tr(s))
    }

    // ---- From the vault to outside --------------------------------------------------------------------------------------------

    private fun item(type: ItemType, title: String, vararg f: Pair<String, String>, id: String = title) = VaultItem(id = id, type = type, title = title, fields = mapOf(*f))
    private val salt = ByteArray(32) { it.toByte() }

    @Test fun onlyTheMinimumLeavesTheVault() {
        val passport = item(ItemType.IDENTITY, "Passport of Ana Diaz", "full_name" to "Ana Diaz", "id_number" to "L898902C3", "expiry" to "10/31/2027")
        val out = DocItems.entries(listOf(passport), salt).single()
        assertEquals(DocKind.PASSPORT, out.kind); assertEquals(due, out.due); assertTrue(Regex("[0-9a-f]{24}").matches(out.id))
        for (secret in listOf("Ana", "Diaz", "L898902C3", passport.id)) assertFalse(out.toString().contains(secret))
        assertNotEquals("another phone's salt gives another id", out.id, DocItems.outsideId(passport.id, ByteArray(32)))
        val lease = item(ItemType.NOTE, "x", "doc_kind" to "contract", "expiry" to "2027-10-31"); assertEquals("only five kinds", DocKind.OTHER, DocItems.entries(listOf(lease), salt).single().kind)
    }
    @Test fun whatIsLeftOut() = assertTrue(DocItems.entries(listOf(
        item(ItemType.IDENTITY, "a", "expiry" to "03/04/2027"), item(ItemType.IDENTITY, "b", "expiry" to "soon"), item(ItemType.IDENTITY, "c"),
        item(ItemType.CARD, "d", "expiry" to "10/27", "remind" to "off"), item(ItemType.LOGIN, "e", "password" to "x")), salt).isEmpty())
    @Test fun kindsOfOldItems() {
        assertEquals(DocKind.LICENSE, DocItems.kind(item(ItemType.IDENTITY, "My driver’s license"))); assertEquals(DocKind.PASSPORT, DocItems.kind(item(ItemType.IDENTITY, "Pasaporte")))
        assertEquals(DocKind.ID, DocItems.kind(item(ItemType.IDENTITY, "Mom"))); assertEquals(DocKind.CARD, DocItems.kind(item(ItemType.CARD, "Passport Rewards Visa"))); assertEquals(DocKind.OTHER, DocItems.kind(item(ItemType.NOTE, "Gate code")))
        // Nothing is called something it is not.
        for (t in listOf("Fishing license", "Adobe license", "Business license", "Car insurance", "My passport photo notes")) assertEquals(t, DocKind.OTHER, DocItems.kind(item(ItemType.NOTE, t)))
        for (t in listOf("Fishing license", "Business license", "Car insurance")) assertEquals(t, "A document in your vault expires in 30 days", ReminderPlan.title(DocItems.kind(item(ItemType.IDENTITY, t)), 30))
        assertEquals(DocKind.LICENSE, DocItems.kind(item(ItemType.IDENTITY, "Licencia de conducir"))); assertEquals(DocKind.INSURANCE, DocItems.kind(item(ItemType.IDENTITY, "Medicare")))
        assertEquals("the person's choice wins", DocKind.INSURANCE, DocItems.kind(item(ItemType.IDENTITY, "Passport", "doc_kind" to "insurance")))
    }
    @Test fun expiringSoon() {
        val today = LocalDate.of(2027, 3, 1)
        val list = listOf(item(ItemType.IDENTITY, "Passport", "expiry" to "2027-10-31"), item(ItemType.CARD, "Visa", "expiry" to "03/27"), item(ItemType.CARD, "Later", "expiry" to "09/27"),
            item(ItemType.IDENTITY, "License", "expiry" to "2027-02-20"), item(ItemType.IDENTITY, "Old", "expiry" to "2020-01-01"), item(ItemType.IDENTITY, "Green card", "expiry" to "03/04/2027"),
            item(ItemType.IDENTITY, "Off", "expiry" to "2027-03-02", "remind" to "off"), item(ItemType.IDENTITY, "Bait", "expiry" to "2027-03-02").copy(decoy = true))
        assertEquals(listOf("License" to -9L, "Visa" to 30L, "Passport" to 244L, "Green card" to null), DocItems.soon(list, today).map { it.item.title to it.days })
    }
    @Test fun aScanBecomesAnItem() {
        val p = DocItems.build(DocKind.PASSPORT, " ", mapOf("id_number" to " L898902C3 ", "expiry" to "3/15/2031", "full_name" to "", "policy" to "no"), "", "u_passport.jpg")
        assertEquals(ItemType.IDENTITY, p.type); assertEquals("Passport", p.title); assertEquals(mapOf("id_number" to "L898902C3", "expiry" to "2031-03-15", "doc_kind" to "passport"), p.fields); assertEquals(listOf("u_passport.jpg"), p.attachments)
        val c = DocItems.build(DocKind.CONTRACT, "Lease", mapOf("expiry" to "2028-01-01", "id_number" to "left over from another choice"), "", "f"); assertEquals(ItemType.NOTE, c.type); assertEquals(setOf("expiry", "doc_kind"), c.fields.keys)
    }
    @Test fun aScanIsAddedToAnItem() {
        val old = item(ItemType.IDENTITY, "Passport", "full_name" to "Ana Diaz", "expiry" to "3/1/2027").copy(attachments = listOf("one"))
        val new = DocItems.addTo(old, mapOf("full_name" to "", "expiry" to "3/15/2031"), "two")
        assertEquals(listOf("one", "two"), new.attachments); assertEquals("Ana Diaz", new.fields["full_name"]); assertEquals("2031-03-15", new.fields["expiry"])
        val card = DocItems.addTo(item(ItemType.CARD, "Visa", "expiry" to "03/27"), mapOf("expiry" to "04/30"), "f"); assertEquals("a card keeps its month and year, which autofill needs", "04/30", card.fields["expiry"])
    }
    @Test fun fileNamesSayNothingPersonal() = assertEquals("passport-2026-12-29.pdf", DocItems.fileName(DocKind.PASSPORT, LocalDate.of(2026, 12, 29), true))
}
