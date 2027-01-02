package app.vigil.security.breachlist

import app.vigil.security.autofill.PublicSuffixes
import app.vigil.security.knowledge.*
import app.vigil.security.vault.*
import kotlinx.serialization.json.Json
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.time.LocalDate
import java.time.ZoneOffset

class BreachListTest {
    private fun file(p: String) = listOf(p, "app/$p").map(::File).first { it.exists() }
    private val psl by lazy { PublicSuffixes.parse(file("src/main/assets/autofill/public_suffix_list.dat").readText()) }
    private val day = 86_400_000L
    private fun ms(d: String) = LocalDate.parse(d).atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli()
    private val issued = ms("2026-12-29") + 5

    private fun raw(id: String = "shop", name: String = "\"Shop\"", domains: String = "[\"shop.com\"]", known: String = "2026-12-01", date: String = "2026-11", exposed: String = "[\"passwords\"]", more: String = "") =
        """{"id":"$id","name":$name,"domains":$domains,"date":"$date","known":"$known","exposed":$exposed,"summary":"It was hacked.","source":{"label":"Notice","url":"https://shop.com/n"}$more}"""
    private fun parse(vararg e: String) = BreachList.parse(Json.parseToJsonElement("[${e.joinToString(",")}]"), issued)
    private fun company(id: String = "shop", domain: String = "shop.com", known: String = "2026-12-01", exposed: String = "passwords", more: String = "", name: String = "Shop") =
        parse(raw(id, "\"$name\"", "[\"$domain\"]", known, exposed = "[\"$exposed\"]", more = more)).single()

    private fun login(id: String, url: String?, password: String = "pw-$id", created: String = "2024-01-01", changed: String? = created, decoy: Boolean = false) =
        VaultItem(id, ItemType.LOGIN, id, buildMap { url?.let { put("url", it) }; put("password", password); changed?.let { put("pw_changed", ms(it).toString()) } }, created = ms(created), updated = ms(created), decoy = decoy)
    private fun passkey(id: String, rp: String, created: String = "2024-01-01") = VaultItem(id, ItemType.PASSKEY, id, mapOf("rpId" to rp), created = ms(created))
    private fun verdict(i: VaultItem, c: HackedCompany = company()) = BreachMatch.match(listOf(i), listOf(c), psl).affected.singleOrNull()?.first?.verdict

    // ---- Reading ------------------------------------------------------------------------------------------------------------

    @Test fun `a good entry is read, a bad one costs only itself`() {
        val bad = listOf("null", "5", "\"x\"", "[]", "{}", raw(id = "Bad Id"), raw(id = "a", name = "5"), raw(id = "b", name = "\"  \""), raw(id = "c", name = "\"evil\\u202ename\""), raw(id = "d", domains = "[]"),
            raw(id = "e", domains = "[\"no dots\"]"), raw(id = "f", domains = "\"shop.com\""), raw(id = "g", domains = "[\"Shop.com\"]"), raw(id = "h", domains = "[5]"), raw(id = "i", known = "soon"), raw(id = "j", known = "2026-02-30"),
            raw(id = "k", known = "2027-06-01"), raw(id = "l", date = "2026-13"), raw(id = "m", exposed = "[]"), raw(id = "n", exposed = "\"passwords\""), raw(id = "o").replace("https://shop.com/n", "http://shop.com/n"),
            raw(id = "p").replace("It was hacked.", "x".repeat(1_001)), raw(id = "q").replace("\"source\"", "\"sauce\""))
        val list = parse(raw(), *bad.toTypedArray(), raw(), raw(id = "z", known = "2026-12-20", exposed = "[\"passwords\",\"dna\",\"emails\"]", more = ""","sensitive":true,"steps":["Call them."],"future":{"a":1}"""))
        assertEquals(listOf("z", "shop"), list.map { it.id })
        val z = list[0]
        assertEquals(setOf(Exposed.PASSWORDS, Exposed.EMAILS, Exposed.OTHER), z.exposed); assertTrue(z.sensitive && z.signInStolen); assertEquals(listOf("Call them."), z.steps); assertEquals(ms("2026-12-20"), z.known)
        assertFalse(list[1].sensitive)
        assertTrue("when in doubt the name stays out of a notice", company(more = ",\"sensitive\":\"yes\"").sensitive)
    }

    @Test fun `anything that is not a list is no list, and a very long one is cut to the newest`() {
        for (x in listOf("5", "\"x\"", "{}", "null")) assertEquals(emptyList<HackedCompany>(), BreachList.parse(Json.parseToJsonElement(x), issued))
        assertEquals(emptyList<HackedCompany>(), BreachList.parse(null, issued))
        val many = parse(*Array(BreachList.MAX + 200) { raw(id = "c$it", known = LocalDate.of(2020, 1, 1).plusDays(it.toLong()).toString(), date = "2019-12") })
        assertEquals(BreachList.MAX, many.size); assertEquals("c${BreachList.MAX + 199}", many.first().id)
    }

    @Test fun `the list arrives with a pack, and a broken one never costs the pack`() {
        fun pack(field: String): KnowledgePack {
            val b = """{"format":1,"version":9,"issuedAt":$issued,"indicators":[{"t":"sha256","v":"${"a".repeat(64)}","c":90}]$field}""".toByteArray()
            return (PackVerifier("0".repeat(64), 123) { _, _, _ -> true }.checkPack(PackManifest(9, issued, PackVerifier.sha256Hex(b), b.size.toLong(), 0, "0".repeat(128)), b, 3) as PackCheck.Accepted).pack
        }
        assertNull(pack("").breaches)
        val p = PackMerge.overlay(KnowledgePack(), pack(""","breaches":[${raw()}]"""))
        assertEquals(listOf("shop"), BreachList.parse(p.breaches, p.issuedAt).map { it.id })
        for (x in listOf("5", "\"x\"", "{\"a\":[]}", "[[[]]]")) { val q = pack(""","breaches":$x"""); assertEquals(1, q.indicators.size); assertEquals(0, BreachList.parse(q.breaches, q.issuedAt).size) }
    }

    // ---- Matching -----------------------------------------------------------------------------------------------------------

    @Test fun `subdomains match, look-alikes and shared hosts do not`() {
        for (u in listOf("shop.com", "https://shop.com", "HTTPS://WWW.Shop.com/login?a=b", "accounts.eu.shop.com", "http://shop.com:8080/x", "user@shop.com")) assertEquals(u, Verdict.CHANGE, verdict(login("a", u)))
        for (u in listOf("myshop.com", "shop.com.evil.net", "shop-com.net", "shop.co", "sh0p.com", "https://shop.com@evil.example/", "evil.example/shop.com", "192.168.1.1", "localhost", "", "not a site", null)) assertNull(u, verdict(login("a", u)))
        // A hosting service was hacked under its own name: the pages of its users are not "an account there".
        for ((d, u) in listOf("github.io" to "alice.github.io", "co.uk" to "bbc.co.uk", "blogspot.com" to "me.blogspot.com")) assertNull(verdict(login("a", u), company(domain = d)))
        // An entry for a part of a site never spreads to the whole site.
        assertNull(verdict(login("a", "mail.ru"), company(domain = "games.mail.ru")))
        assertEquals(Verdict.CHANGE, verdict(login("a", "alice.github.io"), company(domain = "alice.github.io")))
        assertEquals("nothing is compared without the list of endings", 0, BreachMatch.match(listOf(login("a", "shop.com")), listOf(company()), null).affected.size)
    }

    @Test fun `only a password from before the hack became known must be changed`() {
        assertEquals(Verdict.CHANGE, verdict(login("a", "shop.com", changed = "2026-11-30")))
        assertNull("changed on the day it became known", verdict(login("a", "shop.com", changed = "2026-12-01")))
        assertNull(verdict(login("a", "shop.com", changed = "2026-12-24")))
        assertEquals("no stamp at all: the day it was saved is the latest it can be from", Verdict.CHANGE, verdict(login("a", "shop.com", changed = null)))
    }

    @Test fun `the age of an imported or just typed password is not claimed to be known`() {
        // The vault stamps a new login with the moment it is saved; an import has no stamp.
        assertEquals(Verdict.ASK, verdict(login("a", "shop.com", created = "2026-12-20", changed = null)))
        assertEquals(Verdict.ASK, verdict(login("a", "shop.com", created = "2026-12-20")))
        // Firefox tells the real date, on either side of the hack.
        assertNull(verdict(login("a", "shop.com", created = "2026-12-20", changed = "2026-12-05")))
        assertEquals(Verdict.CHANGE, verdict(login("a", "shop.com", created = "2026-12-20", changed = "2019-05-05")))
        for (x in listOf("", "x", "-5", "0")) { val i = login("a", "shop.com", created = "2026-12-20"); assertEquals(x, Verdict.ASK, verdict(i.copy(fields = i.fields + ("pw_changed" to x)))) }
        // Imported and then really changed in the vault minutes later: the item's own record of edits says so.
        val imported = login("a", "shop.com", created = "2026-12-20", changed = null); val at = imported.created + 60_000
        val changed = VaultVersions.edit(imported, null, imported.copy(fields = imported.fields + mapOf("password" to "new", "pw_changed" to at.toString())), "me", at)
        assertTrue(BreachMatch.ageKnown(changed)); assertNull(verdict(changed))
        val renamed = VaultVersions.edit(imported, null, imported.copy(title = "Other", fields = imported.fields + ("pw_changed" to imported.created.toString())), "me", at)
        assertEquals("an edit of the name says nothing about the password", Verdict.ASK, verdict(renamed))
    }

    @Test fun `what was stolen decides how much is asked`() {
        assertEquals(Verdict.CHANGE, verdict(login("a", "shop.com"), company(exposed = "tokens")))
        for (e in listOf("emails", "payment", "ids", "other")) assertEquals(e, Verdict.WATCH, verdict(login("a", "shop.com"), company(exposed = e)))
        assertEquals("a newer password does not undo a stolen address", Verdict.WATCH, verdict(login("a", "shop.com", changed = "2026-12-24"), company(exposed = "emails")))
        assertNull("saved after it: ShieldLark does not guess that the account existed", verdict(login("a", "shop.com", created = "2026-12-24"), company(exposed = "emails")))
        assertEquals(Verdict.NO_PASSWORD, verdict(passkey("k", "shop.com"))); assertNull(verdict(passkey("k", "shop.com", created = "2026-12-24")))
        assertEquals("a login that only holds a code", Verdict.NO_PASSWORD, verdict(login("a", "shop.com", password = " ")))
        val card = VaultItem("c", ItemType.CARD, "c", mapOf("url" to "shop.com", "password" to "x"), created = 1); assertNull(verdict(card))
    }

    @Test fun `one card per login, the same password elsewhere, and logins that cannot be compared are counted`() {
        val items = listOf(login("shop", "shop.com", "same"), login("bank", "bank.com", "same"), login("late", "other.com", "same", created = "2026-12-25"), login("own", "third.com", "own"), login("blind", null), login("trap", "shop.com", decoy = true),
            passkey("key", "shop.com"), VaultItem("n", ItemType.NOTE, "n"))
        val r = BreachMatch.match(items, listOf(company(), company("older", known = "2025-01-01"), company("mails", exposed = "emails", known = "2026-12-20")), psl)
        assertEquals(listOf("shop", "key"), r.affected.map { it.item.id }); assertEquals(5, r.compared); assertEquals(1, r.noWebsite)
        val a = r.affected[0]
        assertEquals(listOf("shop", "older", "mails"), a.hits.map { it.company.id }); assertEquals(setOf("bank", "late"), a.samePassword.map { it.id }.toSet())
        assertTrue(BreachMatch.steps(a).any { "same one too" in it }); assertTrue(BreachMatch.steps(a).first().startsWith("Open the site yourself"))
        assertTrue("no password talk for a passkey", BreachMatch.steps(r.affected[1]).none { "change the password to" in it } && r.affected[1].samePassword.isEmpty())
        // Dealt with one company: the other one still counts, for this login only.
        val left = BreachMatch.match(items, listOf(company(), company("older", known = "2025-01-01")), psl) { c, i, _ -> c.id == "shop" && i.id == "shop" }
        assertEquals(listOf("older"), left.affected[0].hits.map { it.company.id })
    }

    @Test fun `steps follow what was taken`() {
        fun steps(e: String, more: String = "") = BreachMatch.steps(BreachMatch.match(listOf(login("a", "shop.com")), listOf(company(exposed = e, more = more)), psl).affected.single())
        assertTrue(steps("payment").any { "bank" in it } && steps("payment").none { "change the password to" in it }); assertTrue(steps("ids").any { "credit freeze" in it }); assertTrue(steps("tokens").any { "sign out of all devices" in it })
        assertTrue("Ask them for the letter." in steps("emails", ""","steps":["Ask them for the letter."]"""))
        for (e in Exposed.entries) assertTrue(steps(e.code).last().startsWith("Expect scam messages"))
    }

    // ---- While the vault is locked --------------------------------------------------------------------------------------------

    private fun hints(vararg items: VaultItem, from: BreachHints = BreachHints()) = from.withVault(items.toList(), psl)

    @Test fun `the hints hold no name, and a new key makes new fingerprints`() {
        val h = hints(login("My Shop", "https://login.shop.com", "hunter2"), passkey("k", "bank.com")).let { h -> val i = login("My Shop", "shop.com"); val hit = Hit(company("hibp-shop"), Verdict.CHANGE); h.withTold(listOf(hit)).withDone(Affected(i, listOf(hit), emptyList())) }
        val text = h.encode().toString(Charsets.UTF_8)
        for (w in listOf("shop", "My Shop", "hunter2", "bank", "login", "hibp")) assertFalse(w, text.contains(w, ignoreCase = true))
        assertEquals(h, BreachHints.decode(h.encode())); assertEquals(2, h.told.size); assertEquals("another key, other marks", emptySet<String>(), h.told intersect BreachHints().withTold(listOf(Hit(company("hibp-shop"), Verdict.CHANGE))).told)
        for (x in listOf("", "x", "{}", "[]", "{\"key\":\"AAAA\"}")) if (x != "{}") assertNull(x, BreachHints.decode(x.toByteArray()))
        assertNull(BreachHints.decode(null))
    }

    @Test fun `the hints agree with the open vault, except where only the person knows`() {
        val cases = listOf(login("a", "shop.com"), login("a", "www.shop.com", changed = "2026-12-10"), login("a", "shop.com", created = "2026-12-20"), login("a", "shop.com", created = "2026-12-20", changed = "2019-01-01"), login("a", "myshop.com"), login("a", null), passkey("a", "shop.com"), passkey("a", "shop.com", "2026-12-20"))
        for (e in listOf("passwords", "emails")) for (i in cases) {
            val open = verdict(i, company(exposed = e)); val locked = hints(i).affectedBy(listOf(company(exposed = e))).singleOrNull()?.verdict
            if (open == Verdict.ASK) assertNull(locked) else if (e == "emails" && BreachMatch.hasPassword(i) && open != null && locked == null) assertTrue("a newer password hides the older account from the hints", BreachMatch.passwordFrom(i) >= company().known)
            else assertEquals("$e ${i.fields}", open, locked)
        }
        assertEquals("the oldest password of a site counts", Verdict.CHANGE, hints(login("a", "shop.com", changed = "2026-12-20"), login("b", "shop.com")).affectedBy(listOf(company())).single().verdict)
        assertEquals("a password beside a passkey can still be stolen", Verdict.CHANGE, hints(login("a", "shop.com"), passkey("k", "shop.com")).affectedBy(listOf(company())).single().verdict)
    }

    @Test fun `each company is told once, and the first comparison is one summary without names`() {
        val shop = login("a", "shop.com"); val bank = login("b", "bank.com"); val dating = login("c", "dating.com")
        val old = listOf(company(), company("bank", "bank.com", "2025-01-01", name = "Bank"))
        val first = BreachNotices.next(hints(shop, bank, dating), old)!!
        assertEquals("2 companies you have accounts with were hacked", first.title); assertTrue("2 passwords" in first.text); assertFalse("Shop" in first.title + first.text || "Bank" in first.text); assertTrue(first.urgent)
        assertNull("not again", BreachNotices.next(first.hints, old)); assertNull("not after a restart", BreachNotices.next(BreachHints.decode(first.hints.encode())!!, old))
        assertNull("not after the vault changed", BreachNotices.next(hints(shop, bank, dating, login("d", "x.com"), from = first.hints), old))

        val now = company("new", "shop.com", "2026-12-28", name = "Shop")
        val second = BreachNotices.next(first.hints, old + now)!!
        assertEquals("Shop was hacked", second.title); assertEquals("You have an account there. Change this password.", second.text)
        val private = company("love", "dating.com", "2026-12-28", more = ",\"sensitive\":true", name = "Dating")
        val third = BreachNotices.next(second.hints, old + now + private)!!
        assertFalse("a sensitive name is never shown", "Dating" in third.title + third.text); assertNull(BreachNotices.next(third.hints, old + now + private))

        val one = BreachNotices.next(hints(shop), old)!!
        assertEquals("the first comparison names nobody, even when it is only one", "A company you have an account with was hacked", one.title)
    }

    @Test fun `nothing to say means nothing is said`() {
        assertNull(BreachNotices.next(hints(login("a", "shop.com")), emptyList())); assertNull(BreachNotices.next(BreachHints(), listOf(company())))
        assertNull("a password that is new enough", BreachNotices.next(hints(login("a", "shop.com", changed = "2026-12-10")), listOf(company())))
        assertNull("an import with unknown ages does not ring", BreachNotices.next(hints(*Array(300) { login("i$it", "shop.com", created = "2026-12-20", changed = null) }), listOf(company())))
        val quiet = BreachNotices.next(hints(login("a", "shop.com")).copy(compared = true), listOf(company(exposed = "emails")))!!
        assertFalse(quiet.urgent); assertTrue("not listed as stolen" in quiet.text)
        val key = BreachNotices.next(hints(passkey("a", "shop.com")).copy(compared = true), listOf(company()))!!; assertFalse(key.urgent); assertFalse("Change this password" in key.text)
        assertTrue(BreachNotices.PUBLIC_TITLE.none { it.isDigit() } && "hack" !in (BreachNotices.PUBLIC_TITLE + BreachNotices.PUBLIC_TEXT).lowercase())
    }

    @Test fun `changing the password clears the warning, and only then`() {
        val before = login("a", "shop.com"); val h = BreachNotices.next(hints(before), listOf(company()))!!.hints
        val at = ms("2026-12-15"); val after = VaultVersions.edit(before, null, before.copy(fields = before.fields + mapOf("password" to "new", "pw_changed" to at.toString())), "me", at)
        assertEquals(1, h.affectedBy(listOf(company())).size); assertEquals(0, hints(after, from = h).affectedBy(listOf(company())).size); assertNull(verdict(after))
        assertEquals("a later hack of the same company is news again", "Shop was hacked", BreachNotices.next(hints(after, from = h), listOf(company(), company("again", known = "2026-12-28")))!!.title)
    }

    @Test fun `a hack that turns out worse is said again, also when it was hidden`() {
        val shop = login("a", "shop.com"); val mild = listOf(company(exposed = "emails")); val bad = listOf(company())
        val first = BreachNotices.next(hints(shop).copy(compared = true), mild)!!
        assertTrue("not listed as stolen" in first.text); assertNull(BreachNotices.next(first.hints, mild))
        fun open(h: BreachHints, list: List<HackedCompany>) = BreachMatch.match(listOf(shop), list, psl, h::isDone).affected
        val hidden = first.hints.withDone(open(first.hints, mild).single())
        assertEquals(0, open(hidden, mild).size)
        val worse = BreachNotices.next(hidden, bad)!!
        assertEquals("You have an account there. Change this password.", worse.text); assertTrue(worse.urgent)
        assertEquals("the screen shows it again", Verdict.CHANGE, open(hidden, bad).single().first.verdict)
        assertNull("once", BreachNotices.next(worse.hints, bad))
        val settled = worse.hints.withDone(open(worse.hints, bad).single())
        for (l in listOf(bad, mild)) { assertEquals(0, open(settled, l).size); assertNull("milder again is not news", BreachNotices.next(settled, l)) }
        // A passkey has no password to change, so the worse news is none for it.
        val key = BreachNotices.next(hints(passkey("k", "shop.com")).copy(compared = true), mild)!!.hints; assertNull(BreachNotices.next(key, bad))
    }

    @Test fun `marks of the first version still count, and only for what they meant`() {
        // Exactly what 2.40.0 wrote: plain marks and no "before".
        val key = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 7 }); val mac = javax.crypto.Mac.getInstance("HmacSHA256").apply { init(javax.crypto.spec.SecretKeySpec(ByteArray(32) { 7 }, "HmacSHA256")) }
        fun mark(s: String) = java.util.Base64.getEncoder().withoutPadding().encodeToString(mac.doFinal(s.toByteArray()))
        val shop = login("a", "shop.com"); val mail = login("m", "mail.com")
        val file = """{"key":"$key","sites":[],"compared":true,"told":["${mark("company:shop")}","${mark("company:mail")}"],"done":["${mark("pair:shop|a")}","${mark("pair:mail|m")}"]}"""
        val old = BreachHints.decode(file.toByteArray())!!.withVault(listOf(shop, mail), psl)
        val list = listOf(company(), company("mail", "mail.com", exposed = "emails"))
        assertNull("not taken over without a list", old.takenOver(emptyList()).before)
        val now = BreachHints.decode(old.takenOver(list).encode())!!
        assertNull("nothing is repeated", BreachNotices.next(now, list)); assertEquals("nothing hidden comes back", 0, BreachMatch.match(listOf(shop, mail), list, psl, now::isDone).affected.size)
        val worse = listOf(company(), company("mail", "mail.com", name = "Mail"))
        assertEquals("taken over once only", now, now.takenOver(worse)); assertEquals("Mail was hacked", BreachNotices.next(now, worse)!!.title)
        assertEquals(listOf("m"), BreachMatch.match(listOf(shop, mail), worse, psl, now::isDone).affected.map { it.item.id })
        assertEquals("a new file has nothing to take over", emptySet<String>(), BreachHints().takenOver(emptyList()).before)
    }

    @Test fun `a passing failure of the secure storage never looks like an empty file`() {
        val saved = hints(login("a", "shop.com")).let { BreachNotices.next(it, listOf(company()))!!.hints }
        assertEquals(saved, BreachStore.load(app.vigil.security.vault.VaultHints.Look.Found(saved.encode())))
        assertThrows(StorageAway::class.java) { BreachStore.load(app.vigil.security.vault.VaultHints.Look.NotNow) }
        assertNull("no file: start new", BreachStore.load(app.vigil.security.vault.VaultHints.Look.Missing))
        assertNull("one that can never be read again: start new", BreachStore.load(app.vigil.security.vault.VaultHints.Look.Lost))
        assertNull(BreachStore.load(app.vigil.security.vault.VaultHints.Look.Found("damaged".toByteArray())))
    }

    @Test fun `the server writes what this app reads`() {
        val source = listOf("../server/src/breachList.ts", "server/src/breachList.ts").map(::File).firstOrNull { it.exists() }
        org.junit.Assume.assumeTrue("Server contract is outside the mobile checkout", source != null)
        val server = requireNotNull(source).readText()
        val kinds = Regex("BREACH_KINDS = \\[([^\\]]*)]").find(server)!!.groupValues[1].split(",").map { it.trim().trim('"') }
        assertEquals(kinds.toSet(), Exposed.entries.map { it.code }.toSet())
        assertTrue("phones take at least as many as the server sends", Regex("MAX: (\\d+)").find(server)!!.groupValues[1].toInt() <= BreachList.MAX)
    }
}
