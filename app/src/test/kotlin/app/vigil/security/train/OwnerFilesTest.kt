package app.vigil.security.train

import app.vigil.security.ai.Learned
import app.vigil.security.knowledge.BouncyCastleEd25519
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Files the makers of Vigil send. LIST was written and signed by the server's own code (server/src/lessons.ts) with a key made for this test. */
class OwnerFilesTest {
    private val key = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
    private val list = """{"lessons":[{"id":1,"name":"Guía de viaje.txt","how":"auto","sha256":"2bc7878178a023a3ae989db95e45eb70e65a9f7e53ef3e181d7111d6cdd1352a","size":13,"signature":"10736a47170830472a7a381b9d1a73c6d052eaefd4eb85e4a94c198f26b8bf3de54f36ca3426dbbb37b609b25435c2f2b0eaa478ccf2dbe644a79fec31dcb908"}]}"""
    private fun ok(o: Offer, k: String = key) = Offers.genuine(o, k, BouncyCastleEd25519)

    @Test fun onlyWhatTheServerSignedIsTaken() {
        val o = Offers.parse(list.toByteArray())!!.single()
        assertTrue(ok(o))
        for (bad in listOf(o.copy(id = 2), o.copy(name = "Other.txt"), o.copy(how = "real"), o.copy(size = 14), o.copy(sha256 = o.sha256.replace('2', '3')), o.copy(signature = "00".repeat(64)), o.copy(signature = ""), o.copy(signature = "xyz"))) assertFalse("$bad", ok(bad))
        assertFalse(ok(o, "11".repeat(32))); assertFalse(ok(o, ""))
    }

    @Test fun anythingThatIsNotAListDecidesNothing() {
        for (s in listOf("", "<html>Bad gateway</html>", "{}", "{\"error\":\"x\"}", "[]")) assertNull(s, Offers.parse(s.toByteArray()))
        assertNull(Offers.parse(ByteArray(300 * 1024) { ' '.code.toByte() }))
        assertEquals(emptyList<Offer>(), Offers.parse("{\"lessons\":[]}".toByteArray()))
    }

    @Test fun newOnesAreFetchedAndTakenBackOnesForgotten() {
        fun o(id: Long) = Offer(id, "f$id", "auto", "", 1, "")
        val p = Offers.plan(listOf(o(1), o(2), o(3), o(4), o(4)), have = setOf(1, 9), no = setOf(2), tried = mapOf(3L to Offers.TRIES))
        assertEquals(listOf(4L), p.get.map { it.id }); assertEquals(setOf(9L), p.forget)
        assertEquals(setOf(1L, 9L), Offers.plan(emptyList(), setOf(1, 9), emptySet(), emptyMap()).forget)
        assertEquals(Library.As.SCAMS, Offers.use("scams")); assertEquals(Library.As.KNOW, Offers.use("auto"))
    }

    /** Files are about anything, not only scams. */
    @Test fun anySubjectCanBeAskedAbout() {
        fun read(n: String, s: String) = Findings.of(n, DocText.read(DocText.Kind.TEXT, s.toByteArray()), DocText.Kind.TEXT)
        val files = listOf(
            read("Jollof rice.txt", "Jollof rice\n\nServes six. Rinse three cups of long grain rice until the water is clear.\n\nBlend four tomatoes, two red peppers and one onion. Fry the mix in oil for 15 minutes.\n\nAdd the rice and two cups of stock. Cover and cook on low heat for 30 minutes."),
            read("Accra trip.txt", "Accra trip\n\nThe airport shuttle leaves every 40 minutes and costs 25 cedis.\n\nThe Makola market opens at 6 in the morning. Bring cash.\n\nThe hotel keeps bags for free until 9 pm."),
            read("Mower manual.txt", "Lawn mower manual\n\nChange the oil after every 50 hours of use. Use SAE 30 oil.\n\nTo sharpen the blade, take the spark plug wire off first.\n\nThe warranty lasts three years and covers the engine."),
            read("Bible reading plan.txt", "Reading plan\n\nIn week one read the Gospel of Mark, one chapter a day.\n\nIn week two read Philippians and James."),
        )
        val index = Passages.Index(files.flatMapIndexed { i, f -> assertTrue(f.name, f.examples.isEmpty()); Passages.cut(f.text).map { Passages.Part(i.toLong(), f.name, it) } })
        for ((q, a) in listOf("How long do I cook the jollof rice on low heat?" to "30 minutes", "How much is the airport shuttle in Accra?" to "25 cedis", "When does the Makola market open?" to "6 in the morning",
            "What oil does the lawn mower use?" to "SAE 30", "How long is the mower warranty?" to "three years", "What do I read in week two of the reading plan?" to "Philippians")) {
            assertTrue(q, Learned.asks(q, false) || Learned.named(q, files.map { it.name }))
            val r = index.search(q); assertTrue("$q -> ${r.hits.map { it.text }}", r.hits.isNotEmpty() && a in r.hits[0].text)
        }
    }
}
