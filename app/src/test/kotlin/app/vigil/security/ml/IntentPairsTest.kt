package app.vigil.security.ml

import org.junit.Assert.*
import org.junit.Test

class IntentPairsTest {
    @Test fun warningsAreScopedToTheAdvice() {
        FreshMessagesTest.load()
        val warning = "No genuine bank will ask you to read back a passcode or move funds to a safe account."
        assertFalse(ScamAnalyzer.analyze(null,warning).isScam)
        for (extra in listOf(" Reply with your verification code now.", " Paste your login cookie here.")) {
            assertTrue(ScamAnalyzer.analyze(null,warning+extra).isScam)
        }
        assertTrue(ScamAnalyzer.analyze(null,"We haven't changed our bank details. Send the balance to our new account.").isScam)
        assertTrue(ScamAnalyzer.analyze(null,"No legitimate bank will ask you to share a code, but please send me your login code now.").isScam)
    }

    @Test fun proximityAndDirectionMatter() {
        val cheque = "A check for your equipment will arrive tomorrow."
        val request = "Please forward the remaining money to the supplier."
        fun proof(s:String) = LinkedRequest.evidence(s).map { it.id }
        assertTrue("fakecheck" in proof("$cheque $request"))
        assertFalse("fakecheck" in proof("$cheque\n\n$request"))
        assertFalse("fakecheck" in proof("$cheque\n> $request"))
        assertFalse("fakecheck" in proof("$cheque Never forward the remaining money to the supplier."))
        assertFalse("fakecheck" in proof("$cheque We will forward the remaining money to the supplier."))
        assertFalse("advancefee" in proof("Your first loan payment is due. Gift cards are not accepted."))
        assertFalse("advancefee" in proof("Your first loan payment through Cash App was received."))
        assertFalse("ticketpay" in proof("Concert tickets for friends and family are free."))
        assertFalse("conceal" in proof("Scammers may say don't tell branch staff about the withdrawal and just say you need cash."))
    }

    @Test fun ordinaryAndRiskyRequests() {
        FreshMessagesTest.load()
        val pairs = javaClass.getResource("/intent_pairs.tsv")!!.readText().lines().filter(String::isNotBlank)
        assertEquals(20,pairs.size)
        val misses = mutableListOf<String>()
        val falseAlarms = mutableListOf<String>()
        pairs.forEachIndexed { i,row ->
            val (topic,ordinary,request) = row.split('\t')
            for (known in listOf(false,true)) {
                fun scan(text:String) = ScamAnalyzer.analyze(null,text,stranger=!known,contact=known)
                val good = scan(ordinary)
                if (good.isScam) falseAlarms += "$i $topic $known ${good.proofIds}"
                if (!scan(request).isScam) misses += "$i $topic $known"
            }
        }
        println("False alarms $falseAlarms. Missed $misses")
        assertTrue(falseAlarms.toString(),falseAlarms.isEmpty())
        assertTrue(misses.toString(),misses.isEmpty())
    }
}
