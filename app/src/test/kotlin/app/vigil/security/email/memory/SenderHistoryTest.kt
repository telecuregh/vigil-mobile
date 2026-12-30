package app.vigil.security.email.memory

import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.time.LocalDate
import java.time.ZoneId

class SenderHistoryTest {
    private fun at(days:Int,hour:Int=10) = LocalDate.of(2026,6,15).minusDays(days.toLong()).atTime(hour,0).atZone(ZoneId.systemDefault()).toInstant().toEpochMilli()
    private fun item(i:Int, body:String,subject:String="Electricity bill") =
        MailItem("id$i","home@example.org","Sam","service@example.net","",subject,body,at(i))
    private fun rows(file:String) = File("src/test/resources/$file.tsv").readLines().map { it.split('\t') }

    @Test fun categoryCoverage() {
        val samples = rows("mail_examples")
        assertEquals(220,samples.distinct().size)
        assertEquals(11,samples.groupBy { it.first() }.size)
        val misses = samples.mapNotNull { (cat,subject,body) ->
            // The existing security scanner sets risk independently. Never infer guilt from an inbox topic.
            val row = MailRow.create(subject,"Sam","a@example.org","me@example.com","Today",true,
                risk=if(cat=="Needs review") 1 else 0, content=body)
            if (row.category == cat) null else "$subject mapped to ${row.category}"
        }
        assertEquals(emptyList<String>(),misses.distinct())
    }

    @Test fun senderComparisonExamples() {
        val examples = rows("mail_history")
        assertEquals(20,examples.size)
        for (f in examples) {
            val type = f[0]
            fun m(n:Int) = item(n,f[4-n].replace("\\n","\n"),f[1])
            var current = m(0)
            var history = listOf(m(1),m(2))
            when (type) {
                "Unusual identity" -> current=current.copy(from="Executive Office")
                "Attachment" -> { current=current.copy(attached=true); history=history.map { it.copy(attached=false) } }
                "Sending time" -> { current=current.copy(at=at(0,2)); history=history+item(3,"Earlier") }
                "Frequency" -> history=(1..3).map { item(it,"Update $it").copy(at=current.at-it*3600000L) } + item(10,"Older")
            }
            val notes = SenderHistory.compare(current,history)
            assertTrue("$type $notes",notes.any { it.contains(f[5],true) })
        }
    }

    @Test fun isolatesMailboxesAndTopics() {
        val earlier = listOf(item(1,"$45"),item(2,"$48"),item(3,"$46"))
        val invalid = listOf(item(4,"$900").copy(account="work@example.org"),item(5,"$500").copy(address="fake@example.org"),
            item(6,"$700").copy(risk=2),item(7,"$840").copy(sent=true),item(8,"$500","Different invoice"),
            item(9,"$670").copy(at=at(0,13)))
        val current = item(0,"$95")
        val note = SenderHistory.compare(current,invalid+earlier+earlier).single()
        assertTrue(note,note.contains("$46.33") && note.contains("105.0%"))
        assertTrue(SenderHistory.compare(current.copy(body="£25"),earlier).isEmpty())
        assertTrue(SenderHistory.compare(current.copy(body="$50 plus $5"),earlier).isEmpty())
        assertTrue(SenderHistory.compare(current.copy(address=""),earlier).isEmpty())
    }

    @Test fun questionsAndAttachmentCompatibility() {
        val q=MailQuestions.parse("Compare emails from service@example.net in home@example.org",listOf("home@example.org"))!!
        assertEquals(MailQuestion.Kind.COMPARE,q.kind)
        assertEquals("service@example.net",q.words)
        assertEquals("home@example.org",q.account)
        assertEquals("",MailQuestions.parse("Compare my emails",emptyList())!!.words)
        assertEquals("",MailQuestions.parse("Compare emails from the same sender",emptyList())!!.words)
        assertEquals("electricity bill",MailQuestions.parse("Compare my electricity bills",emptyList())!!.words)
        val codec = MailCodec(ByteArray(32))
        for (flag in listOf(null,true,false)) {
            val m=item(0,"Example").copy(attached=flag)
            assertEquals(m,codec.open(m.id,m.at,m.unread,codec.seal(m)))
        }
    }
}
