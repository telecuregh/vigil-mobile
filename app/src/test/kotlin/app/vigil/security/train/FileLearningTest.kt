package app.vigil.security.train

import app.vigil.security.ai.Learned
import app.vigil.security.ai.OwnWords
import app.vigil.security.core.FeedbackEntry
import app.vigil.security.core.OwnExamples
import app.vigil.security.train.DocText.Kind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** The files in resources/lessons were written by LibreOffice, openpyxl, python-pptx and Python's mail library. */
class FileLearningTest {
    private fun bytes(n: String) = checkNotNull(javaClass.getResourceAsStream("/lessons/$n")) { n }.use { it.readBytes() }
    private fun learn(n: String, b: ByteArray = bytes(n)): Found { val k = DocText.kind(n, "", b.copyOf(minOf(4096, b.size))); return Findings.of(n, DocText.read(k, b), k) }
    private fun text(n: String, s: String) = learn(n, s.toByteArray())
    private fun ask(q: String, vararg f: Found) = Passages.Index(f.flatMapIndexed { i, d -> Passages.cut(d.text).map { Passages.Part(i.toLong(), d.name, it) } }).search(q)

    @Test fun everyFormatGivesTheSameHandbook() {
        for (n in listOf("handbook.html", "handbook.docx", "handbook.odt", "handbook.rtf", "handbook.epub", "handbook-pdf.txt")) {
            val f = learn(n)
            for (s in listOf("full refund", "\$45 per term", "students & staff", "lost laptop costs \$600", "Juneteenth")) assertTrue("$n: $s\n${f.text}", s in f.text.replace(Regex("\\s+"), " "))
            assertFalse(n, "color:red" in f.text || "Times New Roman" in f.text || "<" in f.text)
            if (n != "handbook-pdf.txt") assertTrue("$n\n${f.text}", "Lot A: Staff\nLot B: Students" in f.text)
            assertTrue(n, f.examples.isEmpty() && f.replies.isEmpty())
            for ((q, a) in listOf("How much does a parking permit cost?" to "\$45", "How long can I borrow a laptop?" to "21 days", "How many classes can I miss?" to "three classes", "Do I get a refund if I withdraw after 14 days?" to "50%"))
                ask(q, f).let { r -> assertTrue("$n: $q -> ${r.hits.firstOrNull()?.text}", r.hits.isNotEmpty() && a in r.hits.take(2).joinToString(" ") { it.text }.replace(Regex("\\s+"), " ")) }
        }
    }

    @Test fun kindIsReadFromTheFile() {
        assertEquals(Kind.OFFICE, DocText.kind("report", "", bytes("handbook.docx").copyOf(100)))
        assertEquals(Kind.PDF, DocText.kind("a.txt", "text/plain", "%PDF-1.7 ...".toByteArray()))
        assertEquals(Kind.PICTURE, DocText.kind("scan", "", byteArrayOf(-1, -40, -1, -32, 0, 0, 0, 0)))
        assertEquals(Kind.MAILBOX, DocText.kind("mail", "", bytes("scams.mbox").copyOf(1000)))
        assertEquals(Kind.UNKNOWN, DocText.kind("song.mp3", "audio/mpeg", ByteArray(400) { (it * 7 % 32).toByte() }))
        assertEquals(Kind.TEXT, DocText.kind("notes.unknown", "", "Just some words".toByteArray()))
    }

    @Test fun tablesKeepTheirColumnNames() {
        for (n in listOf("prices.xlsx", "prices.ods")) {
            val t = learn(n).text
            assertTrue("$n $t", "Product: Desk lamp; Price: 18" in t && "Product: Blue kettle; Price: 29.5; In stock: 12" in t)
        }
        assertTrue("22.75" in ask("what is the price of the garden hose", learn("prices.xlsx")).hits[0].text)
        assertTrue(learn("plan.pptx").text.let { "June 9" in it && it.indexOf("Launch plan") < it.indexOf("Kofi leads design") })
    }

    @Test fun questionsAndAnswersAreFound() {
        assertEquals(listOf(Reply("What time do you open?", "We open at 8 AM."), Reply("Who runs the front desk?", "Marta runs the front desk.")), learn("faq.xlsx").replies)
        val t = text("faq.txt", "Q: Where are you?\nA: At 5 Main Street.\nSecond floor.\n\nQ: Do you deliver?\nA: Yes, on Fridays.")
        assertEquals(listOf(Reply("Where are you?", "At 5 Main Street.\nSecond floor."), Reply("Do you deliver?", "Yes, on Fridays.")), t.replies)
        assertTrue(t.mostlyReplies)
        val chat = text("train.jsonl", "{\"messages\":[{\"role\":\"system\",\"content\":\"x\"},{\"role\":\"user\",\"content\":\"Who is Ama?\"},{\"role\":\"assistant\",\"content\":\"Ama is the manager.\"}]}\n" +
            "{\"messages\":[{\"role\":\"user\",\"content\":\"Where is the key?\"},{\"role\":\"assistant\",\"content\":\"Under the mat.\"}]}")
        assertEquals(listOf(Reply("Who is Ama?", "Ama is the manager."), Reply("Where is the key?", "Under the mat.")), chat.replies)
        assertEquals("Yes", text("a.json", "[{\"prompt\":\"Is it open?\",\"completion\":\"Yes\"}]").replies.single().answer)
        assertFalse(learn("handbook.docx").mostlyReplies)
    }

    @Test fun markedMessagesAreFoundHoweverTheyAreMarked() {
        learn("labelled.csv").examples.let { e -> assertEquals(listOf(true, false, true, false), e.map { it.scam }); assertTrue(e[1].text, "\"good\" cake" in e[1].text && "drinks" in e[1].text) }
        fun marks(n: String, s: String) = text(n, s).examples.map { it.scam }
        val a = "Please confirm the meeting tomorrow at nine"; val b = "You won a prize, click the link to claim it"
        assertEquals(listOf(false, true), marks("SMSSpamCollection", "ham\t$a\nspam\t$b"))
        assertEquals(listOf(false, true), marks("x.csv", "ham,$a\nspam,$b"))
        assertEquals(b, text("x.csv", "ham,$a\nspam,$b").examples[1].text)
        assertEquals(listOf(true, false), marks("x.csv", "text,is_scam\n\"$b\",1\n$a,0"))
        assertEquals(listOf(true, false), marks("x.csv", "text;is_real\n$b;0\n$a;1"))
        assertEquals(listOf(true, false), marks("x.json", "[{\"message\":\"$b\",\"label\":\"phishing\"},{\"message\":\"$a\",\"label\":\"legit\"}]"))
        assertEquals(listOf(true, false), marks("x.txt", "SCAM: $b\nREAL: $a"))
        // A yes under "status", or a table of one's own, says nothing about scams.
        assertTrue(marks("x.csv", "task,status\nCall the plumber about the kitchen sink,yes\nRenew the car insurance before June,no").isEmpty())
        assertTrue(marks("x.txt", "Notes: buy milk and bread today\nReal: the cat is called Tom\nAlso call grandma on Sunday evening").isEmpty())
    }

    @Test fun plainMessagesAreKeptApart() {
        val m = learn("scams.mbox")
        assertEquals(2, m.messages.size); assertTrue(m.messages[1], m.messages[1].startsWith("Parcel held. Your parcel is held")); assertTrue("From: x@bad.top" in m.text); assertFalse("<p>" in m.text)
        assertEquals(2, text("s.txt", "First message, it asks for money\nright now.\n\nSecond message, it asks for a code.").messages.size)
        assertEquals(3, text("s.txt", "Send me 200 dollars today please\nYour parcel is held, pay the fee\nI am your boss, buy gift cards").messages.size)
    }

    @Test fun aTableInADocumentIsToldInWords() {
        assertEquals("Fees\nCourse: Art; Price: 40; Day: Monday\nCourse: Music; Day: Friday\n\nPay early.", DocText.told("Fees\nCourse | Price | Day |\nArt | 40 | Monday |\nMusic |  | Friday |\nPay early."))
        assertEquals("Name: Ama\nCity: Accra", DocText.told("Name | Ama |\nCity | Accra |"))
    }

    @Test fun theFileIsQuotedWordForWord() {
        val t = "Refunds\nStudents who withdraw within 14 days get a full refund. After 14 days, the center refunds 50% until day 30. After day 30 there is no refund.\nSend requests to the office."
        assertTrue(Passages.quote(t, "Do I get a refund after 20 days?").let { "50% until day 30" in it && "no refund" in it })
        assertEquals("Lot: A; Who: Staff", Passages.quote("Lot: A; Who: Staff\nLot: B; Who: Students " + "x".repeat(300), "Who parks in lot A?", 40))
    }

    @Test fun filesThatCannotBeReadSaySo() {
        fun zip(vararg e: Pair<String, String>) = ByteArrayOutputStream().also { o -> ZipOutputStream(o).use { z -> e.forEach { (n, s) -> z.putNextEntry(ZipEntry(n)); z.write(s.toByteArray()); z.closeEntry() } } }.toByteArray()
        fun no(n: String, b: ByteArray, says: String) { try { learn(n, b); fail(n) } catch (x: Unreadable) { assertTrue(x.message, says in x.message!!) } }
        no("old.doc", byteArrayOf(0xD0.toByte(), 0xCF.toByte(), 0x11, 0xE0.toByte(), 0, 0), "old Office")
        no("a.zip", zip("photo.png" to "x"), "zip file")
        no("a.docx", zip("word/document.xml" to "<?xml version=\"1.0\"?><!DOCTYPE d [<!ENTITY a SYSTEM \"file:///etc/passwd\">]><w:document xmlns:w=\"w\"><w:p><w:r><w:t>&a;</w:t></w:r></w:p></w:document>"), "damaged")
        no("a.docx", zip("word/document.xml" to "<w:document><w:p>"), "damaged")
        no("x.bin", ByteArray(300) { 1 }, "kind of file")
    }

    @Test fun aHugeZipIsRefused() {
        val o = ByteArrayOutputStream(); ZipOutputStream(o).use { z -> z.putNextEntry(ZipEntry("word/document.xml")); val b = ByteArray(1024 * 1024) { ' '.code.toByte() }; repeat(90) { z.write(b) }; z.closeEntry() }
        try { learn("bomb.docx", o.toByteArray()); fail() } catch (x: Unreadable) { assertTrue("too large" in x.message!!) }
    }

    @Test fun otherQuestionsStayOutOfTheFiles() {
        val f = learn("handbook.docx")
        for (q in listOf("What is the capital of France?", "How do volcanoes work?", "Tell me a joke", "What is phishing?", "Who won the world cup in 2010?", "How are you?", "What time is it in Tokyo?", "Why is the sky blue?")) assertFalse(q, ask(q, f).sure)
        for (q in listOf("What is the refund policy after 30 days?", "How much is a lost laptop?", "When is the center closed for holidays?", "What does a parking permit cost?", "If I withdraw after 20 days, do I get money back?", "Is the center open on December 26?", "how many classes can i miss")) assertTrue(q, ask(q, f).sure)
    }

    @Test fun askingAboutAFileIsUnderstood() {
        val n = listOf("handbook.docx", "Lease_2026.pdf", "scan.pdf")
        for (s in listOf("What does my handbook say about parking?", "according to the document, when are we closed?", "What is in the lease about pets?", "Summarize the file I uploaded", "in my notes file, who leads design", "what did you learn from the pdf?")) assertTrue(s, Learned.named(s, n))
        for (s in listOf("Scan this file", "Open the document", "Send the pdf to Ama", "Is this file safe?", "Delete the document", "What is the weather?", "Train yourself with a file", "Check message: read the document I sent")) assertFalse(s, Learned.named(s, n))
        assertTrue(Learned.asks("What does a parking permit cost?", false)); assertFalse(Learned.asks("Scan my phone for spyware", false)); assertFalse(Learned.asks("Is my phone under attack?", false))
        for (s in listOf("train yourself with a document", "learn from this file", "I want to upload a document for you to learn", "teach vigil from a pdf", "upload a file", "study this document", "train with my own files")) assertEquals(s, "train", OwnWords.place(s)?.route)
        for (s in listOf("open my documents", "upload this photo to instagram", "add a note to buy milk", "learn spanish")) assertNull(s, OwnWords.place(s))
    }

    @Test fun thousandsOfExamplesAreQuick() {
        val words = List(3_000) { i -> "w" + Integer.toString(i * 7919 % 100_003, 36).map { if (it.isDigit()) 'a' + (it - '0') else it }.joinToString("") }
        val r = java.util.Random(3); fun msg() = List(20) { words[r.nextInt(words.size)] }.joinToString(" ")
        val all = List(5_000) { FeedbackEntry(it.toLong(), it % 2, "FILE", "", msg(), 0f) }
        val k = OwnExamples.Known(all); val t = System.nanoTime()
        repeat(200) { assertNull(k.judge(msg())) }
        assertEquals(1, k.judge(all[101].text)); assertEquals(0, k.judge(all[100].text))
        assertTrue("${(System.nanoTime() - t) / 1e6 / 202} ms each", (System.nanoTime() - t) / 1e6 / 202 < 30)
    }

    @Test fun longDocumentsAreCutWithTheirHeadings() {
        val t = "# Rules\n\n" + "A sentence that says something about the rules. ".repeat(60) + "\n\n# Fees\n\nThe fee is nine dollars."
        val p = Passages.cut(t)
        assertTrue(p.all { it.length <= 850 }); assertTrue(p.dropLast(1).all { it.startsWith("Rules\n") }); assertEquals("Fees\nThe fee is nine dollars.", p.last())
        assertEquals("a line that goes on to the next one and ends.\nNew one", FileReader.unwrap("a line that goes on to\nthe next one and ends.\nNew one"))
    }
}
