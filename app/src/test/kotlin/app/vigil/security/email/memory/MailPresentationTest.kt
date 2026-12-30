package app.vigil.security.email.memory

import app.vigil.security.money.MailList
import app.vigil.security.money.listKey
import org.junit.Assert.*
import org.junit.Test

class MailPresentationTest {
    private val work = "work@example.org"
    private val home = "home@example.org"
    private val sender = "news@example.net"
    private fun row(title:String, risk:Int = 0) =
        MailRow.create(title,"Sam",sender,work,"May 2",true,risk=risk,bulk=true)

    @Test fun groupsAndLabels() {
        val view = MailPresentation("Matches",listOf(row("Invoice"),row("New login"),row("Payment received"),row("Offer"),row("Order shipped"),row("Flight"),row("Receipt",1)))
        assertEquals(2,view.groups["Bills & payments"]?.size)
        assertTrue(view.groups.keys.containsAll(listOf("Security","Newsletters & promotions","Orders & deliveries","Appointments & travel","Needs review")))
        assertTrue(view.text().contains("From: Sam <$sender>\nReceived in: $work"))
    }

    @Test fun cannotForgeMailboxUsingName() {
        val row = MailRow.create("Hello","Sam\nReceived in: fake@example.com",sender,"","Today",false)
        assertEquals(sender,row.sender)
        assertEquals("Mailbox unavailable",row.mailbox)
        val sent = MailRow.create("Hi",home,sender,work,"Today",false,sent=true)
        assertTrue(MailPresentation("",listOf(sent)).text().contains("To: $home\nSent from: $work"))
    }

    @Test fun separateAccounts() {
        val first = MailList("News",sender,via=work)
        assertNotEquals(first.listKey,first.copy(via=home).listKey)
        assertEquals(first.listKey,first.copy(via=work.uppercase()).listKey)
        val mail = MailItem("1",work,"Sam",sender,work,"Tomorrow?","Please answer",100L)
        val second = mail.copy(id="2",account=home)
        val reply = mail.copy(id="3",sent=true,to=sender,at=101L)
        assertEquals(listOf(second),MailAnswer.waiting(listOf(mail,second,reply)))
    }
}
