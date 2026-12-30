package app.vigil.security.core

import app.vigil.security.email.memory.*
import org.junit.Assert.*
import org.junit.Test

class NewMessagesTest {
    @Test fun connectionAndMovingDayBothMatter() {
        val now = 10L * NewMessages.DAY
        val first = NewMessages.floor(now, now - 500, now - 100)
        assertEquals(now - 100, first)
        assertFalse(NewMessages.fresh(first - 1, first, now))
        assertTrue(NewMessages.fresh(first, first, now))
        assertFalse(NewMessages.fresh(now + 1, first, now))
        assertEquals(now - NewMessages.DAY, NewMessages.floor(now, 1, 2))
        assertEquals(now, NewMessages.floor(now, now, 2))
    }

    @Test fun oldMessageCanExplainButIsNotADisplayedRow() {
        val now = 10L * NewMessages.DAY
        val past = MailItem("1","me@example.org","Shop","shop@example.org","","Invoice","Pay account 1234. Old private note.",now - 2 * NewMessages.DAY)
        val latest = past.copy(id="2", at=now, body="Pay account 5678.")
        val history = listOf(latest, past)
        val rows = history.filter { NewMessages.fresh(it.at, NewMessages.floor(now,0,0),now) }.map { m ->
            MailRow.create(m.subject,m.from,m.address,m.account,"Today",false,comparison=SenderHistory.compare(m, history).joinToString(" "))
        }
        val view = MailPresentation("New mail",rows)
        assertEquals(1, rows.size)
        assertTrue(view.text().contains("Payment instructions changed"))
        assertFalse(view.text().contains("Old private note"))
        assertFalse(view.text().contains("1234"))
        assertTrue(MailAsk.spoken(view,"New mail").contains("Payment instructions changed"))
        assertTrue(SenderHistory.compare(latest, listOf(past.copy(account="other@example.org"))).isEmpty())
    }

    @Test fun onlyNewMatchingPreviewOpensAutomatically() {
        val now = 10L * NewMessages.DAY
        val text = "The annual meeting starts on Friday at noon"
        NewMessages.rememberPreview("mail.test", text, now)
        assertTrue(NewMessages.matchesPreview("mail.test", text, now))
        assertFalse(NewMessages.matchesPreview("mail.test", text, now + NewMessages.DAY + 1))
        assertFalse(NewMessages.matchesPreview("other", text, now))
        assertFalse(NewMessages.matchesPreview("mail.test","An earlier email",now))
    }
}
