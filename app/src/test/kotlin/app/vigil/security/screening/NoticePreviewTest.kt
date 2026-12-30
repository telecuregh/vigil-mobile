package app.vigil.security.screening

import app.vigil.security.core.*
import org.junit.Assert.*
import org.junit.Test

class NoticePreviewTest {
    @Test fun genericLabelsAreNotMessages() {
        for (body in listOf("New message", "New message.", "You have 3 new messages", "New notification",
            "Content hidden", "Unlock to view message", "New\u200B message", "Tap to read", "1 unread message"))
            assertNull(body,NoticePreview.select("Inbox",body,body,listOf(body),null))
        assertFalse(NoticePreview.placeholder("New message: send me your PIN"))
    }
    @Test fun sameMessageAndSenderStayTogether() {
        val item=NoticePreview.Item("Alex","Meet me in the lobby")
        assertEquals(item,NoticePreview.select("New message","New message","older thread",listOf("wrong"),item))
        assertNull(NoticePreview.select("Alex","old scam","older scam",emptyList(),item.copy(text="New message")))
        assertEquals(item,NoticePreview.select("Alex","Meet me…","Meet me in the lobby",emptyList(),null))
        assertEquals(item,NoticePreview.select("Alex","Meet me in the lobby","A different, much longer, older message",emptyList(),null))
    }
    @Test fun oldGenericWarningCannotBeRatedAgain() {
        val e=SecurityEvent(1L,2L,EventKind.MESSAGE,Severity.HIGH,"Chat flagged: suspicious","New message")
        assertEquals(UpdateReview.Change.MISSING,UpdateReview.replay(e,null){ _,_->error("invalid replay") }.change)
    }
}
