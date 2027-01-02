package app.vigil.security.screening

import app.vigil.security.core.*
import org.junit.Assert.*
import org.junit.Test

class NoticePreviewTest {
    @org.junit.Test fun previewSourcesReflectPlanTogglesPermissionsAndConnection() {
        for (bits in 0..127) {
            fun yes(bit: Int) = bits and bit != 0
            val s = app.vigil.security.ui.screens.PreviewSources.available(
                yes(1), yes(2), yes(4), yes(8), yes(16), yes(32), yes(64))
            val ready = bits and 28 == 28
            org.junit.Assert.assertEquals(yes(1) && yes(2), s.sms)
            org.junit.Assert.assertEquals(ready && yes(1), s.texting)
            org.junit.Assert.assertEquals(ready && yes(32), s.chat)
            org.junit.Assert.assertEquals(ready && yes(64), s.email)
        }
    }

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
