package app.vigil.security.screening

import org.junit.Assert.*
import org.junit.Test

/** Only a line the app wrote itself is skipped. Words in a message from a person decide nothing. */
class NoticeNoiseTest {
    @Test fun statusLinesOfTheApp() {
        for (t in listOf("Sam is typing", "typing...", "Sent a photo", "Ann sent a photo", "Ann: sent 3 photos", "Photo", "Voice message (0:14)", "Missed voice call", "Missed call from Ann", "2 missed calls", "Incoming video call",
            "Reacted \u2764 to \"see you soon\"", "Checking for new messages", "You have 3 new messages", "5 messages from 2 chats", "Backup in progress", "This message was deleted", "Ongoing voice call"))
            assertTrue(t, NoticeNoise.chatStatus(t))
    }
    @Test fun messagesThatOnlyContainSuchWords() {
        for (t in listOf("missed call from bank, verify now http://x.top", "I sent a file with your unpaid invoice, open it: http://x.top/a.apk", "You have 1 new message from the tax office: http://x.top",
            "I sent a photo of the check, deposit it and send me the rest", "you have 1 new message from the tax office, call us back today", "Missed call from 1-888-555-0144 about your account", "I reacted badly, sorry. Can you lend me \$200?",
            "she sent a photo of you, do you want everyone to see it? pay me", "backup complete, now tell me the code"))
            assertFalse(t, NoticeNoise.chatStatus(t))
    }
    @Test fun whoWroteItIsReadFromTheNumberAndNotTheName() {
        assertEquals(listOf("tel:+15551234567"), NoticePreview.identities(listOf("tel:+1 (555) 123-4567", null, "")))
        assertEquals("a broken address must not stop the check", emptyList<String>(), NoticePreview.identities(listOf("tel:50%")))
        assertEquals(listOf("tel:+15551234567"), NoticePreview.identities(listOf("15551234567@s.whatsapp.net")))
        assertEquals(1, NoticePreview.identities(listOf("content://com.android.contacts/contacts/lookup/0r1-2A/5")).size)
        for (no in listOf("Mom", "mailto:mom@example.com", "content://evil.provider/contacts/1", "tel:911", "120363041234567890@g.us", "a8f93bc")) assertEquals(no, emptyList<String>(), NoticePreview.identities(listOf(no)))
    }
}
