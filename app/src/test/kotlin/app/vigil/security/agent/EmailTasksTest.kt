package app.vigil.security.agent

import app.vigil.security.agent.MailAction.Press
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class EmailTasksTest {
    private fun steps(said: String) = (EmailTasks.parse(said) as? MailCommand.Steps)?.actions

    @Test fun commonCommandsInEnglishAndSpanish() {
        for ((said, press) in listOf(
            "delete this email" to Press.DELETE, "Hey Vigil, please trash the email" to Press.DELETE, "borra este correo" to Press.DELETE,
            "archive this email" to Press.ARCHIVE, "archiva este correo" to Press.ARCHIVE,
            "unsubscribe from this sender" to Press.UNSUBSCRIBE, "anula la suscripción de este correo" to Press.UNSUBSCRIBE,
            "report this email as spam" to Press.SPAM, "mark this email as unread" to Press.UNREAD,
            "star this email" to Press.STAR, "send this email" to Press.SEND,
        )) assertEquals(said, listOf(press), steps(said))
        assertEquals(listOf(Press.UNSUBSCRIBE, Press.DELETE), steps("unsubscribe from this sender and delete this email"))
        assertEquals(listOf(Press.STAR, Press.ARCHIVE), steps("star this email and then archive this email"))
        assertEquals(listOf(MailAction.Reply("I will be there")), steps("reply to this email saying I will be there"))
        assertEquals(listOf(MailAction.Reply("sí, gracias")), steps("responde a este correo diciendo sí, gracias"))
        assertEquals(listOf(MailAction.Forward("sam@example.com")), steps("forward this email to sam@example.com"))
        assertEquals(listOf(MailAction.Read), steps("summarize this email"))
        assertEquals(MailCommand.Steps(listOf(MailAction.Press.ARCHIVE), "outlook"), EmailTasks.parse("archive this email in Outlook"))
        assertEquals(MailCommand.Steps(listOf(MailAction.Search("invoice")), "gmail"), EmailTasks.parse("search gmail for invoice"))
    }

    @Test fun harderTasksNeedThePlanner() {
        for (said in listOf("delete all emails from Amazon", "clean up my inbox", "unsubscribe from all newsletters",
            "find the email from Sam and forward it to Ann", "borra todos los correos de Amazon", "forward this email to Sam and delete it"))
            assertEquals(said, MailCommand.Hard, EmailTasks.parse(said))
    }

    @Test fun readingDraftingAndQuestionsAreLeftAlone() {
        for (said in listOf("read my emails", "search my email for invoice", "send an email to Sam saying please archive and delete the file",
            "reply to Sam saying ok", "how do I delete an email", "is this email a scam", "delete the photo", "Check email:\ndelete this email"))
            assertNull(said, EmailTasks.parse(said))
    }

    private fun screen(vararg nodes: ScreenNode) = ScreenState("com.google.android.gm", "Gmail", nodes.toList(), false)
    private fun button(id: Int, text: String) = ScreenNode(id, "button", text, true, false, false, null)

    @Test fun deleteWaitsForATapAndTwoLikeButtonsAreNotGuessed() {
        val state = screen(button(1, "Delete"), button(2, "Archive"))
        val planner = EmailPlanner(listOf(Press.DELETE), "com.google.android.gm", "Gmail")
        val step = (planner.next(state) as Planned.Next).step
        assertEquals(AgentStep.Tap(1), step)
        assertTrue(AgentSafety.confirm(step, state, "delete this email") != null)
        assertTrue(EmailPlanner(listOf(Press.DELETE), "com.google.android.gm", "Gmail").next(screen(button(1, "Delete"), button(2, "Delete"))) is Planned.Cannot)
        val unsubscribe = screen(button(3, "Unsubscribe"))
        assertTrue(AgentSafety.confirm(AgentStep.Tap(3), unsubscribe, "unsubscribe") != null)
        assertTrue(AgentSafety.confirm(AgentStep.Tap(4), screen(button(4, "Send")), "send this email") != null)
    }

    @Test fun aSecondAskFromTheMailAppIsAnsweredWithAnotherTap() {
        val planner = EmailPlanner(listOf(Press.UNSUBSCRIBE, Press.DELETE), "com.google.android.gm", "Gmail")
        assertEquals(AgentStep.Tap(1), (planner.next(screen(button(1, "Unsubscribe"))) as Planned.Next).step)
        val dialog = screen(button(2, "Cancel"), button(3, "Unsubscribe"))
        assertEquals(AgentStep.Tap(3), (planner.next(dialog) as Planned.Next).step)
        assertTrue(AgentSafety.confirm(AgentStep.Tap(3), dialog, "unsubscribe") != null)
        assertEquals(AgentStep.Tap(4), (planner.next(screen(button(4, "Delete"))) as Planned.Next).step)
    }

    @Test fun replyIsTypedAndNeverSent() {
        val planner = EmailPlanner(listOf(MailAction.Reply("see you")), "com.google.android.gm", "Gmail")
        assertEquals(AgentStep.OpenApp("Gmail"), (planner.next(null) as Planned.Next).step)
        assertEquals(AgentStep.Tap(1), (planner.next(screen(button(1, "Reply"))) as Planned.Next).step)
        val compose = screen(ScreenNode(5, "field", "Compose email", true, true, false, null), button(6, "Send"))
        assertEquals(AgentStep.Type(5, "see you"), (planner.next(compose) as Planned.Next).step)
        assertTrue((planner.next(compose) as Planned.Next).step is AgentStep.Done)
    }
}
