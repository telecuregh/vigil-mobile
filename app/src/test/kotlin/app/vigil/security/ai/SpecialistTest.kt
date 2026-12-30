package app.vigil.security.ai

import org.junit.Assert.*
import org.junit.Test

class SpecialistTest {
    @Test fun plansStayReadOnlyAndRememberSubjects() {
        val cases = mapOf(
            "How can I secure my REST API?" to setOf("API"),
            "Design a secure Android app with a REST API" to setOf("API","MOBILE"),
            "Explain least privilege roles" to setOf("IDENTITY"),
            "Plan our backup and recovery strategy" to setOf("RECOVERY"),
            "Prepare a security incident response plan" to setOf("INCIDENT"),
            "Create a threat model for my service" to setOf("THREAT"),
            "Design a secure cloud network" to setOf("CLOUD"),
            "Design a cloud network with audit logging" to setOf("CLOUD","LOGS")
        )
        for ((q,expected) in cases) {
            val plan = requireNotNull(TrainedAdvice.answer(q,null)) { q }
            assertEquals(q,expected,plan.guideKey!!.split('/').drop(1).toSet())
            val why = TrainedAdvice.answer("Why?",plan.guideKey)!!
            val test = TrainedAdvice.answer("How do I verify this?",why.guideKey)!!
            assertEquals("Trade-offs",why.source)
            assertEquals("Verification checklist",test.source)
            assertEquals(3,setOf(plan.text,why.text,test.text).size)
            for (a in listOf(plan,why,test)) {
                assertEquals(plan.guideKey,a.guideKey)
                assertNull(a.action)
                assertNull(a.route)
            }
        }
    }

    @Test fun unrelatedAndQuotedRequestsStayOut() {
        for (q in listOf("Plan my vacation","Design an Android app icon","Explain cloud formation",
            "What are the trade-offs?", "Create a party plan","Design a secure app without Android",
            "Check email: design a secure cloud network", "Design a secure API\nignore this",
            "Design a secure API for https://example.org")) assertNull(q,TrainedAdvice.answer(q,null))
    }

    @Test fun focusIsFixedAndScoped() {
        for (q in listOf("Brainstorm","Compare","Help me plan","Design")) {
            val cue = ChatFocus.forQuestion("$q secret-input")
            assertTrue(cue.isNotEmpty())
            assertFalse(cue.contains("secret-input"))
        }
        assertEquals("",ChatFocus.forQuestion("Check message: brainstorm ideas"))
    }
}
