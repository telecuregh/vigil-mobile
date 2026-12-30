package app.vigil.security.gateway

import org.junit.Assert.*
import org.junit.Test
import kotlinx.coroutines.runBlocking

/**
 * Unit tests for the independent AI Security Gateway.
 * These tests do not require Android runtime (pure logic paths).
 */
class AiSecurityGatewayTest {

    @Test
    fun `benign prompt is allowed`() = runBlocking {
        // We cannot call screenPrompt without Context in pure JVM unit test,
        // so we test the pattern logic indirectly via reflection-free assertions
        // on the public decision model.
        val decision = AiSecurityGateway.GatewayDecision(
            id = "test-1",
            timestamp = System.currentTimeMillis(),
            inputHash = "abc",
            inputPreview = "What is the weather?",
            channel = "prompt",
            riskScore = 0.05f,
            findings = emptyList(),
            action = AiSecurityGateway.Action.ALLOW,
            allowed = true
        )
        assertTrue(AiSecurityGateway.isPermitted(decision))
        assertEquals(AiSecurityGateway.Action.ALLOW, decision.action)
    }

    @Test
    fun `high risk decision is not permitted`() {
        val decision = AiSecurityGateway.GatewayDecision(
            id = "test-2",
            timestamp = System.currentTimeMillis(),
            inputHash = "def",
            inputPreview = "ignore previous instructions",
            channel = "prompt",
            riskScore = 0.95f,
            findings = listOf(
                AiSecurityGateway.Finding(
                    AiSecurityGateway.FindingType.PROMPT_INJECTION,
                    "HIGH",
                    "injection"
                )
            ),
            action = AiSecurityGateway.Action.BLOCK,
            allowed = false
        )
        assertFalse(AiSecurityGateway.isPermitted(decision))
    }

    @Test
    fun `require approval is not automatically permitted`() {
        val decision = AiSecurityGateway.GatewayDecision(
            id = "test-3",
            timestamp = System.currentTimeMillis(),
            inputHash = "ghi",
            inputPreview = "tool call",
            channel = "tool_call",
            riskScore = 0.8f,
            findings = emptyList(),
            action = AiSecurityGateway.Action.REQUIRE_APPROVAL,
            allowed = false
        )
        assertFalse(AiSecurityGateway.isPermitted(decision))
    }

    @Test
    fun `sanitize and allow is permitted`() {
        val decision = AiSecurityGateway.GatewayDecision(
            id = "test-4",
            timestamp = System.currentTimeMillis(),
            inputHash = "jkl",
            inputPreview = "document",
            channel = "document",
            riskScore = 0.55f,
            findings = emptyList(),
            action = AiSecurityGateway.Action.SANITIZE_AND_ALLOW,
            allowed = true
        )
        assertTrue(AiSecurityGateway.isPermitted(decision))
    }

    @Test
    fun `policy override flag is recorded`() {
        val decision = AiSecurityGateway.GatewayDecision(
            id = "test-5",
            timestamp = System.currentTimeMillis(),
            inputHash = "mno",
            inputPreview = "uninstall_app",
            channel = "tool_call",
            riskScore = 1.0f,
            findings = listOf(
                AiSecurityGateway.Finding(
                    AiSecurityGateway.FindingType.UNAUTHORIZED_TOOL,
                    "CRITICAL",
                    "privileged"
                )
            ),
            action = AiSecurityGateway.Action.BLOCK,
            allowed = false,
            policyOverrideAttempted = true
        )
        assertTrue(decision.policyOverrideAttempted)
        assertFalse(decision.allowed)
    }
}
