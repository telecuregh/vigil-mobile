package app.vigil.security.voice

import org.junit.Assert.*
import org.junit.Test

class VoiceRecoveryTest {
    @Test fun waitForAmbiguousNames() {
        assertFalse(WakePhrase.partialCall("hey village", emptySet()))
        assertNotNull(WakePhrase.called("hey village"))
        assertTrue(WakePhrase.partialCall("hey vigil", emptySet()))
        assertNull(WakePhrase.called("hey village people"))
        assertNull(WakePhrase.match("hey visual effects"))
        assertEquals("predict my bills",WakePhrase.called("hey visual predict my bills")?.rest)
    }
    @Test fun paymentsRequireUnlock() {
        assertEquals(LockedGate.Reply.REFUSE,LockedGate.classify("predict upcoming payments"))
    }
    @Test fun startupAndLostAudioHaveDifferentLimits() {
        assertFalse(VoiceRecovery.stalled(25000,1000,0,0))
        assertTrue(VoiceRecovery.stalled(26000,1000,0,0))
        assertFalse(VoiceRecovery.stalled(30000,1000,22001,0))
        assertTrue(VoiceRecovery.stalled(30000,1000,22000,0))
    }
    @Test fun persistentZeroesButNotOrdinaryQuietTriggerRecovery() {
        assertTrue(VoiceRecovery.stalled(40000,1000,39990,28000))
        assertFalse(VoiceRecovery.stalled(40000,1000,39990,28001))
        assertFalse(VoiceRecovery.stalled(40000,1000,39990,0))
    }
    @Test fun respectPausePrivacyAndActiveUse() {
        for (mask in 0..15) assertEquals(mask==1, VoiceRecovery.restartable(
            mask and 1!=0,mask and 2!=0,mask and 4!=0,mask and 8!=0))
    }
    @Test fun ignoreLateCallbacksAndBoundWait() {
        assertFalse(VoiceRecovery.belongs(2,null))
        assertFalse(VoiceRecovery.belongs(2,"22:last"))
        assertTrue(VoiceRecovery.belongs(2,"2:1"))
        assertTrue(VoiceRecovery.belongs(2,"2:last"))
        assertTrue(VoiceRecovery.playbackLimit(12) in 10000L..15000L)
        assertTrue(VoiceRecovery.playbackLimit(Int.MAX_VALUE) in 15000L..700000L)
    }
}
