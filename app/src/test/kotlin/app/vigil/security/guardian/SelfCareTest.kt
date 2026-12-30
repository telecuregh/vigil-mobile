package app.vigil.security.guardian

import app.vigil.security.ai.features.FeatureBrain
import app.vigil.security.core.FeedbackEntry
import app.vigil.security.core.OwnExamples
import app.vigil.security.guardian.RepairPolicy.Memory
import app.vigil.security.guardian.RepairPolicy.Result
import app.vigil.security.guardian.RepairPolicy.Signal
import org.junit.Assert.*
import org.junit.Test

class SelfCareTest {
    private val now=100000000L
    @Test fun noActionForDisabledDeniedUnknownOrWorking() {
        for (s in Signal.entries.filterNot { it==Signal.MISSING }) {
            var tries=0
            RepairPolicy.check(Memory(),now,{s}){ tries++ }
            assertEquals(0,tries)
        }
    }
    @Test fun checkAgainBeforeRepair() {
        var reads=0
        var tries=0
        val r=RepairPolicy.check(Memory(),now,{if (++reads==1) Signal.MISSING else Signal.INACTIVE}){ tries++ }
        assertEquals(Result.INACTIVE,r.result)
        assertEquals(0,tries)
    }
    @Test fun requiresActualRecovery() {
        var state=Signal.MISSING
        val failed=RepairPolicy.check(Memory(),now,{ state }){}
        assertEquals(Result.FAILED,failed.result)
        assertEquals(0,failed.memory.restored)
        state=Signal.READY
        val up=RepairPolicy.check(failed.memory,now+1,{state}){}
        assertEquals(Result.RESTORED,up.result)
        assertEquals(Memory(restored=1),up.memory)
        assertEquals(Result.READY,RepairPolicy.check(up.memory,now+2,{state}){}.result)
    }
    @Test fun successfulRepair() {
        var state=Signal.MISSING
        val r=RepairPolicy.check(Memory(),now,{state}){state=Signal.READY}
        assertEquals(Result.RESTORED,r.result)
        assertEquals(1,r.memory.restored)
    }
    @Test fun failedRepairsSlowDownAcrossRuns() {
        var m=Memory()
        var t=now
        var tries=0
        for (wait in listOf(15,180,1440,1440)) {
            m=RepairPolicy.check(m,t,{Signal.MISSING}){tries++;error("failed")}.memory
            t+=wait*60000L
            assertEquals(Result.WAIT,RepairPolicy.check(m,t-1,{Signal.MISSING}){tries++}.result)
        }
        assertEquals(4,tries)
        assertEquals(0,m.restored)
    }
    @Test fun noRepairOnReadFailure() {
        var attempts=0
        assertEquals(Result.UNKNOWN,RepairPolicy.check(Memory(),now,{error("cannot read")}){attempts++}.result)
        assertEquals(0,attempts)
    }
    @Test fun localCorrectionChangesRelatedVerdictAndCanBeUndone() {
        val old=FeedbackEntry(100,1,"SMS","Store","Weekend collection sale fresh summer sandals available downtown",0.7f)
        val fixed=old.copy(ts=80,label=0,sender="store")
        val similar=old.text+" today"
        val history=listOf(old,fixed)
        assertEquals(0,OwnExamples.judge(OwnExamples.current(history),similar))
        assertEquals(1,OwnExamples.judge(OwnExamples.current(history.dropLast(1)),similar))
        assertEquals(2,OwnExamples.current(history+fixed.copy(channel="EMAIL")).size)
        assertNull(OwnExamples.judge(OwnExamples.current(history),similar+" send your OTP"))
    }
    @Test fun voiceCommandIsSpecific() {
        for (phrase in listOf("repair yourself","check and repair","fix yourself")) {
            val action=FeatureBrain.ask(phrase)
            assertEquals(phrase,"guardian",action?.route)
            assertEquals("repair",action?.key)
        }
        assertNull(FeatureBrain.ask("an email told me to repair yourself"))
    }
}
