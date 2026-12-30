package app.vigil.security.evidence

import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class CustodyTest {
    @Test fun custodySurvivesAnalysisResponseAndBulkExport() = runBlocking {
        val repo = EvidenceRepository
        val records = List(4) { repo.store("SMS", "Test", "fixture $it", incidentId = "example") }
        val first = records.first().id
        repo.addAnalysis(first, "model", "check", isAiPrediction = true)
        assertEquals(EvidenceRepository.FindingStrength.OBSERVED, repo.get(first)?.strength)
        repo.recordResponse(first, "review", "done")
        val exported = repo.export(records.map { it.id } + first)
        assertTrue(exported.contains("exported:$first"))
        assertEquals(4, repo.forIncident("example").size)
        val report = repo.verifyIntegrity()
        assertTrue(report.brokenLinks.toString(), report.valid)
    }
}

class EvidenceCapTest {
    @Test fun oldRoutineRecordsGoAndTheChainStillChecks() = runBlocking {
        val repo = EvidenceRepository
        val kept = repo.store("SMS", "Part of an incident", "keep me", incidentId = "cap")
        repeat(EvidenceRepository.MAX_RECORDS + 25) { repo.store("SMS", "Routine", "fixture $it") }
        assertEquals(EvidenceRepository.MAX_RECORDS, repo.all().size)
        assertNotNull(repo.get(kept.id))
        val report = repo.verifyIntegrity()
        assertTrue(report.brokenLinks.toString(), report.valid)
    }
}
