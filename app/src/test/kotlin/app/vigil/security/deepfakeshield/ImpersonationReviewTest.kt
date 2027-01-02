package app.vigil.security.deepfakeshield

import app.vigil.security.deepfake.CallWords
import app.vigil.security.deepfake.FamilyPressure
import app.vigil.security.deepfakeshield.ImpersonationReview.Level
import app.vigil.security.deepfakeshield.ImpersonationReview.assess
import org.junit.Assert.*
import org.junit.Test

class ImpersonationReviewTest {
    private fun score(at: Long, value: Float = .97f) = AvWindow(at, value)
    private fun voice(vararg samples: AvWindow) = VoiceEvidence(AvOutcome.Done(samples.toList()))
    private val face = listOf(score(200), score(900))
    private val plain = listOf(score(100, .02f))

    @Test fun familyDemandCrossesShortSegmentsBeforeGeneralCallThreshold() {
        val call = CallWords { error("General analyzer should not be needed") }
        assertNull(call.add("grandma"))
        assertNull(call.add("car accident"))
        assertEquals(FamilyPressure.MONEY, call.add("wire money"))
        call.clear()
        assertNull(call.add("wire money"))
    }

    @Test fun secrecyDoesNotCancelTheActualDemand() {
        assertEquals(FamilyPressure.MONEY, FamilyPressure.reason("don't tell mom wire money"))
    }

    @Test fun bankingHandoffNeedsMoreThanAReferral() {
        // Excerpt from the US Attorney for New Jersey's public statement (media/1349836, pp. 1–2).
        val listener = RequestListener()
        assertNull(listener.accept("grandma"))
        assertNull(listener.accept("just do whatever he tells you"))
        assertEquals(FamilyPressure.HANDOFF, listener.accept("to do at the bank"))
        assertNull(FamilyPressure.reason("grandma contact the bank"))
        assertNull(FamilyPressure.reason("mom ask at the bank"))
        assertNull(FamilyPressure.reason("grandma never do whatever he tells you at the bank"))
        assertNull(FamilyPressure.reason("dad follow the instructions at the bank"))
    }

    @Test fun privateCodeRequestOnChangedNumber() {
        val listener = RequestListener()
        assertNull(listener.accept("mum new phone"))
        assertEquals(FamilyPressure.CODE, listener.accept("read me the verification code"))
        listener.clear()
        assertFalse(listener.heard)
        assertNull(listener.accept("read me the code"))
    }

    @Test fun educationNegationAndOrdinaryRequestsAbstain() {
        for (part in listOf("grandpa", "hospital", "send cash", "dad send money", "mom new phone i will send the money", "grandma car accident",
            "dad new number never send money", "mom accident don’t give anyone the code",
            "mom in jail scam warning wire money", "dad new number send me your address", "grandma hospital send flowers",
            "dad at hospital do not send any money", "uncle please call back", "brotherhood phone case")) {
            assertNull(part, FamilyPressure.reason(part))
        }
    }

    @Test fun unrelatedHistoryExpires() {
        val listener = RequestListener()
        listener.accept("grandson arrested")
        assertNull(listener.accept("word ".repeat(70) + "send cash"))
    }

    @Test fun sharedCelebrationCostIsDifferentFromAnEmergencyOrPrivateCode() {
        val party = "don't tell dad birthday surprise"
        assertNull(FamilyPressure.reason("$party send your half 350"))
        assertEquals(FamilyPressure.CODE, FamilyPressure.reason("$party read me the verification code"))
        assertEquals(FamilyPressure.MONEY, FamilyPressure.reason("$party arrested wire money"))
        assertEquals(FamilyPressure.MONEY, FamilyPressure.reason("$party new number send money"))
    }

    @Test fun pressureSurvivesMissingModelAndNaturalMedia() {
        for (audio in listOf(AvOutcome.NoAudio, AvOutcome.NotInstalled, AvOutcome.Failed(""), AvOutcome.Done(plain))) {
            val result = assess(face = true, frames = plain, voice = VoiceEvidence(audio, true, FamilyPressure.MONEY))
            assertEquals(Level.REQUEST, result.level)
            assertTrue(result.advice.contains("saved number"))
        }
    }

    @Test fun isolatedVoiceFlagDoesNotConfirmManipulation() {
        for (windows in listOf(voice(score(20)), voice(score(20), score(20)), voice(score(10), score(3900)))) {
            assertEquals(Level.REVIEW, ImpersonationReview.voice(windows).level)
        }
    }

    @Test fun repeatedDistinctStrongSpeechIsNotAFraudVerdict() {
        val r = ImpersonationReview.voice(voice(score(2000), score(6000), score(11000, .1f)))
        assertEquals(Level.ALTERATION, r.level)
        assertFalse(r.title.contains("scam", true))
    }

    @Test fun missingAndNonFiniteScoresAreNotClearance() {
        assertEquals(Level.INCOMPLETE, ImpersonationReview.voice(VoiceEvidence(AvOutcome.NoAudio)).level)
        assertEquals(Level.INCOMPLETE, ImpersonationReview.voice(voice(score(1, Float.NaN), score(6000, 1.4f))).level)
        assertEquals(Level.INCOMPLETE, assess(readable = false, labeled = true).level)
    }

    @Test fun faceAndPhotoSignalsAreNotIdentity() {
        assertEquals(Level.UNVERIFIED, assess(face = true, frames = plain).level)
        assertEquals(Level.REVIEW, assess(photo = true, face = true, frames = listOf(score(0))).level)
        assertEquals(Level.ALTERATION, assess(face = true, frames = face + List(8) { score(1200, .1f) }).level)
        assertEquals(Level.REVIEW, assess(face = true, frames = listOf(score(0), score(0))).level)
        assertEquals(Level.ALTERATION, assess(labeled = true, frames = plain).level)
    }

    @Test fun dubbingAndCompressionAreWeakInIsolation() {
        val delays = AvOutcome.Timing(-320)
        assertEquals(Level.REVIEW, assess(face = true, frames = plain, lip = delays).level)
        assertEquals(Level.UNVERIFIED, assess(face = false, frames = plain, lip = delays).level)
        assertEquals(Level.REVIEW, assess(face = true, frames = plain, faceArtifacts = listOf(20, 1000), lip = delays).level)
        assertEquals(Level.ALTERATION, assess(face = true, frames = plain, faceArtifacts = listOf(20, 1000),
            lip = AvOutcome.Done(listOf(score(0), score(2500)))).level)
    }

    @Test fun unusableSignalsDoNotReachTheModels() {
        assertFalse(VoiceQuality.usable(FloatArray(16000)))
        assertFalse(VoiceQuality.usable(FloatArray(64000) { Float.NaN }))
        assertFalse(VoiceQuality.usable(FloatArray(64000) { if (it % 2 == 0) -1f else 1f }))
        assertFalse(VoiceQuality.usable(FloatArray(64000) { if (it % 2 == 0) -.3f else .3f }))
        assertFalse(VoiceQuality.usable(FloatArray(64000) { if (it == 14) .8f else 0f }))
    }
}
