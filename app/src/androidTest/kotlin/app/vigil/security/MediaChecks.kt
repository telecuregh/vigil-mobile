package app.vigil.security

import android.app.Instrumentation
import android.os.Bundle
import androidx.core.content.FileProvider
import app.vigil.security.deepfake.CallAudioService
import app.vigil.security.deepfakeshield.*
import java.io.File
import kotlinx.coroutines.runBlocking

/** Offline fixtures placed by the operator in the disposable emulator's debug cache only. */
internal fun Instrumentation.checkImpersonation(log: Bundle) = runBlocking {
    val ctx = targetContext
    check(android.os.Build.HARDWARE.startsWith("ranchu") && ctx.packageName.endsWith(".debug"))
    fun input(name: String): android.net.Uri {
        val f = File(ctx.cacheDir, "qa212-$name")
        check(f.isFile && f.length() in 1L..8_000_000L) { "Missing test input $name" }
        return FileProvider.getUriForFile(ctx, ctx.packageName + ".files", f)
    }
    CallAudioService.start(ctx)
    check(!CallAudioService.state.value.active)
    val real = AudioSpoofModel.review(ctx, input("real.wav"), null)
    val fake = AudioSpoofModel.review(ctx, input("fake.wav"), null)
    check(real.audio is AvOutcome.Done && fake.audio is AvOutcome.Done) { "Audio decode or speech model unavailable" }
    log.putFloat("natural", (real.audio as AvOutcome.Done).max)
    log.putFloat("synthetic", (fake.audio as AvOutcome.Done).max)
    check(ImpersonationReview.voice(real).level == ImpersonationReview.Level.UNVERIFIED)
    check(ImpersonationReview.voice(fake).level == ImpersonationReview.Level.REVIEW)
    check(ImpersonationReview.voice(AudioSpoofModel.review(ctx, input("portrait.jpg"), null)).level == ImpersonationReview.Level.INCOMPLETE)
    val photo = AiImageDetector.analyzeImage(ctx, input("portrait.jpg"))
    check(photo.error == null && photo.modelScore?.isFinite() == true)
    log.putString("portrait", "face=" + photo.showsFace + " " + ImpersonationReview.image(photo).level)
    check(photo.showsFace)
    val clip = DeepfakeVideoAnalyzer.analyzeVideo(ctx, input("david.mp4"))
    check(clip.framesAnalyzed > 1 && clip.frameSignals.size > 1 && clip.audioCheck == AvOutcome.NoAudio)
    log.putString("video", "frames=" + clip.framesAnalyzed + " faces=" + clip.shots.size + " " + ImpersonationReview.video(clip).level)
    val bad = DeepfakeVideoAnalyzer.analyzeVideo(ctx, input("real.wav"))
    check(ImpersonationReview.video(bad).level == ImpersonationReview.Level.INCOMPLETE)
    check(DeepfakeVideoAnalyzer.lastResult.value?.framesAnalyzed == 0)
    log.putString("media", "completed")
}
