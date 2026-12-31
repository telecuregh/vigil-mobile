package app.vigil.security.ui

import android.animation.ValueAnimator
import androidx.compose.foundation.Canvas
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import app.vigil.security.voice.VoiceLevel
import kotlinx.coroutines.delay
import kotlin.math.PI
import kotlin.math.sin

/** Soft waves of colour along the bottom of the talk area that swell with whoever is speaking. Nothing is drawn while idle. */
@Composable
fun VoiceAura(modifier: Modifier, pulse: Pulse) {
    val owner = LocalLifecycleOwner.current
    val time = remember { mutableFloatStateOf(0f) }
    val level = remember { mutableFloatStateOf(0f) }
    LaunchedEffect(owner, pulse) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (pulse != Pulse.Idle && pulse != Pulse.Stopped && ValueAnimator.areAnimatorsEnabled()) {
                delay(24)
                val target = if (pulse == Pulse.Thinking) .25f else VoiceLevel.now()
                val now = level.floatValue
                level.floatValue = now + (target - now) * (if (target > now) .4f else .1f)
                time.floatValue += .024f * pulse.speed * (1f + level.floatValue)
            }
        }
    }
    Canvas(modifier.decorative()) {
        if (pulse == Pulse.Idle || pulse == Pulse.Stopped) return@Canvas
        val v = level.floatValue
        val t = time.floatValue
                val colors = listOf(Color(0xFF44CAFF), Color(0xFF5AF4CB), Color(0xFF8B8CFF))   // a11y-ok: decoration
        colors.forEachIndexed { i, color ->
            val top = size.height * (.80f - .28f * v - .04f * i)
            val height = size.height * (.03f + .10f * v)
            val path = Path()
            path.moveTo(0f, size.height)
            for (step in 0..48) {
                val x = step / 48f
                val wave = sin(x * 2f * PI.toFloat() * (1f + .35f * i) + t * (1.6f + .5f * i) + i * 2f)
                path.lineTo(x * size.width, top + wave * height)
            }
            path.lineTo(size.width, size.height)
            path.close()
            drawPath(path, Brush.verticalGradient(listOf(color.copy(alpha = .16f + .22f * v), Color.Transparent), top - height, size.height))
        }
    }
}
