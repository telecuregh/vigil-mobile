package app.vigil.security.ui

import android.animation.ValueAnimator
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.*
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.*
import androidx.compose.ui.unit.dp
import app.vigil.security.voice.VoiceLevel
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlin.math.*

enum class Pulse(val speed: Float) { Idle(.38f), Listening(1.2f), Thinking(1.8f), Speaking(.85f), Stopped(0f) }

@Composable
fun Filament(modifier: Modifier, pulse: Pulse = Pulse.Idle) {
    val owner = LocalLifecycleOwner.current
    val phase = remember { mutableFloatStateOf(0f) }
    // How loud the conversation is now, smoothed: quick to rise, slow to fall, as a voice is felt.
    val level = remember { mutableFloatStateOf(0f) }
    val turn = remember { mutableFloatStateOf(0f) }
    val live = pulse == Pulse.Speaking || pulse == Pulse.Listening || pulse == Pulse.Thinking
    LaunchedEffect(owner,pulse) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (pulse != Pulse.Stopped && ValueAnimator.areAnimatorsEnabled()) {
                val step = if (live) 24L else 42L
                delay(step)
                val target = when (pulse) {
                    Pulse.Speaking, Pulse.Listening -> VoiceLevel.now()
                    Pulse.Thinking -> .22f + .16f * sin(phase.floatValue * 2.2f)
                    else -> 0f
                }
                val now = level.floatValue
                level.floatValue = now + (target - now) * (if (target > now) .5f else .14f)
                phase.floatValue += step / 1000f * pulse.speed * (1f + 1.6f * level.floatValue)
                // Thinking turns it round; a voice pushes it on a little.
                turn.floatValue = (turn.floatValue + step / 1000f * (if (pulse == Pulse.Thinking) 70f else 26f * level.floatValue)) % 360f
            }
        }
    }
    Box(modifier.decorative(), contentAlignment = androidx.compose.ui.Alignment.Center) {
    // Light and rings around the orb that open with the voice: green when Vigil talks, blue when it listens.
    Canvas(Modifier.fillMaxSize().decorative()) {
        val v = level.floatValue
        if (v < .015f) return@Canvas
        // a11y-ok: decoration
        val tint = if (pulse == Pulse.Listening) Color(0xFF44CAFF) else Color(0xFF5AF4CB)
        val r = size.minDimension * .434f
        val glow = r * (1.12f + .32f * v)
        drawCircle(Brush.radialGradient(listOf(tint.copy(alpha = .42f * v), tint.copy(alpha = .20f * v), Color.Transparent), center, glow), glow)
        for (i in 0..2) {
            val at = (phase.floatValue * .55f + i / 3f) % 1f
            drawCircle(tint.copy(alpha = (1f - at) * .55f * v), r * (.98f + .26f * at * (.5f + v)), style = androidx.compose.ui.graphics.drawscope.Stroke((1.1f + 1.8f * v).dp.toPx()))
        }
    }
    // Render a fixed point cloud into one hardware layer. Animate the layer, not every point.
    Canvas(Modifier.fillMaxSize().decorative().graphicsLayer {
        val t=phase.floatValue
        val v=level.floatValue
        rotationZ=9f*sin(t)+turn.floatValue
        // Not round while it talks: it leans with the voice.
        scaleX=1f+.022f*sin(2*t)+.13f*v
        scaleY=1f+.022f*sin(2*t)+.13f*v+.05f*v*sin(5*t)
    }) {
        val t = 0f
        val r = size.minDimension * .434f
        // a11y-ok: decoration, skipped by screen readers
        val aqua = Color(0xFF5AF4CB)
        val blue = Color(0xFF44CAFF)   // a11y-ok: decoration
        drawCircle(Brush.radialGradient(listOf(Color(0x2405BFEA),Color(0x4931DAD2),Color.Transparent),center,r*1.19f), r*1.19f)
        val tilt = .6f + sin(t)*.23f
        val ct = cos(tilt)
        val st = sin(tilt)
        val dots=Array(8){FloatArray(44*97*2)}
        val lengths=IntArray(8)
        for (i in 1..43) {
            val lat = i * PI.toFloat()/44
            val path = Path()
            val color = lerp(aqua, blue, i/44f)
            for (j in 0..96) {
                val u = j * PI.toFloat()/48 + t
                val a = lat + .24f*sin(3*u+lat*4+t)*sin(lat)
                val x = sin(a)*cos(u)
                val y = cos(a)
                val z = sin(a)*sin(u)
                val pt = center + Offset(x*.88f+(y*ct-z*st)*.475f,(y*ct-z*st)*.88f-x*.475f)*r
                if(j==0) path.moveTo(pt.x,pt.y) else path.lineTo(pt.x,pt.y)
                val front = (y*st+z*ct+1)/2
                val group=(if(pt.x>center.x) 4 else 0)+(front*4).toInt().coerceIn(0,3)
                dots[group][lengths[group]++]=pt.x
                dots[group][lengths[group]++]=pt.y
            }
            drawPath(path,color.copy(alpha=.24f),style=androidx.compose.ui.graphics.drawscope.Stroke(.48.dp.toPx()))
        }
        val paint=android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG)
        paint.strokeCap=android.graphics.Paint.Cap.ROUND
        for(group in dots.indices) {
            val depth=(group%4)/3f
            val tint=if(group<4)aqua else blue
            paint.color=lerp(tint,Color.White,depth*.45f).copy(alpha=.28f+depth*.72f).toArgb()
            paint.strokeWidth=(.85f+depth*1.08f).dp.toPx()
            drawContext.canvas.nativeCanvas.drawPoints(dots[group],0,lengths[group],paint)
        }
    }
    }
}

@Composable
fun BrandMark() {
    val accent = MaterialTheme.colorScheme.primary
    Canvas(Modifier.size(36.dp).decorative()) {
        scaleLogo(size.width/36,accent)
    }
}
private fun androidx.compose.ui.graphics.drawscope.DrawScope.scaleLogo(u:Float,color:Color) {
    fun stripe(vararg xy:Int) {
        val p=Path()
        p.moveTo(xy[0]*u,xy[1]*u)
        for(i in 2 until xy.size step 2) p.lineTo(xy[i]*u,xy[i+1]*u)
        p.close()
        drawPath(p,Brush.verticalGradient(listOf(color,Color(0xFF10BBA1))))   // a11y-ok: decoration
    }
    stripe(0,5,10,5,18,17,8,17)
    stripe(10,20,20,20,24,25,18,34)
    stripe(21,14,27,5,36,5,26,21)
}
