package app.vigil.security.ui

import androidx.compose.animation.core.*
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.*
import androidx.compose.ui.semantics.*
import androidx.compose.ui.unit.dp
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.ui.theme.AlwaysDark
import app.vigil.security.ui.theme.Sky

internal val Midnight = Color(0xFF061637) // a11y-on: #FFFFFF
internal val SignalBlue = Color(0xFF1256DC) // a11y-on: #FFFFFF
private val Ice = Color(0xFF62E9FF) // a11y-on: #113877

@Composable
internal fun SecurityPanel(content: @Composable ColumnScope.() -> Unit) {
    AlwaysDark {
        Surface(Modifier.fillMaxWidth(), shape = RoundedCornerShape(22.dp), color = Midnight, contentColor = Color.White) {
            Column(Modifier.drawPanel().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp),
                horizontalAlignment = Alignment.CenterHorizontally, content = content)
        }
    }
}

private fun Modifier.drawPanel() = this.then(Modifier.drawWithCache {
    val glow = Brush.radialGradient(listOf(Color(0xFF113877), Midnight), // a11y-on: #FFFFFF
        center = Offset(size.width * .8f, size.height * .32f), radius = size.width * .7f)
    val grid = Ice.copy(alpha = .055f)
    val step = 23.dp.toPx()
    onDrawBehind {
        drawRect(glow)
        for (i in 1..(size.width / step).toInt()) drawLine(grid, Offset(i * step, 0f), Offset(i * step, size.height))
        for (i in 1..(size.height / step).toInt()) drawLine(grid, Offset(0f, i * step), Offset(size.width, i * step))
    }
})

@Composable
internal fun VigilShield(modifier: Modifier, detailed: Boolean = true) {
    val halo = if (detailed) {
        val pulse = rememberInfiniteTransition(label = "Shield")
        pulse.animateFloat(.36f, .86f, infiniteRepeatable(tween(2100), RepeatMode.Reverse), label = "Glow")
    } else null
    Canvas(modifier.decorative()) {
        val u = size.minDimension / 200f
        fun polygon(vararg points: Int) = Path().apply {
            moveTo(points[0]*u,points[1]*u)
            for (i in 2 until points.size step 2) lineTo(points[i]*u, points[i+1]*u)
            close()
        }
        if (detailed) {
            drawCircle(Brush.radialGradient(listOf(SignalBlue, Color.Transparent)), alpha = halo!!.value)
            drawCircle(Ice.copy(alpha=.3f), 88*u, style = Stroke(u))
            for (i in 0 until 72) rotate(i*5f) {
                drawLine(Ice.copy(alpha=.65f), Offset(100*u,5*u), Offset(100*u,(if(i%6==0) 11 else 7)*u), u)
            }
        }
        scale(if (detailed) 1f else 1.24f) {
            val body = polygon(100,24,163,45,163,95,156,120,137,147,100,176,63,147,44,120,37,95,37,45)
            drawPath(body,Brush.linearGradient(listOf(Ice,SignalBlue,Midnight)))
            drawPath(polygon(100,24,163,45,163,95,156,120,137,147,100,176),
                Brush.verticalGradient(listOf(SignalBlue,Color(0xFF063DAD),Ice))) // a11y-ok: decoration
            if (detailed) {
                drawPath(body,Brush.verticalGradient(listOf(Color.White,Ice,SignalBlue,Ice)),style=Stroke(3*u))
                scale(.85f) { drawPath(body,Ice.copy(alpha=.7f),style=Stroke(u)) }
            }
            drawPath(polygon(52,63,98,80,115,66,132,66,149,77,132,80,118,108,75,134,89,108,60,111,86,94),Color.White)
            drawPath(polygon(52,63,98,80,112,97,86,94),Ice)
        }
    }
}

@Composable
internal fun ScanDial(progress: Float?) {
    val value = progress?.coerceIn(0f,1f)
    Box(Modifier.size(if (largeText()) 126.dp else 154.dp).semantics {
        if (value != null) progressBarRangeInfo = ProgressBarRangeInfo(value,0f..1f)
    }, contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize().decorative()) {
            val r = size.minDimension/2
            for (i in 0..59) rotate(i*6f) {
                drawLine(SkyDial, Offset(r,0f),Offset(r,r*.056f),1.dp.toPx())
            }
            inset(r*.14f) {
                val stroke = Stroke(width=r*.087f,cap=StrokeCap.Round)
                drawCircle(SkyDial.copy(alpha=.32f),style=stroke)
                if(value != null) drawArc(Brush.sweepGradient(listOf(Ice,SignalBlue,Ice)), -90f,360*value,false,style=stroke)
            }
        }
        Column(horizontalAlignment=Alignment.CenterHorizontally) {
            if (value == null || !largeText()) Icon(Icons.Outlined.Fingerprint,null,Modifier.size(if(value==null) 58.dp else 42.dp),tint=Sky)
            if (value != null) Text("${(value*100).toInt()}%",Modifier.decorative(),style=MaterialTheme.typography.titleLarge)
        }
    }
}

private val SkyDial = Color(0xFF629CDE) // a11y-on: #113877 icon

@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
internal fun securityBarColors() = androidx.compose.material3.TopAppBarDefaults.topAppBarColors(
    containerColor = Midnight,
    scrolledContainerColor = Midnight,
    titleContentColor = Color.White,
    navigationIconContentColor = Color.White,
    actionIconContentColor = Color.White,
)
