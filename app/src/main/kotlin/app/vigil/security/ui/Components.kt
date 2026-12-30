@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui

import app.vigil.security.i18n.shownDetail
import app.vigil.security.i18n.tr
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.vigil.security.core.EventKind
import app.vigil.security.core.Feedback
import app.vigil.security.core.SecurityEvent
import androidx.compose.runtime.*
import app.vigil.security.core.Severity
import app.vigil.security.ui.theme.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date

// ---- SectionCard: subtle border, slight elevation ----
@Composable
fun SectionCard(
    title: String? = null,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit,
) {
    val borderColor = MaterialTheme.colorScheme.outlineVariant
    Card(
        modifier = modifier
            .fillMaxWidth()
            .border(1.dp, borderColor, RoundedCornerShape(20.dp)),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp),
    ) {
        Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            title?.let {
                Text(
                    it,
                    modifier = Modifier.asHeading(),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            content()
        }
    }
}

// ---- SeverityChip: icon + text, pill shape ----
@Composable
fun SeverityChip(sev: Severity, text: String = sev.label()) {
    val chipColor = sev.color()
    Surface(
        shape = RoundedCornerShape(50),
        color = chipColor.copy(alpha = 0.12f),
        contentColor = chipColor,
        modifier = Modifier.heightIn(min = 28.dp),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Box(
                Modifier
                    .size(6.dp)
                    .clip(CircleShape)
                    .background(chipColor),
            )
            Text(text, fontSize = 12.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.3.sp)
        }
    }
}

// ---- ScoreBar: thicker, gradient fill ----
@Composable
fun ScoreBar(score: Float, sev: Severity) {
    val barColor = sev.color()
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        FlowRow(
            horizontalArrangement = Arrangement.SpaceBetween, verticalArrangement = Arrangement.spacedBy(4.dp),
            modifier = Modifier.fillMaxWidth()) {
            Text(
                "Risk ${(score * 100).toInt()}%",
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
                color = barColor,
            )
            SeverityChip(sev)
        }
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(10.dp)
                .clip(RoundedCornerShape(50))
                .background(MaterialTheme.colorScheme.outlineVariant),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxHeight()
                    .fillMaxWidth(score.coerceIn(0f, 1f))
                    .clip(RoundedCornerShape(50))
                    .background(
                        Brush.horizontalGradient(
                            listOf(barColor.copy(alpha = 0.6f), barColor),
                        ),
                    ),
            )
        }
    }
}

// ---- EventRow: cleaner layout, severity left border ----
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun EventRow(e: SecurityEvent, onClick: (() -> Unit)? = null, onDismiss: (() -> Unit)? = null) {
    var open by remember(e.id) { mutableStateOf(false) }
    if (open) EventDetailDialog(e) { open = false }
    Column {
        Row(
            Modifier
                .fillMaxWidth()
                .clickable(role = Role.Button, onClickLabel = tr("Open details")) { if (onClick != null) onClick() else open = true }
                .padding(vertical = 6.dp),
            verticalAlignment = Alignment.Top,
        ) {
            // Severity accent bar
            Box(
                Modifier
                    .width(3.dp)
                    .height(48.dp)
                    .clip(RoundedCornerShape(2.dp))
                    .background(e.severity.color()),
            )
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    e.title,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = roomyLines(2),
                    overflow = TextOverflow.Ellipsis,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                if (e.detail.isNotBlank()) {
                    Text(
                        shownDetail(e),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = roomyLines(3),
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Text(
                    (if (e.source.isNotBlank()) e.source + " · " else "") +
                        DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(e.ts)),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (largeText()) SeverityChip(e.severity)
            }
            Spacer(Modifier.width(8.dp))
            if (!largeText()) SeverityChip(e.severity)
            if (onDismiss != null) {
                IconButton(onClick = onDismiss) {
                    Icon(Icons.Filled.Close, contentDescription = "Dismiss", modifier = Modifier.size(16.dp))
                }
            }
        }
        if (e.kind in setOf(EventKind.SMS, EventKind.MESSAGE, EventKind.EMAIL) && e.detail.isNotBlank() && e.severity >= Severity.MEDIUM) {
            var done by remember(e.id) { mutableStateOf<Int?>(null) }
            val feedbackScope = rememberCoroutineScope()
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp),
                modifier = Modifier.padding(start = 15.dp),
            ) {
                if (done == null) {
                    TextButton(onClick = { feedbackScope.launch(Dispatchers.IO) { Feedback.report(1, e.kind.name, e.source, e.detail, e.score) }; done = 1 }) { Text("Report scam", fontSize = 12.sp) }
                    TextButton(onClick = { feedbackScope.launch(Dispatchers.IO) { Feedback.report(0, e.kind.name, e.source, e.detail, e.score) }; done = 0 }) { Text("Not a scam", fontSize = 12.sp) }
                } else {
                    Text(
                        if (done == 1) "Reported — sender & similar messages will be flagged"
                        else "Marked safe — sender & similar messages trusted",
                        modifier = Modifier.announced(),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    done?.let { HelpVigilLearn(it, e.kind.name, e.detail) }
                }
            }
        }
    }
}

// ---- StatusTile: icon-based with colored accent ----
@Composable
fun StatusTile(
    label: String,
    ok: Boolean,
    detail: String,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    onClick: (() -> Unit)? = null,
) {
    val accentColor = if (ok) Mint else Amber
    val tileColors = CardDefaults.cardColors(
        containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
    )
    val tileContent: @Composable ColumnScope.() -> Unit = {
        Row(Modifier.fillMaxWidth()) {
            // Left accent bar
            Box(
                Modifier
                    .width(3.dp)
                    .fillMaxHeight()
                    .background(accentColor),
            )
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (icon != null) {
                        Icon(
                            icon,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                            tint = accentColor,
                        )
                    }
                    Text(
                        label,
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }
                Text(
                    detail,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = roomyLines(2),
                )
            }
        }
    }
    // Only clickable when the caller actually supplies an action (no dead ripple)
    if (onClick != null) {
        Card(modifier = modifier, shape = RoundedCornerShape(16.dp), onClick = onClick, colors = tileColors, elevation = CardDefaults.cardElevation(defaultElevation = 1.dp), content = tileContent)
    } else {
        Card(modifier = modifier, shape = RoundedCornerShape(16.dp), colors = tileColors, elevation = CardDefaults.cardElevation(defaultElevation = 1.dp), content = tileContent)
    }
}

// ---- FeatureCard: for settings/feature grid ----
@Composable
fun FeatureCard(
    icon: ImageVector,
    title: String,
    subtitle: String,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        onClick = onClick,
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
        ),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
    ) {
        Row(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    icon,
                    contentDescription = null,
                    modifier = Modifier.size(20.dp),
                    tint = MaterialTheme.colorScheme.primary,
                )
            }
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    title,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = roomyLines(1),
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Icon(
                Icons.Filled.ChevronRight,
                contentDescription = null,
                modifier = Modifier.size(20.dp),
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

// ---- FeatureToggleRow: for settings rows with icon + toggle ----
@Composable
fun FeatureToggleRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    enabled: Boolean = true,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier
            .fillMaxWidth()
            .toggleRow(checked, enabled, onChange = onCheckedChange)
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(40.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.10f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                icon,
                contentDescription = null,
                modifier = Modifier.size(20.dp),
                tint = MaterialTheme.colorScheme.primary,
            )
        }
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Text(
                title,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.Medium,
                color = if (enabled) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = roomyLines(2),
                overflow = TextOverflow.Ellipsis,
            )
        }
        Switch(checked = checked, onCheckedChange = null, enabled = enabled)
    }
}

// ---- CircularScoreIndicator: large ring for security score ----
@Composable
fun CircularScoreIndicator(
    score: Int,
    maxScore: Int = 100,
    severity: Severity,
    size: Dp = 160.dp,
    strokeWidth: Dp = 10.dp,
    label: String = "",
) {
    val fraction = (score.toFloat() / maxScore).coerceIn(0f, 1f)
    val ringColor = severity.color()
    val trackColor = MaterialTheme.colorScheme.surfaceVariant

    Box(
        modifier = Modifier.sizeIn(minWidth = size, minHeight = size).picture(listOf(label, "$score out of $maxScore", severity.label()).filter { it.isNotEmpty() }.joinToString(", ")),
        contentAlignment = Alignment.Center,
    ) {
        // Track + arc drawn behind
        androidx.compose.foundation.Canvas(Modifier.size(size).decorative()) {
            val sw = strokeWidth.toPx()
            drawArc(
                color = trackColor,
                startAngle = -90f,
                sweepAngle = 360f,
                useCenter = false,
                style = Stroke(width = sw, cap = StrokeCap.Round),
            )
            drawArc(
                brush = Brush.sweepGradient(
                    listOf(ringColor.copy(alpha = 0.5f), ringColor),
                ),
                startAngle = -90f,
                sweepAngle = 360f * fraction,
                useCenter = false,
                style = Stroke(width = sw, cap = StrokeCap.Round),
            )
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                "$score",
                style = MaterialTheme.typography.displayMedium,
                fontWeight = FontWeight.Bold,
                color = ringColor,
                letterSpacing = (-1).sp,
            )
            if (label.isNotEmpty()) {
                Text(
                    label,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

// ---- QuickActionButton: icon-based pill ----
@Composable
fun QuickActionButton(
    icon: ImageVector,
    label: String,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        FilledTonalIconButton(
            onClick = onClick,
            modifier = Modifier.size(52.dp),
            shape = RoundedCornerShape(16.dp),
            colors = IconButtonDefaults.filledTonalIconButtonColors(
                containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                contentColor = MaterialTheme.colorScheme.primary,
            ),
        ) {
            Icon(icon, contentDescription = label, modifier = Modifier.size(24.dp))
        }
        Text(
            label,
            modifier = Modifier.decorative(),   // the button already says it
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
            maxLines = roomyLines(1),
        )
    }
}

@Composable
fun Bullet(text: String, color: Color = MaterialTheme.colorScheme.onSurfaceVariant) {
    Row(Modifier.padding(vertical = 1.dp)) {
        Text("•  ", Modifier.decorative(), color = color)
        Text(text, style = MaterialTheme.typography.bodyMedium, color = color)
    }
}

/** Vigil's settings are closed while a trusted person whose profile says "Can change settings: no" is using the phone. */
@androidx.compose.runtime.Composable
fun SettingsGate(content: @androidx.compose.runtime.Composable () -> Unit) {
    val r by app.vigil.security.behavioral.TrustManager.restrictions.collectAsState()
    if (r?.canAccessSettings == false) TrustedUserBlocked("Vigil's settings", r!!.name) else content()
}

/** Shown instead of a screen a trusted user may not open. The owner proves who they are with the phone's own lock. */
@androidx.compose.runtime.Composable
fun TrustedUserBlocked(what: String, who: String) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    androidx.compose.foundation.layout.Column(
        androidx.compose.ui.Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = androidx.compose.foundation.layout.Arrangement.Center,
        horizontalAlignment = androidx.compose.ui.Alignment.CenterHorizontally
    ) {
        app.vigil.security.i18n.Text("$who can't open $what", style = androidx.compose.material3.MaterialTheme.typography.titleMedium)
        androidx.compose.foundation.layout.Spacer(androidx.compose.ui.Modifier.height(8.dp))
        app.vigil.security.i18n.Text("Vigil recognized $who from how the phone is being used. The owner can unlock it with the phone's fingerprint, face or screen lock.",
            style = androidx.compose.material3.MaterialTheme.typography.bodyMedium, textAlign = androidx.compose.ui.text.style.TextAlign.Center)
        androidx.compose.foundation.layout.Spacer(androidx.compose.ui.Modifier.height(16.dp))
        androidx.compose.material3.Button(onClick = {
            var c: android.content.Context? = ctx
            while (c is android.content.ContextWrapper && c !is androidx.fragment.app.FragmentActivity) c = c.baseContext
            (c as? androidx.fragment.app.FragmentActivity)?.let { app.vigil.security.behavioral.TrustManager.verifyOwner(it) }
        }) { app.vigil.security.i18n.Text("I'm the owner") }
    }
}
