package app.vigil.security.ui

import app.vigil.security.i18n.tr
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.LocalTextStyle
import androidx.compose.runtime.Composable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/*
 * Small shared pieces for screen readers and large touch targets, so every screen does it the same way.
 * Checked by tools/audit-accessibility.py.
 */

/**
 * A row with a switch or checkbox in it becomes one control: tapping anywhere on the row flips it, and TalkBack reads the row's
 * text with "on/off, switch". The Switch or Checkbox inside must be given `onCheckedChange = null`.
 */
fun Modifier.toggleRow(checked: Boolean, enabled: Boolean = true, role: Role = Role.Switch, onChange: (Boolean) -> Unit): Modifier =
    heightIn(min = 48.dp).toggleable(value = checked, enabled = enabled, role = role, onValueChange = onChange)

/** The same for a choice with a radio button; give the RadioButton inside `onClick = null`. */
fun Modifier.choiceRow(selected: Boolean, enabled: Boolean = true, onSelect: () -> Unit): Modifier =
    heightIn(min = 48.dp).selectable(selected = selected, enabled = enabled, role = Role.RadioButton, onClick = onSelect)

/** What a screen reader calls a control that has no text of its own, and optionally the state it is in. */
fun Modifier.spoken(label: String, state: String? = null): Modifier = semantics {
    contentDescription = tr(label)
    if (state != null) stateDescription = tr(state)
}

/** A section title: TalkBack users can jump from heading to heading. */
fun Modifier.asHeading(): Modifier = semantics { heading() }

/** Text that appears or changes on its own is read out: after what is being said now, or at once when it is [danger]. */
fun Modifier.announced(danger: Boolean = false): Modifier = semantics {
    liveRegion = if (danger) LiveRegionMode.Assertive else LiveRegionMode.Polite
}

/** A gauge, ring, chart or drawing, read as one sentence instead of as loose numbers. */
fun Modifier.picture(summary: String): Modifier = clearAndSetSemantics {
    contentDescription = tr(summary)
    role = Role.Image
}

/** Pure decoration: skipped by screen readers. */
fun Modifier.decorative(): Modifier = clearAndSetSemantics { }

/**
 * How many lines a cut-off text may take. With larger text, short previews get as many lines as they need, because half a
 * sentence and "…" is no help to someone who enlarged it to read it.
 */
@Composable @ReadOnlyComposable
fun roomyLines(normal: Int): Int = when {
    largeText() -> Int.MAX_VALUE
    androidx.compose.ui.platform.LocalConfiguration.current.screenWidthDp < 380 -> maxOf(2, normal)
    else -> normal
}

/** For the title in a top bar, whose height is fixed: with large text it starts smaller, so two enlarged lines still fit. */
@Composable @ReadOnlyComposable
fun barTitleStyle(): TextStyle =
    if (largeText()) LocalTextStyle.current.copy(fontSize = 12.sp, lineHeight = 14.sp) else LocalTextStyle.current

/** True when the phone's text is big enough (130% or more) that side-by-side pieces should be stacked instead. */
@Composable @ReadOnlyComposable
fun largeText(): Boolean = LocalDensity.current.fontScale >= 1.3f

/**
 * Pieces that sit side by side at normal text size and one under the other with large text, so none is squeezed or cut off.
 * Each piece gets the width to use: an equal share of the row, or all of it when stacked.
 */
@Composable
fun SideBySide(modifier: Modifier = Modifier, spacing: Dp = 8.dp, vararg pieces: @Composable (Modifier) -> Unit) {
    val narrow = androidx.compose.ui.platform.LocalConfiguration.current.screenWidthDp < 360
    if (largeText() || (narrow && pieces.size > 2)) Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(spacing)) { pieces.forEach { it(Modifier.fillMaxWidth()) } }
    else Row(modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(spacing)) { pieces.forEach { it(Modifier.weight(1f)) } }
}

/** For a tappable title that opens and closes what is under it: says which of the two it is now. */
fun Modifier.expands(open: Boolean): Modifier = semantics { stateDescription = tr(if (open) "Expanded" else "Collapsed") }
