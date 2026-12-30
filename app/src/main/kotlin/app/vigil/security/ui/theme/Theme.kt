package app.vigil.security.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.material3.LocalContentColor
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.vigil.security.core.Severity

// ---- Palette ----
// Accents are bright, so on the light theme each has a deeper twin: at least 4.5:1 as text on every surface, and on a
// faint wash of itself (see Contrast.kt; checked by ContrastTest and tools/audit-accessibility.py).
private val MintOnDark = Color(0xFF5AF4CB)
private val MintOnLight = Color(0xFF0A5F41)
val Mint: Color @Composable @ReadOnlyComposable get() = if (isVigilDark()) MintOnDark else MintOnLight
val MintDark = Color(0xFF28CBA2)
val MintGlow = Color(0xFF5AF4CB)    // used for glows / accents
val Ink = Color(0xFF0A0E11)         // deeper black for premium feel
val Slate = Color(0xFF151B20)       // slightly darker surface
val Slate2 = Color(0xFF20272D)      // card / elevated surface
val Slate3 = Color(0xFF283238)      // tertiary surface for depth
val Fog = Color(0xFFB7C4CE)
val FogLight = Color(0xFFD4DCE8)
private val AmberOnDark = Color(0xFFFFBC4B)
private val AmberOnLight = Color(0xFF754600)
val Amber: Color @Composable @ReadOnlyComposable get() = if (isVigilDark()) AmberOnDark else AmberOnLight
private val CoralOnDark = Color(0xFFFFA07A)
private val CoralOnLight = Color(0xFF99380B)
val Coral: Color @Composable @ReadOnlyComposable get() = if (isVigilDark()) CoralOnDark else CoralOnLight
private val CrimsonOnDark = Color(0xFFFF9090)
private val CrimsonOnLight = Color(0xFF9E1B1B)
val Crimson: Color @Composable @ReadOnlyComposable get() = if (isVigilDark()) CrimsonOnDark else CrimsonOnLight
private val SkyOnDark = Color(0xFF44CAFF)
private val SkyOnLight = Color(0xFF15539A)
val Sky: Color @Composable @ReadOnlyComposable get() = if (isVigilDark()) SkyOnDark else SkyOnLight
val SkyDeep = Color(0xFF3B8FE0)

private val Dark = darkColorScheme(
    primary = MintOnDark,
    onPrimary = Ink,
    secondary = SkyOnDark,
    onSecondary = Ink,
    tertiary = AmberOnDark,
    onTertiary = Ink,
    background = Ink,
    surface = Slate,
    surfaceVariant = Slate2,
    surfaceContainerLowest = Ink,
    surfaceContainerLow = Slate,
    surfaceContainer = Slate2,
    surfaceContainerHigh = Slate3,
    surfaceContainerHighest = Slate3,
    primaryContainer = Color(0xFF103E39),
    onPrimaryContainer = MintOnDark,
    secondaryContainer = Color(0xFF163341),
    onSecondaryContainer = SkyOnDark,
    tertiaryContainer = Color(0xFF412C12),
    onTertiaryContainer = AmberOnDark,
    onBackground = Color(0xFFF5F7F9),
    onSurface = Color(0xFFF5F7F9),
    onSurfaceVariant = Fog,
    error = CoralOnDark,
    onError = Ink,
    errorContainer = Color(0xFF3D1616),
    onErrorContainer = CoralOnDark,
    outline = Color(0xFF7D8B97),          // field and button borders: 3:1 or more; decoration uses outlineVariant
    outlineVariant = Color(0xFF354048),
)

private val Light = lightColorScheme(
    primary = MintOnLight,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD5F5E6),
    onPrimaryContainer = Color(0xFF00391F),
    secondary = SkyOnLight,
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFDCEBFC),
    onSecondaryContainer = Color(0xFF0A2E57),
    tertiary = AmberOnLight,
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFFFE9C7),
    onTertiaryContainer = Color(0xFF3D2400),
    background = Color(0xFFF4F6FA),
    onBackground = Color(0xFF111821),
    surface = Color.White,
    onSurface = Color(0xFF111821),
    surfaceVariant = Color(0xFFE6EBF1),
    onSurfaceVariant = Color(0xFF4A5666),
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color(0xFFF8FAFC),
    surfaceContainer = Color(0xFFF1F4F8),
    surfaceContainerHigh = Color(0xFFEAEEF3),
    surfaceContainerHighest = Color(0xFFE2E7EE),
    error = CrimsonOnLight,
    onError = Color.White,
    errorContainer = Color(0xFFFDE3E3),
    onErrorContainer = Color(0xFF8C1D1D),
    outline = Color(0xFF6B7785),
    outlineVariant = Color(0xFFDCE2EA),
)

/** Light, dark, or follow the phone. Chosen in Settings → General → Appearance. */
enum class ThemeMode(val key: String, val label: String) {
    SYSTEM("system", "System"), LIGHT("light", "Light"), DARK("dark", "Dark");
    companion object { fun of(key: String) = entries.firstOrNull { it.key == key } ?: SYSTEM }
}

/** The live choice: every VigilTheme recomposes when it changes, so switching is instant. */
object ThemeState {
    val mode = mutableStateOf(ThemeMode.SYSTEM)
    fun load(key: String) { mode.value = ThemeMode.of(key) }
}

private val LocalAlwaysDark = staticCompositionLocalOf { false }

@Composable
@ReadOnlyComposable
fun isVigilDark(): Boolean = LocalAlwaysDark.current || when (ThemeState.mode.value) {
    ThemeMode.SYSTEM -> isSystemInDarkTheme()
    ThemeMode.LIGHT -> false
    ThemeMode.DARK -> true
}

// ---- Typography ----
private val AppTypography = Typography(
    displayLarge = TextStyle(fontSize = 48.sp, fontWeight = FontWeight.Bold, letterSpacing = (-1.5).sp, lineHeight = 52.sp),
    displayMedium = TextStyle(fontSize = 40.sp, fontWeight = FontWeight.Bold, letterSpacing = (-1.0).sp, lineHeight = 44.sp),
    displaySmall = TextStyle(fontSize = 32.sp, fontWeight = FontWeight.Bold, letterSpacing = (-0.5).sp, lineHeight = 38.sp),
    headlineLarge = TextStyle(fontSize = 28.sp, fontWeight = FontWeight.Bold, letterSpacing = (-0.5).sp, lineHeight = 34.sp),
    headlineMedium = TextStyle(fontSize = 24.sp, fontWeight = FontWeight.Bold, letterSpacing = (-0.3).sp, lineHeight = 30.sp),
    headlineSmall = TextStyle(fontSize = 20.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.2).sp, lineHeight = 26.sp),
    titleLarge = TextStyle(fontSize = 21.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.15).sp, lineHeight = 24.sp),
    titleMedium = TextStyle(fontSize = 15.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.sp, lineHeight = 22.sp),
    titleSmall = TextStyle(fontSize = 14.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.1.sp, lineHeight = 20.sp),
    bodyLarge = TextStyle(fontSize = 16.sp, fontWeight = FontWeight.Normal, letterSpacing = 0.15.sp, lineHeight = 24.sp),
    bodyMedium = TextStyle(fontSize = 15.sp, fontWeight = FontWeight.Normal, letterSpacing = 0.15.sp, lineHeight = 20.sp),
    bodySmall = TextStyle(fontSize = 14.sp, fontWeight = FontWeight.Normal, letterSpacing = 0.15.sp, lineHeight = 20.sp),
    labelLarge = TextStyle(fontSize = 14.sp, fontWeight = FontWeight.Medium, letterSpacing = 0.1.sp, lineHeight = 20.sp),
    labelMedium = TextStyle(fontSize = 12.sp, fontWeight = FontWeight.Medium, letterSpacing = 0.3.sp, lineHeight = 16.sp),
    labelSmall = TextStyle(fontSize = 12.sp, fontWeight = FontWeight.Medium, letterSpacing = 0.3.sp, lineHeight = 16.sp),
)

// ---- Shapes ----
private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(22.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

@Composable
fun VigilTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isVigilDark()) Dark else Light,
        typography = AppTypography,
        shapes = AppShapes,
        content = content,
    )
}

/** For a screen that is drawn on black whatever the theme (the radar): everything inside it uses the dark colors too. */
@Composable
fun AlwaysDark(content: @Composable () -> Unit) {
    CompositionLocalProvider(LocalAlwaysDark provides true) {
        MaterialTheme(colorScheme = Dark) { CompositionLocalProvider(LocalContentColor provides Dark.onBackground, content = content) }
    }
}

/** Every surface text can sit on, per theme. */
private val DarkSurfaces = listOf(Ink, Slate, Slate2, Slate3).map { it.toArgb() }
private val LightSurfaces = listOf(0xFFFFFFFF, 0xFFF4F6FA, 0xFFE6EBF1, 0xFFE2E7EE).map { it.toInt() }
private val readableCache = java.util.concurrent.ConcurrentHashMap<Long, Int>()

/**
 * This color, darkened (light theme) or lightened (dark theme) only as far as needed for text and icons to be readable on any
 * Vigil surface, or on a faint wash of the same color. Use it for any color written directly in a screen.
 */
@Composable @ReadOnlyComposable
fun Color.readable(): Color {
    val dark = isVigilDark()
    val key = toArgb().toLong() shl 1 or (if (dark) 1L else 0L)
    return Color(readableCache.getOrPut(key) { Contrast.readable(toArgb(), if (dark) DarkSurfaces else LightSurfaces, dark) })
}

/** Text or icon color for something filled with this color. */
fun Color.onFill(): Color = Color(Contrast.onFill(toArgb()))

@Composable @ReadOnlyComposable
fun Severity.color(): Color = when (this) { Severity.INFO -> Mint; Severity.LOW -> Sky; Severity.MEDIUM -> Amber; Severity.HIGH -> Coral; Severity.CRITICAL -> Crimson }
fun Severity.label(): String = when (this) { Severity.INFO -> "OK"; Severity.LOW -> "Low"; Severity.MEDIUM -> "Suspicious"; Severity.HIGH -> "High risk"; Severity.CRITICAL -> "Critical" }
