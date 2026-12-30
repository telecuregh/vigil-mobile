package app.vigil.security.ui.theme

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ContrastTest {
    private val white = 0xFFFFFFFF.toInt()
    private val black = 0xFF000000.toInt()
    private val dark = listOf(0xFF0A0E11, 0xFF151B20, 0xFF20272D, 0xFF283238).map { it.toInt() }
    private val light = listOf(0xFFFFFFFF, 0xFFF4F6FA, 0xFFE6EBF1, 0xFFE2E7EE).map { it.toInt() }

    @Test fun ratioMatchesTheStandardsOwnExamples() {
        assertEquals(21.0, Contrast.ratio(black, white), 0.001)
        assertEquals(1.0, Contrast.ratio(white, white), 0.001)
        assertEquals(4.48, Contrast.ratio(0xFF777777.toInt(), white), 0.01)   // the well-known gray that just fails
        assertEquals(Contrast.ratio(white, black), Contrast.ratio(black, white), 0.0)
    }

    @Test fun overMixesLikeTheScreenDoes() {
        assertEquals(white, Contrast.over(black, 0f, white))
        assertEquals(black, Contrast.over(black, 1f, white))
        assertEquals(0xFF808080.toInt(), Contrast.over(black, 0.5f, white))
    }

    /** The colors screens write directly. Several of them were close to invisible on the light theme. */
    @Test fun everyScreenColorBecomesReadableInBothThemes() {
        val used = listOf(0xFFFF5252, 0xFF4CAF50, 0xFFFFC107, 0xFFC62828, 0xFF2E7D32, 0xFF42A5F5, 0xFF26A69A, 0xFFEF6C00, 0xFFFF1744, 0xFFFFD600, 0xFF3949AB, 0xFF7E57C2).map { it.toInt() }
        assertTrue(Contrast.ratio(0xFFFFC107.toInt(), white) < 2)
        for (c in used) {
            assertTrue(Integer.toHexString(c), Contrast.worst(Contrast.readable(c, light, dark = false), light) >= 4.5)
            assertTrue(Integer.toHexString(c), Contrast.worst(Contrast.readable(c, dark, dark = true), dark) >= 4.5)
        }
    }

    @Test fun aReadableColorIsLeftAlone() {
        val mint = 0xFF5AF4CB.toInt()
        assertEquals(mint, Contrast.readable(mint, dark, dark = true))
    }

    @Test fun aRedStaysRed() {
        val c = Contrast.readable(0xFFFF5252.toInt(), light, dark = false)
        assertTrue((c shr 16 and 0xFF) > 2 * (c shr 8 and 0xFF))
    }

    @Test fun textOnAFilledButtonIsReadable() {
        assertEquals(white, Contrast.onFill(0xFFC62828.toInt()))
        assertEquals(black, Contrast.onFill(0xFFFFC107.toInt()))
        for (c in listOf(0xFFEF6C00, 0xFF4CAF50, 0xFF42A5F5, 0xFF607D8B, 0xFFE74C3C, 0xFF7F8C8D)) assertTrue(Contrast.ratio(Contrast.onFill(c.toInt()), c.toInt()) >= 4.5)
    }

    /** The theme's real accents, read from Theme.kt so that a later color change is checked too. */
    @Test fun themeAccentsAreReadableOnEverySurface() {
        val src = listOf("src/main/kotlin", "app/src/main/kotlin").map { File(it, "app/vigil/security/ui/theme/Theme.kt") }.first { it.exists() }.readText()
        fun colors(suffix: String) = Regex("""val (\w+)On$suffix = Color\(0x(\w{8})\)""").findAll(src).associate { it.groupValues[1] to it.groupValues[2].toLong(16).toInt() }
        val onDark = colors("Dark"); val onLight = colors("Light")
        assertEquals(setOf("Mint", "Amber", "Coral", "Crimson", "Sky"), onDark.keys)
        assertEquals(onDark.keys, onLight.keys)
        onDark.forEach { (n, c) -> assertTrue("$n on dark ${Contrast.worst(c, dark)}", Contrast.worst(c, dark) >= 4.5) }
        onLight.forEach { (n, c) -> assertTrue("$n on light ${Contrast.worst(c, light)}", Contrast.worst(c, light) >= 4.5) }
    }

    @Test fun noTextStyleIsTooSmall() {
        val src = listOf("src/main/kotlin", "app/src/main/kotlin").map { File(it, "app/vigil/security/ui/theme/Theme.kt") }.first { it.exists() }.readText()
        val sizes = Regex("""(\w+) = TextStyle\(fontSize = (\d+)\.sp""").findAll(src).associate { it.groupValues[1] to it.groupValues[2].toInt() }
        assertEquals(15, sizes.size)
        sizes.forEach { (style, sp) -> assertTrue("$style $sp", sp >= if (style.startsWith("body")) 14 else 12) }
    }
}
