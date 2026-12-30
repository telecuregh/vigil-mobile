package app.vigil.security.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Two notices with one number replace each other: that hid the location notice behind the VPN and made Find my phone impossible to silence. */
class NoticeIdsTest {
    private val ids = NoticeIds::class.java.declaredFields.filter { it.type == Int::class.javaPrimitiveType && java.lang.reflect.Modifier.isStatic(it.modifiers) && !it.name.startsWith("$") }
        .associate { it.isAccessible = true; it.name to it.getInt(null) }

    @Test fun everyNumberIsUsedOnce() {
        assertTrue(ids.size > 20)
        assertEquals(emptyMap<Int, List<String>>(), ids.entries.groupBy({ it.value }, { it.key }).filter { it.value.size > 1 })
        assertTrue("Notifier counts up from 100,000", ids.values.all { it in 1 until 100_000 })
    }

    @Test fun noNoticeHasANumberOfItsOwnInTheCode() {
        val src = File("src/main/kotlin/app/vigil/security")
        val own = listOf(
            Regex("\\b(?:NID\\w*|NOTIF_ID|NOTICE_ID|ONGOING|RESUME|NEEDS_SCREEN|ID)\\s*=\\s*\\d+"),
            Regex("startForeground\\(\\s*\\d"), Regex("\\.notify\\(\\s*\\d"), Regex("satisfy\\(\\s*this\\s*,\\s*\\d"), Regex("Notifier\\.alert\\(.*\\bid\\s*=\\s*\\d"), Regex("\\broute = \"\\w+\", id = \\d"),
            Regex("\\.notify\\([^,]*hashCode\\(\\)\\s*,"))   // a number made of words needs a tag
        val found = src.walkTopDown().filter { it.extension == "kt" && it.name != "NoticeIds.kt" }.flatMap { f ->
            f.readLines().mapIndexedNotNull { i, l -> if (own.any { it.containsMatchIn(l) } && "notify(app.vigil.security.core.NoticeIds.FAMILY_TAG" !in l) "${f.name}:${i + 1} ${l.trim()}" else null } }.toList()
        assertEquals(emptyList<String>(), found)
    }

    @Test fun everyNumberIsUsedByOnePlace() {
        val text = File("src/main/kotlin/app/vigil/security").walkTopDown().filter { it.extension == "kt" && it.name != "NoticeIds.kt" }.associate { it.name to it.readText() }
        val files = ids.keys.associateWith { id -> text.filter { Regex("NoticeIds\\.$id\\b").containsMatchIn(it.value) }.keys }
        assertEquals(emptyMap<String, Set<String>>(), files.filter { it.value.size != 1 })
    }
}
