package app.vigil.security.screening

import app.vigil.security.ml.ScamJudge

/** No plaintext previews. Duplicates never extend the window for a real repeat delivery. */
internal class NoticeWindow {
    private val seen = object : LinkedHashMap<String, Long>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Long>?) = size > 500
    }

    @Synchronized
    fun duplicate(pkg: String, sender: String, text: String, ids: List<String>, elapsed: Long, thread: String = "", group: Boolean = false): Boolean {
        val key = ScamJudge.key(text, pkg, group, listOf(thread, sender) + ids.distinct().sorted())
        val last = seen[key]
        if (last != null && elapsed - last in 0L until 120_000L) return true
        seen[key] = elapsed
        return false
    }
}
