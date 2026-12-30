package app.vigil.security.agent

/** The words of a web page as they are on the screen. They are data: shown to the person, never read as instructions. */
object Page {
    fun text(state: ScreenState?, max: Int = 1500): String {
        if (state == null || AgentSafety.sensitive(state)) return ""
        val lines = LinkedHashSet<String>()
        for (n in state.nodes) {
            val s = n.text.replace(Regex("\\s+"), " ").trim()
            // Toolbar buttons and one-word controls are not the page.
            if (n.editable || s.length < 4 || (n.clickable && s.length < 20)) continue
            lines += s.filter { !it.isISOControl() && Character.getType(it) != Character.FORMAT.toInt() }.take(300)
        }
        val out = StringBuilder()
        for (l in lines) { if (out.length + l.length > max) break; out.append(l).append('\n') }
        return out.toString().trim()
    }
}
