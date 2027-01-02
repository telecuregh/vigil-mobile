package app.vigil.security.ml

/** Decide whether a checked address can be handed off. This never fetches or opens it. */
internal object LinkOpening {
    enum class Step { WAIT, CONFIRM_RISK, CONFIRM_DESTINATION, READY }

    fun step(input: String, checked: UrlVerdict?, busy: Boolean): Step {
        if (busy || checked == null || input.isBlank() || input.length > UrlRedirects.MAX_CHARS ||
            checked.url != input.trim()) return Step.WAIT
        if (!checked.safe) return Step.CONFIRM_RISK
        // Use the destination that was actually evaluated, not a newer cached redirect.
        val unresolved = runCatching {
            checked.host.isBlank() || SiteFacts.short(checked.finalUrl) ||
                SiteFacts.short(checked.url) && checked.openHost == checked.displayHost
        }.getOrDefault(true)
        if (unresolved) return Step.CONFIRM_DESTINATION
        return Step.READY
    }
}
