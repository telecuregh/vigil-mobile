package app.vigil.security.threatintel

/**
 * What the phone may truthfully say about its threat list. Plain Kotlin, so each state has a test.
 *
 * The list built into the app is part of the app and was not signed by Vigil's server; when it has no entries there is
 * simply no list yet. On a plan without knowledge updates no list is on its way, so nothing may say "until it arrives".
 */
object IntelListText {
    enum class State { NO_LIST, BUILT_IN, SIGNED }

    fun state(packVersion: Int, packEntries: Int): State = when {
        packVersion > 0 -> State.SIGNED
        packVersion == 0 && packEntries > 0 -> State.BUILT_IN
        else -> State.NO_LIST
    }

    fun tile(state: State, packVersion: Int): String = when (state) {
        State.NO_LIST -> "No threat list yet"
        State.BUILT_IN -> "Built into the app"
        State.SIGNED -> "Version $packVersion"
    }

    fun headline(updatesAllowed: Boolean): String =
        if (updatesAllowed) "No threat list yet." else "Your plan does not include ShieldLark's threat list."

    /** The explanation under [headline], shown only while there is no list. */
    fun noListNote(updatesAllowed: Boolean): String =
        (if (updatesAllowed) "The list comes with ShieldLark's knowledge updates and is checked against ShieldLark's signature before it is used. Until it arrives, "
        else "It comes with knowledge updates, which are part of a paid plan. Without it, ") +
            "links, files, calls and texts are still checked by ShieldLark's other protections."

    /** Where the list came from, then what its entries can do. [strongText] is the number of proven entries, formatted. */
    fun originNote(state: State, strongText: String): String =
        (if (state == State.SIGNED) "Signed by ShieldLark's server and checked on this phone. " else "This list came with the app. ") +
            "$strongText of its entries are proven: only those can raise an alert or block a site by themselves. The rest add supporting evidence to ShieldLark's other checks."

    fun healthLine(packVersion: Int, packEntries: Int, recorded: Int, updatesAllowed: Boolean): String {
        val entries = if (packEntries == 1) "1 entry" else "${"%,d".format(packEntries)} entries"
        val own = if (recorded > 0) " · ${"%,d".format(recorded)} recorded on this phone" else ""
        return when (state(packVersion, packEntries)) {
            State.NO_LIST -> (if (updatesAllowed) "No threat list yet" else "The threat list is part of a paid plan") + own
            State.BUILT_IN -> "Built-in threat list · $entries$own"
            State.SIGNED -> "Signed threat list version $packVersion · $entries$own"
        }
    }
}
