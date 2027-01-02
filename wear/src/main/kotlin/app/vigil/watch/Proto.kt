package app.vigil.watch

import org.json.JSONObject

/** Paths and names shared with the phone app. They must match app/src/main/kotlin/app/vigil/security/watch/WatchBridge.kt. */
object Proto {
    const val CAP_PHONE = "vigil_phone"            // declared by the phone app
    const val PATH_STATE = "/vigil/state"
    const val PATH_CALL = "/vigil/call"
    const val PATH_SOS = "/vigil/sos"
    const val PATH_SOS_STATUS = "/vigil/sos/status"
    const val PATH_RING = "/vigil/ring"
    const val PATH_RING_STOP = "/vigil/ring/stop"
    const val PATH_RING_STATUS = "/vigil/ring/status"
    const val PATH_DECLINE = "/vigil/call/decline"
    const val PATH_DECLINE_STATUS = "/vigil/call/decline/status"
    const val PATH_REFRESH = "/vigil/refresh"
    /** The phone tags its own call alert with this, so this app can show its warning instead of a mirrored copy. */
    const val BRIDGE_TAG_CALL = "vigil-call"
}

/** What the phone sends for the watch screen and tile. */
data class WatchState(
    val premium: Boolean,
    val score: Int,
    val threats7d: Int,
    val alertTitle: String,
    val alertTime: Long,
    val updated: Long,
    val missing: String = "",
    val sosIssue: String = "",
) {
    fun minimized() = copy(alertTitle = if (premium && alertTitle.isNotBlank()) "Recent security warning" else "")
    fun fresh(now: Long) = updated > 0 && now - updated in 0L..1_800_000L
    /** Same bands as the phone's security score. */
    val label: String get() = when {
        score >= 80 && missing.isBlank() -> "Protected"
        score >= 50 -> "Needs attention"
        else -> "At risk"
    }

    companion object {
        fun parse(json: String?): WatchState? = runCatching {
            val o = JSONObject(json ?: return null)
            WatchState(
                premium = o.optBoolean("premium", false),
                score = o.optInt("score", 0).coerceIn(0, 100),
                threats7d = o.optInt("threats7d", 0).coerceAtLeast(0),
                alertTitle = o.optString("alertTitle", "").take(120),
                alertTime = o.optLong("alertTime", 0L),
                updated = o.optLong("updated", 0L),
                missing = o.optString("missing", "").take(400),
                sosIssue = o.optString("sosIssue", "").take(150),
            )
        }.getOrNull()
    }
}

/** A scam call warning from the phone. */
data class CallWarning(val number: String, val headline: String, val reason: String, val ts: Long) {
    companion object {
        fun parse(bytes: ByteArray): CallWarning? = runCatching {
            val o = JSONObject(String(bytes, Charsets.UTF_8))
            CallWarning(o.optString("number", "").take(40), o.optString("headline", "Possible spam call").take(60), o.optString("reason", "").take(160), o.optLong("ts", 0L))
        }.getOrNull()
    }
}

/** The phone's answer to SOS, ring or decline. */
data class Reply(val ok: Boolean, val text: String, val state: String = "", val request: String = "") {
    fun matches(expected: String?, source: String, target: String?) =
        request.isNotBlank() && request == expected && source == target && state in setOf("waiting", "sent", "failed")
    /**
     * The title of an SOS answer. "SOS sent" only when the phone says that a text left. A phone with an older Vigil sends no [state], and its
     * "ok" could be wrong, so its answer is shown without a verdict.
     */
    val sosTitle: String get() = when {
        state == "sent" && ok -> "SOS sent"
        state == "waiting" -> "SOS not sent yet"
        state == "failed" -> "SOS NOT sent"
        !ok -> "SOS needs attention"
        else -> "SOS: your phone's answer"
    }

    companion object {
        // Older phones append a fixed national number to failure and retry messages.
        private val legacyAdvice = Regex("""Call someone, or call [0-9]{3} if you are in danger\.$""")

        fun parseSos(bytes: ByteArray, localAdvice: String): Reply {
            val reply = parse(bytes)
            return reply.copy(text = legacyAdvice.replace(reply.text) { localAdvice })
        }

        fun parse(bytes: ByteArray): Reply = runCatching {
            val o = JSONObject(String(bytes, Charsets.UTF_8))
            Reply(o.optBoolean("ok", false), o.optString("text", "").take(200), o.optString("state", ""), o.optString("request", ""))
        }.getOrElse { Reply(false, "") }
    }
}

/** When to buzz "your phone isn't with you". Kept apart from Android so it can be tested. */
object LeftBehindRule {
    fun confirmed(since: Long, now: Long) = since > 0 && now - since >= 45_000L
    fun shouldAlert(
        enabled: Boolean,
        premium: Boolean,
        knowsPhone: Boolean,       // a phone with Vigil has been paired with this watch
        phoneNearby: Boolean,      // connected over Bluetooth right now
        charging: Boolean,         // on the charger: probably at home on the nightstand
        now: Long,
        snoozedUntil: Long,
        alreadyAlerted: Boolean,   // one buzz per separation
    ): Boolean = enabled && premium && knowsPhone && !phoneNearby && !charging && now >= snoozedUntil && !alreadyAlerted
}
