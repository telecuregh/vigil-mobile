package app.vigil.security.ai.live

import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min

/**
 * When the on-phone AI takes its next look at a live screen. Pure rules over times and scenes, so they are tested:
 *  - never two looks closer together than [minGapMs], and a longer rest after a slow look so the phone stays cool;
 *  - a new look when the scene changed in a way that matters;
 *  - with a moving camera picture, also every [frameEveryMs], because the picture changes without the detectors noticing;
 *  - after looks without an answer, longer and longer waits, up to [MAX_WAIT_MS].
 */
internal class LivePace(private val minGapMs: Long = 4_000, private val frameEveryMs: Long = 12_000) {
    private var seen: LiveScene? = null
    private var beganAt = 0L
    private var nextAt = Long.MIN_VALUE
    private var nextFrameAt = Long.MIN_VALUE
    private var failures = 0

    /** [camera]: a moving picture can be had. A scene without facts means nothing is running, so there is nothing to look at. */
    fun wants(now: Long, scene: LiveScene, camera: Boolean): Boolean = when {
        scene.facts.isEmpty() || now < nextAt -> false
        failures > 0 -> true
        else -> seen.let { it == null || changed(it, scene) } || (camera && now >= nextFrameAt)
    }

    fun began(now: Long, scene: LiveScene) { seen = scene; beganAt = now; nextFrameAt = now + frameEveryMs }

    fun ended(now: Long, answered: Boolean) {
        failures = if (answered) 0 else failures + 1
        val rest = if (answered) max(minGapMs, min((now - beganAt) / 2, MAX_REST_MS))
            else min(minGapMs shl min(failures, 5), MAX_WAIT_MS)
        nextAt = now + rest
    }

    /** The look was broken off because the screen was left: it is made again on return. */
    fun cut() { seen = null }

    /** The camera had no picture to give, although it was time for one. */
    fun noFrame(now: Long) { nextFrameAt = now + minGapMs }

    companion object {
        const val MAX_REST_MS = 20_000L
        const val MAX_WAIT_MS = 60_000L
        private val NUMBER = Regex("-?\\d+(?:\\.\\d+)?")

        /** Counters and clocks that move all the time ([LiveFacts.TICKING]) don't count, nor does a number that moved by less than a tenth. */
        fun changed(a: LiveScene, b: LiveScene): Boolean {
            if (a.kind != b.kind || a.risk != b.risk || a.busy != b.busy) return true
            val x = a.facts.filterNot(LiveFacts::ticks)
            val y = b.facts.filterNot(LiveFacts::ticks)
            return x.size != y.size || x.indices.any { differs(x[it], y[it]) }
        }

        private fun differs(a: String, b: String): Boolean {
            if (a == b) return false
            if (NUMBER.replace(a, "#") != NUMBER.replace(b, "#")) return true
            val m = NUMBER.findAll(a).map { it.value.toDouble() }.toList()
            val n = NUMBER.findAll(b).map { it.value.toDouble() }.toList()
            return m.indices.any { i -> abs(m[i] - n[i]) >= max(1.0, 0.1 * max(abs(m[i]), abs(n[i]))) }
        }
    }
}

/** Decides when a concern is worth saying aloud: only when it goes up, and the same one not again within a minute. */
internal class ConcernRise {
    private var last = Concern.NONE
    private val saidAt = HashMap<Concern, Long>()

    fun rose(now: Long, c: Concern): Boolean {
        val up = c > last
        last = c
        if (!up || saidAt[c]?.let { now - it < 60_000 } == true) return false
        saidAt[c] = now
        return true
    }
}

/** Why the AI is not looking right now. */
internal enum class LiveRest { NONE, HEAT, SAVER;
    companion object {
        /** [thermal] is Android's heat status; [hot] is where Vigil stops its AI. */
        fun of(thermal: Int, hot: Int, saver: Boolean) = when { thermal >= hot -> HEAT; saver -> SAVER; else -> NONE }
    }
}

internal enum class LivePhase { STARTING, IDLE, LOOKING, WATCHING, NO_ANSWER, HEAT, SAVER, HELD, NEEDS_MODEL }

internal data class LiveUi(val phase: LivePhase = LivePhase.STARTING, val view: LiveView? = null) {
    /** Never calmer than the detectors are at this moment, however old the AI's last look is. */
    fun concern(risk: Boolean): Concern? = view?.concern?.let { if (risk) maxOf(it, Concern.LOOK) else it } ?: Concern.LOOK.takeIf { risk }
}

/**
 * The loop behind the live card: one look at a time, for as long as the coroutine runs. [F] is the picture type, so the
 * whole loop can be tested without Android. All functions given here are called off the main thread and may block.
 */
internal class LiveWatch<F : Any>(
    private val scene: () -> LiveScene,
    private val frame: (() -> F?)?,
    /** False for one still picture, which is looked at once and not again every few seconds. */
    private val moving: Boolean,
    private val rest: () -> LiveRest,
    private val available: () -> Boolean,
    private val installed: () -> Boolean,
    private val sees: () -> Boolean,
    private val look: suspend (LiveScene, F?) -> LiveView?,
    private val now: () -> Long,
    private val sleep: suspend (Long) -> Unit,
    private val show: (LiveUi) -> Unit,
    private val pace: LivePace = LivePace(),
) {
    /** The last answer, kept while the screen is only covered for a moment. */
    private var view: LiveView? = null
    private var answered = true

    suspend fun run() {
        var checkedAt = Long.MIN_VALUE / 2
        var resting = LiveRest.NONE
        var can = false
        var has = false
        var eyes = false
        while (true) {
            val t = now()
            if (t - checkedAt >= CHECK_MS) {
                checkedAt = t
                resting = rest()
                can = resting == LiveRest.NONE && available()
                has = can || installed()
                eyes = can && frame != null && sees()
            }
            val s = scene()
            var phase = when {
                !has -> LivePhase.NEEDS_MODEL
                resting == LiveRest.HEAT -> LivePhase.HEAT
                resting == LiveRest.SAVER -> LivePhase.SAVER
                !can -> LivePhase.HELD
                s.facts.isEmpty() -> LivePhase.IDLE
                else -> LivePhase.WATCHING
            }
            if (phase == LivePhase.WATCHING && pace.wants(t, s, eyes && moving)) {
                val picture = if (eyes) frame?.invoke() else null
                if (picture == null && !pace.wants(t, s, false)) pace.noFrame(t)
                else {
                    show(LiveUi(LivePhase.LOOKING, view))
                    pace.began(t, s)
                    val v = try { look(s, picture) } catch (e: kotlinx.coroutines.CancellationException) { pace.cut(); throw e }
                    answered = v != null
                    if (v != null) view = v
                    pace.ended(now(), answered)
                }
            }
            if (phase == LivePhase.WATCHING && !answered) phase = LivePhase.NO_ANSWER
            show(LiveUi(phase, view))
            sleep(TICK_MS)
        }
    }

    companion object {
        const val TICK_MS = 1_000L
        const val CHECK_MS = 5_000L
    }
}
