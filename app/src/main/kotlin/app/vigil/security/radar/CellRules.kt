package app.vigil.security.radar

import kotlinx.serialization.Serializable
import kotlin.math.asin
import kotlin.math.cos
import kotlin.math.pow
import kotlin.math.sin
import kotlin.math.sqrt

/** Radio technology of a cell, with the generation people know it by. */
enum class Rat(val label: String, val gen: Int) { NR("5G", 5), LTE("4G", 4), WCDMA("3G", 3), TDSCDMA("3G", 3), CDMA("3G", 3), GSM("2G", 2), UNKNOWN("?", 0) }

/** A cell's identity: technology, network code (MCC-MNC), area code (LAC/TAC) and cell ID. */
@Serializable
data class CellId(val rat: Rat, val mcc: String?, val mnc: String?, val area: Int?, val cid: Long?) {
    val key: String get() = "${rat.name}:${mcc ?: "-"}:${mnc ?: "-"}:${area ?: -1}:${cid ?: -1}"
    val plmn: String? get() = if (mcc != null && mnc != null) "$mcc-$mnc" else null
    val areaKey: String get() = "${rat.name}:${mcc ?: "-"}:${mnc ?: "-"}:${area ?: -1}"
}

data class CellObs(val id: CellId, val dbm: Int?, val registered: Boolean)

/** Everything Cell Guard reads at one moment. Location and stillness are optional; checks that need them just skip. */
data class Snapshot(
    val ts: Long,
    val serving: CellObs?,
    val neighbors: List<CellObs>,
    val lat: Double? = null,
    val lng: Double? = null,
    val accM: Float? = null,
    val inCall: Boolean = false,
    /** How long the phone has been still (no significant motion), or null when unknown. */
    val stillForMs: Long? = null,
)

@Serializable
data class TowerRecord(val firstSeen: Long, var lastSeen: Long, var seen: Int, var lat: Double?, var lng: Double?)

enum class CgLevel { INFO, WARNING, ALERT }
enum class CgKind { TEST_NETWORK, DOWNGRADE_2G, CLONED_TOWER, AREA_JUMP, STRONG_UNKNOWN }

@Serializable
data class CgFinding(val ts: Long, val kind: CgKind, val level: CgLevel, val title: String, val proof: String, val cell: String? = null)

/** What Cell Guard remembers between readings (stored only on the phone, locations rounded to about 1 km). */
@Serializable
data class CellState(
    val towers: MutableMap<String, TowerRecord> = LinkedHashMap(),
    var lastArea: String? = null,
    var lastModernTs: Long = 0,
    var lastModernDbm: Int? = null,
    var downgradeSince: Long = 0,
    var downgradeAlerted: Boolean = false,
    val recent: MutableMap<String, Long> = LinkedHashMap(),
)

/**
 * The proof rules. Android lets an app read the network type, the serving and nearby cells, their network and area codes
 * and signal, and nothing deeper (not encryption, paging or identity requests), so Cell Guard only reports what those
 * readings prove, each with its evidence:
 *  - a test network code (MCC 001/999) that no public carrier uses but fake base stations built from lab kits do;
 *  - a lasting drop to 2G outside a call while a usable 4G/5G signal is there;
 *  - the same tower ID seen far from where it was first seen (towers don't move; a clone does);
 *  - a never-seen area code while the phone is standing still, made an alert by a very strong signal or 2G;
 *  - an unfamiliar tower with a signal far stronger than normal towers.
 */
object CellRules {
    const val LEARNED = 20
    const val GOOD_MODERN = -110
    const val DOWNGRADE_HOLD_MS = 90_000L
    const val CLONE_KM = 80.0
    const val STILL_MS = 5 * 60_000L
    const val REPEAT_MS = 6 * 60 * 60_000L
    private const val MAX_TOWERS = 5_000

    /** MCC 001 is reserved for test networks and 999 for internal use: no public carrier broadcasts them. */
    fun isTestNetwork(mcc: String?) = mcc == "001" || mcc == "999"

    /** Signal far stronger than a normal tower gives at street level (a box a few feet away does this). */
    fun strongFor(rat: Rat) = when (rat) { Rat.GSM, Rat.CDMA -> -55; else -> -60 }

    fun evaluate(st: CellState, s: Snapshot): List<CgFinding> {
        val out = ArrayList<CgFinding>()
        fun add(level: CgLevel, kind: CgKind, title: String, proof: String, cell: CellId?) {
            val k = kind.name + "|" + (cell?.key ?: "")
            val last = st.recent[k]
            if (last != null && s.ts - last < REPEAT_MS) return
            st.recent[k] = s.ts
            out += CgFinding(s.ts, kind, level, title, proof, cell?.key)
        }
        val serving = s.serving
        val sid = serving?.id
        val dbm = serving?.dbm

        // 1. Test network codes.
        if (sid != null && isTestNetwork(sid.mcc)) {
            add(CgLevel.ALERT, CgKind.TEST_NETWORK, "Fake cell tower: test network code",
                "Your phone is connected to network ${sid.plmn}, a test code no real carrier uses. Fake base stations built from lab kits broadcast it. " +
                    "Turn on airplane mode, then turn mobile data back on away from this spot.", sid)
        } else s.neighbors.firstOrNull { isTestNetwork(it.id.mcc) && (it.dbm ?: -999) > -100 }?.let { n ->
            add(CgLevel.WARNING, CgKind.TEST_NETWORK, "Test network broadcasting nearby",
                "A cell with network code ${n.id.plmn} (a test code no real carrier uses) is broadcasting nearby at ${n.dbm} dBm. Your phone is not connected to it.", n.id)
        }

        // 2. Forced down to 2G.
        if (sid != null && sid.rat.gen >= 4) { st.lastModernTs = s.ts; st.lastModernDbm = dbm }
        val modernNeighbor = s.neighbors.filter { it.id.rat.gen >= 4 && (it.dbm ?: -999) >= GOOD_MODERN }.maxByOrNull { it.dbm ?: -999 }
        val recentModern = s.ts - st.lastModernTs < 120_000 && (st.lastModernDbm ?: -999) >= GOOD_MODERN
        val on2g = sid?.rat == Rat.GSM
        // During a call 2G is normal where the carrier has no 4G calling, so the clock restarts after every call.
        if (on2g && !s.inCall && (modernNeighbor != null || recentModern)) {
            if (st.downgradeSince == 0L) st.downgradeSince = s.ts
            if (s.ts - st.downgradeSince >= DOWNGRADE_HOLD_MS && !st.downgradeAlerted) {
                st.downgradeAlerted = true
                val why = modernNeighbor?.let { "a ${it.id.rat.label} tower is in range at ${it.dbm} dBm" } ?: "it was on 4G/5G with a usable signal just before"
                add(CgLevel.ALERT, CgKind.DOWNGRADE_2G, "Phone forced down to 2G",
                    "Your phone has been on 2G for over a minute outside a call although $why. 2G encryption can be broken, and fake towers push phones onto it. " +
                        "Avoid private calls and texts until it's back on 4G or 5G. Turning off \"Allow 2G\" in Android's network settings blocks this.", sid)
            }
        } else { st.downgradeSince = 0L; if (!on2g) st.downgradeAlerted = false }

        // 3. The same tower ID far from where it was first seen.
        val fixOk = s.lat != null && s.lng != null && (s.accM ?: 999f) <= 50f
        if (sid?.cid != null && fixOk) {
            val rec = st.towers[sid.key]
            val rlat = rec?.lat; val rlng = rec?.lng
            if (rlat != null && rlng != null) {
                val km = distanceKm(rlat, rlng, s.lat!!, s.lng!!)
                if (km >= CLONE_KM) add(CgLevel.ALERT, CgKind.CLONED_TOWER, "Same tower ID in two places",
                    "Tower ${sid.cid} (network ${sid.plmn}, area ${sid.area}) was first seen about ${km.toInt()} km from here. Real towers don't move; a fake tower copying a real one's ID does.", sid)
            }
        }

        // 4. A never-seen area code while standing still.
        val prevArea = st.lastArea
        if (sid?.area != null && prevArea != null && sid.areaKey != prevArea && (s.stillForMs ?: 0) >= STILL_MS) {
            val areaKnown = st.towers.keys.any { it.startsWith(sid.areaKey + ":") }
            if (!areaKnown) {
                val strong = (dbm ?: -999) >= strongFor(sid.rat)
                add(if (strong || on2g) CgLevel.ALERT else CgLevel.INFO, CgKind.AREA_JUMP, "Tower area changed while you stood still",
                    "Your phone moved to area ${sid.area}, which ShieldLark has never seen, without you moving." +
                        (if (strong) " The new tower is unusually strong ($dbm dBm)." else "") + (if (on2g) " It also put you on 2G." else "") +
                        " Fake towers announce a new area to make phones reveal their identity.", sid)
            }
        }

        // 5. An unfamiliar tower far stronger than normal ones.
        if (sid != null && st.towers.size >= LEARNED && sid.key !in st.towers && (dbm ?: -999) >= strongFor(sid.rat)) {
            add(if (on2g) CgLevel.ALERT else CgLevel.WARNING, CgKind.STRONG_UNKNOWN, "Unfamiliar tower, unusually close",
                "Your phone joined a tower ShieldLark has never seen, with a signal of $dbm dBm, far stronger than normal towers. Portable fake towers look like this; so can a new small cell." +
                    if (on2g) " It also put you on 2G." else "", sid)
        }

        // Learn: the serving cell and every neighbor that reports a full ID. Locations are kept to about 1 km.
        val known = buildList { serving?.let { add(it) }; addAll(s.neighbors) }.filter { it.id.cid != null }
        for (c in known) {
            val r = st.towers.getOrPut(c.id.key) { TowerRecord(s.ts, s.ts, 0, null, null) }
            r.lastSeen = s.ts; r.seen++
            if (c === serving && r.lat == null && fixOk) { r.lat = round2(s.lat!!); r.lng = round2(s.lng!!) }
        }
        if (sid?.area != null) st.lastArea = sid.areaKey
        if (st.towers.size > MAX_TOWERS) st.towers.entries.sortedBy { it.value.lastSeen }.take(st.towers.size - MAX_TOWERS).forEach { st.towers.remove(it.key) }
        st.recent.entries.removeAll { s.ts - it.value > REPEAT_MS }
        return out
    }

    private fun round2(v: Double) = Math.round(v * 100) / 100.0

    fun distanceKm(lat1: Double, lng1: Double, lat2: Double, lng2: Double): Double {
        val r = 6371.0
        val dLat = Math.toRadians(lat2 - lat1); val dLng = Math.toRadians(lng2 - lng1)
        val a = sin(dLat / 2).pow(2) + cos(Math.toRadians(lat1)) * cos(Math.toRadians(lat2)) * sin(dLng / 2).pow(2)
        return 2 * r * asin(sqrt(a))
    }
}
