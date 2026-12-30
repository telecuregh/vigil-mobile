package app.vigil.security.radar

import android.content.Context

/**
 * What a nearby Bluetooth device is, worked out only from what it broadcasts, with the evidence ("how Vigil knows").
 * [rank] says how direct that evidence is: 5 the device's own protocol says exactly, 4 it announces its type,
 * 3 it offers a service only that kind of device has, 2 its name, 1 only its maker, 0 nothing at all.
 */
data class Identity(val title: String, val kind: String, val maker: String?, val how: String, val rank: Int)

/**
 * Names Bluetooth devices the way a person would ("AirPods Pro (2nd generation)", "Windows laptop", "Heart rate monitor",
 * "JBL Flip 5, a speaker") instead of "Bluetooth device". It never guesses beyond the evidence: a phone that hides its
 * name and maker stays "Unidentified", with the reason.
 *
 * Maker names, service names and appearance types come from the Bluetooth SIG's assigned numbers
 * (assets/bt_ids.tsv, from Nordic Semiconductor's bluetooth-numbers-database, BSD-3-Clause).
 */
object DeviceIdentity {
    const val R_EXACT = 5
    const val R_APPEARANCE = 4
    const val R_SERVICE = 3
    const val R_NAME = 2
    const val R_MAKER = 1

    class Db(val companies: Map<Int, String>, val services: Map<Int, String>, val appearance: Map<Int, String>)

    @Volatile private var db: Db? = null

    fun parseDb(text: String): Db {
        val c = HashMap<Int, String>(4_500); val s = HashMap<Int, String>(); val a = HashMap<Int, String>()
        text.lineSequence().forEach { line ->
            val f = line.split('\t')
            runCatching {
                when (f[0]) {
                    "C" -> c[f[1].toInt()] = f[2]
                    "S" -> s[f[1].toInt(16)] = f[2]
                    "A" -> a[(f[1].toInt() shl 6) or f[2].toInt()] = f[3]
                }
            }
        }
        return Db(c, s, a)
    }

    /** Loads the assigned-numbers table once (about 120 KB). */
    fun init(ctx: Context) {
        if (db != null) return
        db = runCatching { parseDb(ctx.assets.open("bt_ids.tsv").bufferedReader().use { it.readText() }) }.getOrNull()
    }

    fun identify(raw: ByteArray?): Identity = identify(AdvParser.parse(raw), db)

    fun identify(adv: Adv, d: Db?): Identity {
        val name = adv.name
        val brand = brandIn(name)
        val company = adv.manufacturer.keys.firstOrNull { it != 0xFFFF }?.let { d?.companies?.get(it) }?.let(::shortMaker)
        val maker = brand ?: company

        // 1. The device's own protocol says exactly what it is.
        adv.manufacturer[0x004C]?.let { apple(it, name)?.let { id -> return id } }
        adv.manufacturer[0x0006]?.let { microsoft(it, name)?.let { id -> return id } }
        if (0xFE2C in adv.serviceData) return Identity(name ?: "Headphones or earbuds", "Headphones or earbuds (Google Fast Pair)", maker,
            "It uses Google Fast Pair, the one-tap pairing for earbuds and headphones", R_EXACT)
        adv.serviceData[0xFEAA]?.let { eddystone(it)?.let { id -> return id } }
        if (0xFD6F in adv.services) return Identity("Phone", "Phone (exposure notifications)", null,
            "It broadcasts exposure-notification keys, which only phones do", R_EXACT)

        // 2. It announces its own type (GAP appearance).
        adv.appearance?.takeIf { it != 0 }?.let { a -> appearanceKind(a, d)?.let { kind ->
            return Identity(name ?: kind, kind, maker, "It announces itself as: ${kind.lowercase()}", R_APPEARANCE)
        } }

        // 3. It offers a service only that kind of device has.
        serviceKind(adv.services)?.let { (uuid, kind, svcMaker) ->
            val sig = uuid?.let { d?.services?.get(it) }
            val how = when {
                sig != null -> "It offers the Bluetooth ${sig.removeSuffix(" Service")} service"
                svcMaker != null -> "It broadcasts $svcMaker's own Bluetooth service"
                else -> "It offers the Bluetooth services a ${kind.lowercase()} has"
            }
            return Identity(name ?: kind, kind, maker ?: svcMaker, how, R_SERVICE)
        }

        // 4. Its name.
        if (name != null) nameKind(name)?.let { kind -> return Identity(name, kind, maker, "Its name, \"$name\"", R_NAME) }

        // 5. Only its maker (or only a name nobody can classify).
        if (maker != null) return Identity(name ?: "$maker device", if (name != null) "$maker device" else "Device made by $maker", maker,
            if (company != null) "Its signal carries $company's company code" else "Its name, \"$name\"", R_MAKER)
        if (name != null) return Identity(name, "Bluetooth device", null, "It shows only its name, \"$name\"", R_MAKER)
        return Identity("Unidentified Bluetooth device", "Unidentified", null,
            "It sends no name, maker or type. Many phones and gadgets hide these for privacy.", 0)
    }

    // ── Apple (Continuity messages under company 0x004C) ─────────────────────
    private val APPLE_MODELS = mapOf(
        0x0220 to "AirPods", 0x0F20 to "AirPods (2nd generation)", 0x1320 to "AirPods (3rd generation)",
        0x0E20 to "AirPods Pro", 0x1420 to "AirPods Pro (2nd generation)", 0x0A20 to "AirPods Max",
        0x0520 to "BeatsX", 0x0620 to "Beats Solo3", 0x0320 to "Powerbeats3", 0x0B20 to "Powerbeats Pro",
        0x0C20 to "Beats Solo Pro", 0x1020 to "Beats Flex", 0x1120 to "Beats Studio Buds", 0x0920 to "Beats Studio3",
        0x1720 to "Beats Studio Pro", 0x1220 to "Beats Fit Pro", 0x1620 to "Beats Studio Buds+",
    )

    private fun apple(d: ByteArray, name: String?): Identity? {
        val types = ArrayList<Int>()
        var model: Int? = null
        var findMy: ByteArray? = null
        var i = 0
        while (i + 1 < d.size) {
            val t = d[i].toInt() and 0xFF
            val len = d[i + 1].toInt() and 0xFF
            types += t
            val end = minOf(d.size, i + 2 + len)
            val p = d.copyOfRange(i + 2, end)
            if (t == 0x07 && p.size >= 3) model = ((p[1].toInt() and 0xFF) shl 8) or (p[2].toInt() and 0xFF)
            if (t == 0x12) findMy = d.copyOfRange(i, end)
            i = end
        }
        fun id(title: String, kind: String, how: String, maker: String? = "Apple") = Identity(name ?: title, kind, maker, how, R_EXACT)
        if (0x07 in types) {
            val m = model?.let { APPLE_MODELS[it] }
            return id(m ?: "AirPods or Beats", "Headphones or earbuds", if (m != null) "Apple's pairing signal names the model" else "Apple's pairing signal is sent only by AirPods and Beats")
        }
        if (0x12 in types) {
            return when (TrackerMath.appleFindMyType(findMy)) {
                BluetoothTracker.TrackerType.AIRTAG -> id("AirTag", "Tracker tag", "Apple's Find My signal marks it as an AirTag away from its owner")
                BluetoothTracker.TrackerType.FIND_MY_TAG -> id("Find My tag", "Tracker tag", "Apple's Find My signal marks it as a Find My accessory away from its owner", null)
                BluetoothTracker.TrackerType.AIRPODS -> id("AirPods", "Headphones or earbuds", "Apple's Find My signal marks it as AirPods away from their owner")
                BluetoothTracker.TrackerType.APPLE_DEVICE -> id("iPhone, iPad, Mac or Apple Watch", "Apple device away from its owner", "Apple's Find My signal, sent when its owner's iPhone isn't near")
                else -> id("AirTag, AirPods or Apple device", "Apple device with its owner nearby", "Apple's short Find My signal, sent while its owner is close")
            }
        }
        if (0x0B in types) return id("Apple Watch", "Watch", "Only an Apple Watch sends this Apple signal")
        if (0x09 in types) return id("Apple TV, HomePod or Mac", "AirPlay receiver", "It announces that it can receive AirPlay")
        if (0x0E in types) return id("iPhone or cellular iPad", "Phone or tablet", "It offers Personal Hotspot, which only iPhones and cellular iPads do")
        if (0x02 in types) return id("Beacon", "Beacon (iBeacon)", "It uses Apple's iBeacon format, common in stores and venues", null)
        if (types.any { it in setOf(0x05, 0x0A, 0x0C, 0x0D, 0x0F, 0x10) }) return id("iPhone, iPad, Mac or Apple Watch", "Apple phone, tablet, computer or watch",
            "It sends Apple's Nearby, Handoff or AirDrop signal, which only these Apple devices send. Apple doesn't say which model.")
        return null
    }

    // ── Microsoft (company 0x0006) ───────────────────────────────────────────
    private val CDP_TYPES = mapOf(
        1 to "Xbox One", 6 to "iPhone (with Microsoft apps)", 7 to "iPad (with Microsoft apps)", 8 to "Android phone or tablet (with Microsoft apps)",
        9 to "Windows desktop PC", 11 to "Windows phone", 12 to "Linux computer", 13 to "Windows IoT device", 14 to "Surface Hub",
        15 to "Windows laptop", 16 to "Windows tablet",
    )

    private fun microsoft(d: ByteArray, name: String?): Identity? {
        if (d.isEmpty()) return null
        return when (d[0].toInt() and 0xFF) {
            0x01 -> if (d.size < 2) null else (d[1].toInt() and 0x1F).let { t ->
                val kind = CDP_TYPES[t] ?: "Windows device"
                Identity(name ?: kind, kind, if (t == 1 || t == 14) "Microsoft" else null, "Windows' nearby-sharing signal names it: $kind", R_EXACT)
            }
            0x03 -> Identity(name ?: "Accessory ready to pair", "Accessory in pairing mode (Windows Swift Pair)", brandIn(name),
                "It is announcing itself for quick pairing with Windows", R_EXACT)
            else -> null
        }
    }

    // ── Google Eddystone beacons (service FEAA) ──────────────────────────────
    private val URL_SCHEMES = listOf("http://www.", "https://www.", "http://", "https://")
    private val URL_CODES = listOf(".com/", ".org/", ".edu/", ".net/", ".info/", ".biz/", ".gov/", ".com", ".org", ".edu", ".net", ".info", ".biz", ".gov")

    private fun eddystone(d: ByteArray): Identity? {
        if (d.isEmpty()) return null
        return when (d[0].toInt() and 0xFF) {
            0x00 -> Identity("Beacon", "Beacon (Eddystone)", null, "It sends Google's Eddystone beacon frames, used by stores and venues", R_EXACT)
            0x10 -> {
                val url = if (d.size >= 3 && (d[2].toInt() and 0xFF) < URL_SCHEMES.size) buildString {
                    append(URL_SCHEMES[d[2].toInt() and 0xFF])
                    for (k in 3 until d.size) { val b = d[k].toInt() and 0xFF; if (b < URL_CODES.size) append(URL_CODES[b]) else if (b in 0x21..0x7E) append(b.toChar()) }
                } else null
                Identity("Beacon", "Beacon broadcasting a web link", null, "It broadcasts a web link" + (url?.let { ": $it" } ?: ""), R_EXACT)
            }
            0x20 -> Identity("Beacon", "Beacon (Eddystone)", null, "It sends Google's Eddystone beacon status frames", R_EXACT)
            0x40, 0x41 -> Identity("Google Find My device", "Tracker tag or Android device", null, "It sends Google's Find My Device network signal", R_EXACT)
            else -> null
        }
    }

    // ── Announced type (GAP appearance) ──────────────────────────────────────
    private val CATEGORY_KINDS = mapOf(
        1 to "Phone", 2 to "Computer", 3 to "Watch", 6 to "Remote control", 7 to "Smart glasses", 8 to "Tracker tag", 9 to "Key finder",
        10 to "Media player", 13 to "Heart rate monitor", 14 to "Blood pressure monitor", 15 to "Keyboard, mouse or controller",
        16 to "Glucose meter", 17 to "Running sensor", 18 to "Bike sensor", 21 to "Sensor", 22 to "Light", 31 to "Light",
        33 to "Speaker", 34 to "Microphone or audio source", 35 to "Vehicle", 36 to "Home appliance", 37 to "Headphones or earbuds",
        39 to "TV box or audio equipment", 40 to "TV or monitor", 41 to "Hearing aid", 42 to "Game console",
        49 to "Pulse oximeter", 50 to "Smart scale", 52 to "Continuous glucose monitor", 53 to "Insulin pump",
    )

    private fun appearanceKind(a: Int, d: Db?): String? {
        val cat = a shr 6
        val sub = a and 0x3F
        val subName = if (sub != 0) d?.appearance?.get(a) else null
        return when {
            subName != null && cat == 37 -> if (subName == "Earbud") "Earbuds" else subName
            subName != null -> subName
            else -> CATEGORY_KINDS[cat] ?: d?.appearance?.get(cat shl 6)?.takeIf { it != "Unknown" }
        }
    }

    // ── Services only one kind of device offers ──────────────────────────────
    private val SERVICE_KINDS: List<Triple<Int, String, String?>> = listOf(
        Triple(0x180D, "Heart rate monitor", null), Triple(0x1812, "Keyboard, mouse, controller or remote", null),
        Triple(0x1816, "Bike sensor", null), Triple(0x1818, "Bike power meter", null), Triple(0x1814, "Running sensor", null),
        Triple(0x1826, "Treadmill, exercise bike or rower", null), Triple(0x1809, "Thermometer", null),
        Triple(0x1810, "Blood pressure monitor", null), Triple(0x1808, "Glucose meter", null), Triple(0x181F, "Continuous glucose monitor", null),
        Triple(0x183A, "Insulin pump", null), Triple(0x1822, "Pulse oximeter", null), Triple(0x181D, "Smart scale", null),
        Triple(0x181B, "Smart scale", null), Triple(0x1854, "Hearing aid", null), Triple(0x1860, "Tire pressure sensor", null),
        Triple(0x181A, "Temperature or humidity sensor", null), Triple(0x1819, "GPS or navigation device", null),
        Triple(0x1857, "Electronic shelf label", null),
        Triple(0x184E, "LE Audio earbuds, headphones or speaker", null), Triple(0x1850, "LE Audio earbuds, headphones or speaker", null),
        Triple(0x1853, "LE Audio earbuds, headphones or speaker", null), Triple(0x1858, "Gaming headset", null),
        Triple(0x1827, "Smart-home mesh device (light, plug or switch)", null), Triple(0x1828, "Smart-home mesh device (light, plug or switch)", null),
        Triple(0xFE0F, "Philips Hue light", "Philips Hue"), Triple(0xFE95, "Xiaomi smart-home device", "Xiaomi"),
        Triple(0xFE07, "Sonos speaker", "Sonos"), Triple(0xFEBE, "Bose headphones or speaker", "Bose"),
        Triple(0xFEE0, "Amazfit or Mi Band fitness band", "Amazfit (Huami)"),
        Triple(0xFEED, "Tile tracker", "Tile"), Triple(0xFEEC, "Tile tracker", "Tile"), Triple(0xFE33, "Chipolo tracker", "Chipolo"),
        Triple(0xFD5A, "Samsung SmartTag (or Galaxy device)", "Samsung"), Triple(0xFD44, "Find My accessory", null),
        Triple(0xFE59, "Device in firmware-update mode", null),
    )

    private fun serviceKind(services: Set<Int>): Triple<Int?, String, String?>? {
        SERVICE_KINDS.firstOrNull { it.first in services }?.let { return it }
        // A cheap "key finder" tag offers Immediate Alert and Link Loss together.
        if (0x1802 in services && 0x1803 in services) return Triple(null, "Key finder tag (no tracking network)", null)
        return null
    }

    // ── Names ────────────────────────────────────────────────────────────────
    private fun rx(p: String) = Regex(p, RegexOption.IGNORE_CASE)
    private val NAME_KINDS: List<Pair<Regex, String>> = listOf(
        rx("\\b(airpods|powerbeats|beats (flex|fit|studio buds|solo buds))\\b|\\bgalaxy buds|\\bbuds\\d*\\b|\\bearbuds?\\b|\\bfreebuds\\b|\\bpixel buds\\b|\\bnothing ear\\b|\\bwf-\\w+") to "Earbuds",
        rx("\\b(headphones?|headset|quietcomfort|qc ?\\d{2}|momentum|wh-\\w+|beats (solo|studio)\\w*)\\b") to "Headphones",
        rx("\\[tv\\]|\\bbravia\\b|\\b(fire|android|google|apple|smart) ?tv\\b|\\btv\\b") to "TV or TV box",
        rx("\\b(roku|chromecast|shield)\\b") to "TV streaming device",
        rx("\\bjbl (flip|charge|go|clip|xtreme|boombox|pulse|partybox)|\\b(ue ?boom|megaboom|wonderboom|soundlink|speaker|soundbar|homepod|echo( dot| show| pop)?)\\b") to "Speaker",
        rx("\\b(jbl|bose|sony|jabra|skullcandy|soundcore|sennheiser|tozo|raycon|jlab|marshall|bang ?& ?olufsen|b&o|audio-technica)\\b") to "Headphones, earbuds or speaker",
        rx("\\b(apple watch|galaxy watch|pixel watch|smart ?watch|watch ?\\d*)\\b") to "Smartwatch",
        rx("\\b(fitbit|versa|inspire|charge \\d|mi ?band|smart ?band|amazfit|forerunner|fenix|venu|vivo(active|smart|move|fit)|polar|whoop|oura|galaxy fit|band \\d)\\b") to "Fitness band or watch",
        rx("\\b(keyboard|mouse|mx (master|keys|anywhere)|k380|trackpad|magic (mouse|keyboard|trackpad)|stylus|s ?pen|pencil)\\b") to "Keyboard, mouse or pen",
        rx("\\b(controller|gamepad|dualsense|dualshock|joy-?con|xbox|playstation|ps[45]|nintendo|switch pro)\\b") to "Game controller or console",
        rx("\\bremote\\b") to "Remote control",
        rx("\\biphone\\b") to "iPhone", rx("\\bipad\\b") to "iPad", rx("\\b(macbook|imac|mac ?mini|mac ?studio)\\b") to "Mac",
        rx("\\b(galaxy ?(s|a|z|note|tab)\\s?\\w*|pixel \\d\\w*|oneplus|moto \\w+|redmi|poco|iphone)\\b") to "Phone or tablet",
        rx("^(desktop|laptop)-[a-z0-9]+$") to "Windows computer",
        rx("\\b(laptop|desktop|thinkpad|surface|chromebook|macbook)\\b") to "Computer",
        rx("\\b(tile|chipolo|itag|smarttag|airtag)\\b") to "Tracker tag",
        rx("\\b(tesla|uconnect|toyota|honda|ford|chevrolet|chevy|hyundai|kia|bmw|audi|mercedes|mb bluetooth|volkswagen|nissan|subaru|lexus|mazda|jeep|volvo|acura|cadillac|car ?kit|carplay)\\b") to "Car",
        rx("\\b(oral-?b|sonicare|toothbrush)\\b") to "Electric toothbrush",
        rx("\\b(omron|blood pressure)\\b") to "Blood pressure monitor",
        rx("\\b(dexcom|libre|freestyle|glucose|cgm)\\b") to "Glucose monitor",
        rx("\\b(hearing aid|phonak|oticon|resound|signia|widex|starkey)\\b") to "Hearing aid",
        rx("\\bscale\\b") to "Smart scale", rx("\\bthermometer\\b") to "Thermometer",
        rx("\\b(hue|nanoleaf|govee|ihoment|lifx|bulb|lamp|light ?strip)\\b") to "Smart light",
        rx("\\b(switchbot|smart ?plug)\\b") to "Smart plug or switch",
        rx("\\b(august|yale|schlage|kwikset|lockly|ultraloq|smart ?lock)\\b") to "Smart lock",
        rx("\\b(nest|ecobee|thermostat)\\b") to "Thermostat",
        rx("\\b(doorbell|camera|wyze|blink|arlo|eufy)\\b") to "Camera or doorbell",
        rx("\\b(printer|officejet|deskjet|laserjet|envy|epson|canon|brother)\\b") to "Printer",
        rx("\\b(vacuum|roomba|roborock|deebot)\\b") to "Robot vacuum",
        rx("\\b(beacon|estimote|kontakt)\\b") to "Beacon",
    )

    private fun nameKind(name: String): String? = NAME_KINDS.firstOrNull { it.first.containsMatchIn(name) }?.second

    private val BRANDS: List<Pair<Regex, String>> = listOf(
        rx("\\b(airpods|iphone|ipad|macbook|imac|apple)\\b") to "Apple", rx("\\b(beats|powerbeats)\\b") to "Beats (Apple)",
        rx("\\b(samsung|galaxy)\\b|\\[tv\\] samsung") to "Samsung", rx("\\b(sony|bravia|playstation|dualsense|dualshock)\\b|\\bw[hf]-") to "Sony",
        rx("\\bjbl\\b") to "JBL", rx("\\bbose\\b") to "Bose", rx("\\b(google|pixel|chromecast|nest)\\b") to "Google", rx("\\bfitbit\\b") to "Fitbit (Google)",
        rx("\\b(garmin|forerunner|fenix|venu|vivo(active|smart|move|fit))\\b") to "Garmin", rx("\\b(amazfit|mi ?band)\\b") to "Amazfit / Xiaomi",
        rx("\\b(xiaomi|redmi|poco)\\b") to "Xiaomi", rx("\\b(huawei|freebuds)\\b") to "Huawei", rx("\\blg\\b") to "LG", rx("\\bjabra\\b") to "Jabra",
        rx("\\bsennheiser\\b|\\bmomentum\\b") to "Sennheiser", rx("\\bskullcandy\\b") to "Skullcandy", rx("\\b(anker|soundcore)\\b") to "Anker",
        rx("\\b(logitech|mx (master|keys|anywhere)|k380)\\b") to "Logitech", rx("\\b(microsoft|surface|xbox)\\b") to "Microsoft",
        rx("\\b(amazon|echo|fire ?tv|kindle)\\b") to "Amazon", rx("\\broku\\b") to "Roku", rx("\\btesla\\b") to "Tesla",
        rx("\\b(oneplus)\\b") to "OnePlus", rx("\\b(moto)\\b") to "Motorola", rx("\\b(nintendo|joy-?con)\\b") to "Nintendo",
        rx("\\b(oral-?b)\\b") to "Oral-B", rx("\\b(sonicare|philips)\\b") to "Philips", rx("\\btile\\b") to "Tile", rx("\\bchipolo\\b") to "Chipolo",
        rx("\\b(govee|ihoment)\\b") to "Govee", rx("\\bnanoleaf\\b") to "Nanoleaf", rx("\\bmarshall\\b") to "Marshall",
    )

    /** The brand a device's own name gives away ("JBL Flip 5" -> JBL), if any. */
    fun brandIn(name: String?): String? = name?.let { n -> BRANDS.firstOrNull { it.first.containsMatchIn(n) }?.second }

    private val MAKER_FIXES = mapOf(
        "Samsung Electronics Co. Ltd." to "Samsung", "Harman International Industries, Inc." to "Harman (JBL)",
        "Anhui Huami Information Technology Co., Ltd." to "Amazfit (Huami)", "HUAWEI Technologies Co., Ltd." to "Huawei",
        "Meta Platforms, Inc." to "Meta", "Amazon.com Services LLC" to "Amazon", "LG Electronics" to "LG",
        "Bluetooth SIG, Inc." to "Bluetooth SIG", "Qualcomm Technologies International, Ltd. (QTIL)" to "Qualcomm",
    )
    private val LEGAL = Regex("[,.]?\\s+(Inc\\.?|Incorporated|Corp\\.?|Corporation|Co\\.,? ?Ltd\\.?|Co\\.|Ltd\\.?|Limited|LLC|GmbH|AG|AB|ASA|A/S|B\\.V\\.|S\\.A\\.|SA|S\\.p\\.A\\.|Oy|Pty|PLC|plc|International|Industries)$")

    /** "Garmin International, Inc." -> "Garmin". */
    fun shortMaker(full: String): String {
        MAKER_FIXES[full]?.let { return it }
        var s = full.trim()
        repeat(4) { s = s.replace(LEGAL, "").trim().trimEnd(',') }
        return s.ifBlank { full }
    }
}
