package app.vigil.security.radar

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Reads drone Remote ID: the "digital license plate" a drone must broadcast while it flies (ASTM F3411, required by the
 * FAA in the US and by the EU and UK). The broadcast is public by design and anyone in range may read it.
 * This file only decodes the bytes; it never transmits anything.
 *
 * Each message is 25 bytes: one header byte (message type in the high half, protocol version in the low half) and 24
 * bytes of content. Bluetooth 4 carries one message per advertisement; Bluetooth 5 and Wi-Fi carry a "pack" of several.
 */
object RemoteId {
    const val MESSAGE_SIZE = 25
    /** The Bluetooth service number and the application code that mark an advertisement as Remote ID. */
    const val SERVICE_UUID_16 = 0xFFFA
    const val APP_CODE = 0x0D
    /** Wi-Fi beacons carry it in a vendor element with this owner code (ASD-STAN / ASTM) and the same application code. */
    private val WIFI_OUI = byteArrayOf(0xFA.toByte(), 0x0B, 0xBC.toByte())

    sealed interface Msg
    /** The drone's own ID: a serial number (idType 1), a registration (2), or a session ID (3, 4). */
    data class BasicId(val id: String, val idType: Int, val uaType: Int) : Msg
    data class Location(
        val lat: Double, val lon: Double,
        /** Height above the WGS-84 ellipsoid, in meters. */
        val altM: Double?,
        /** Height above the takeoff point (or the ground, see the drone's own setting), in meters. */
        val heightM: Double?,
        val speedMs: Double?, val heading: Int?,
        /** 0 undeclared, 1 on the ground, 2 airborne, 3 emergency, 4 Remote ID system failure. */
        val status: Int,
    ) : Msg
    /** Where the person flying it is standing (or where it took off, depending on the drone). */
    data class Pilot(val lat: Double, val lon: Double, val altM: Double?) : Msg
    data class OperatorId(val id: String) : Msg

    /** Bluetooth: the service data of service 0xFFFA. [0] application code, [1] counter, then one message or a pack. */
    fun parseServiceData(data: ByteArray?): List<Msg> {
        if (data == null || data.size < 2 + MESSAGE_SIZE || (data[0].toInt() and 0xFF) != APP_CODE) return emptyList()
        return parseMessages(data, 2)
    }

    /** Wi-Fi beacon: the body of a vendor element. [0..2] owner code, [3] application code, [4] counter, then a pack. */
    fun parseVendorElement(body: ByteArray?): List<Msg> {
        if (body == null || body.size < 5 + MESSAGE_SIZE) return emptyList()
        if (body[0] != WIFI_OUI[0] || body[1] != WIFI_OUI[1] || body[2] != WIFI_OUI[2] || (body[3].toInt() and 0xFF) != APP_CODE) return emptyList()
        return parseMessages(body, 5)
    }

    /** One message, or a pack ([0] header 0xF_, [1] size of each message, [2] how many, then the messages). */
    fun parseMessages(b: ByteArray, offset: Int): List<Msg> {
        if (b.size - offset < 3) return emptyList()
        val type = (b[offset].toInt() and 0xF0) ushr 4
        if (type != 0xF) return listOfNotNull(parseOne(b, offset))
        val size = b[offset + 1].toInt() and 0xFF; val count = b[offset + 2].toInt() and 0xFF
        if (size != MESSAGE_SIZE || count == 0 || count > 9 || b.size - offset - 3 < count * MESSAGE_SIZE) return emptyList()
        return (0 until count).mapNotNull { i -> parseOne(b, offset + 3 + i * MESSAGE_SIZE) }
    }

    private fun parseOne(b: ByteArray, o: Int): Msg? {
        if (o < 0 || b.size - o < MESSAGE_SIZE) return null
        val bb = ByteBuffer.wrap(b, o, MESSAGE_SIZE).order(ByteOrder.LITTLE_ENDIAN)
        fun u8(i: Int) = b[o + i].toInt() and 0xFF
        fun u16(i: Int) = bb.getShort(o + i).toInt() and 0xFFFF
        fun coord(i: Int) = bb.getInt(o + i) / 1e7
        fun alt(i: Int) = u16(i).takeIf { it != 0 }?.let { it * 0.5 - 1000.0 }
        fun text(from: Int, len: Int) = String(b, o + from, len, Charsets.US_ASCII).trim { it <= ' ' || it.code > 126 }
        fun place(lat: Double, lon: Double) = !(lat == 0.0 && lon == 0.0) && lat in -90.0..90.0 && lon in -180.0..180.0
        return when ((u8(0) and 0xF0) ushr 4) {
            0 -> text(2, 20).takeIf { it.isNotEmpty() }?.let { BasicId(it, (u8(1) and 0xF0) ushr 4, u8(1) and 0x0F) }
            1 -> {
                val lat = coord(5); val lon = coord(9)
                if (!place(lat, lon)) return null
                val flags = u8(1)
                val speed = u8(3).takeIf { it != 255 }?.let { if (flags and 0x01 == 0) it * 0.25 else it * 0.75 + 63.75 }
                val heading = u8(2).takeIf { it <= 180 }?.let { (it + if (flags and 0x02 != 0) 180 else 0) % 360 }
                Location(lat, lon, alt(15), alt(17), speed, heading, (flags and 0xF0) ushr 4)
            }
            4 -> { val lat = coord(2); val lon = coord(6); if (place(lat, lon)) Pilot(lat, lon, alt(18)) else null }
            5 -> text(2, 20).takeIf { it.isNotEmpty() }?.let { OperatorId(it) }
            else -> null   // authentication and free-text messages: nothing Vigil shows
        }
    }

    fun uaTypeName(t: Int) = when (t) {
        1 -> "Airplane"; 2 -> "Helicopter or multirotor"; 3 -> "Gyroplane"; 4 -> "VTOL aircraft"; 5 -> "Ornithopter"; 6 -> "Glider"
        7 -> "Kite"; 8 -> "Free balloon"; 9 -> "Tethered balloon"; 10 -> "Airship"; 11 -> "Parachute"; 12 -> "Rocket"
        13 -> "Tethered aircraft"; 14 -> "Ground obstacle"; else -> "Drone"
    }
    fun statusName(s: Int) = when (s) { 1 -> "On the ground"; 2 -> "In the air"; 3 -> "Emergency"; 4 -> "Remote ID fault"; else -> "" }
}

/** The decisions Drone Watch makes, kept free of Android so they can be tested. */
object DroneRules {
    /** A drone counts as "near you" inside this many meters, measured on the ground. */
    const val NEAR_M = 200.0
    const val HOVER_MINUTES = 10
    const val REPEAT_DAYS = 3
    const val WINDOW_DAYS = 14

    /** Meters between two points on the ground. */
    fun distanceM(lat1: Double, lon1: Double, lat2: Double, lon2: Double): Double {
        val r = 6_371_000.0
        val dLat = Math.toRadians(lat2 - lat1); val dLon = Math.toRadians(lon2 - lon1)
        val a = Math.sin(dLat / 2).let { it * it } + Math.cos(Math.toRadians(lat1)) * Math.cos(Math.toRadians(lat2)) * Math.sin(dLon / 2).let { it * it }
        return 2 * r * Math.asin(Math.sqrt(a))
    }

    enum class Reason { HOVERING, KEEPS_COMING_BACK }

    /**
     * A drone passing by is normal and is never an alarm. Two things are worth telling someone:
     * it has stayed near them for [HOVER_MINUTES] minutes without a break, or the same drone has been near them on
     * [REPEAT_DAYS] different days inside [WINDOW_DAYS].
     * [nearSinceMs] = when the current unbroken stay near the person began (null when it is not near).
     * [daysNear] = the days (days since 1970) on which this drone was near them, today included.
     */
    fun reason(nearSinceMs: Long?, nowMs: Long, daysNear: Set<Long>): Reason? {
        val today = nowMs / 86_400_000L
        return when {
            daysNear.count { today - it in 0 until WINDOW_DAYS } >= REPEAT_DAYS -> Reason.KEEPS_COMING_BACK
            nearSinceMs != null && nowMs - nearSinceMs >= HOVER_MINUTES * 60_000L -> Reason.HOVERING
            else -> null
        }
    }
}
