package app.vigil.security.traffic

import android.content.Context
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.os.Process
import android.os.UserHandle
import app.vigil.security.vpnguard.Ipv4UdpPacket
import java.net.InetAddress
import java.net.InetSocketAddress

/** Only socket endpoints reach the lookup worker. Never retain packets, URLs or DNS payloads. */
internal data class VpnSocket(val protocol: Int, val local: InetSocketAddress, val remote: InetSocketAddress) {
    companion object {
        fun dns(packet: Ipv4UdpPacket) = VpnSocket(17,
            InetSocketAddress(InetAddresses.parseNumericAddress(packet.srcIp), packet.srcPort),
            InetSocketAddress(InetAddresses.parseNumericAddress(packet.destIp), packet.destPort))

        /** Sample only unfragmented TCP/UDP data with simple IPv4 or IPv6 headers. No content inspection. */
        fun outgoing(packet: ByteArray, length: Int): VpnSocket? {
            if (length !in 28..packet.size) return null
            fun u8(i: Int) = packet[i].toInt() and 255
            fun u16(i: Int) = 256 * u8(i) + u8(i + 1)
            val v4 = u8(0) == 0x45
            val start = if (v4) 20 else 40
            if (v4) {
                if (u16(2) != length || u16(6) and 0x3fff != 0) return null
            } else if (length < 48 || u8(0) shr 4 != 6 || u16(4) + 40 != length) return null
            val protocol = u8(if (v4) 9 else 6)
            val local = u16(start)
            val remote = u16(start + 2)
            if (local == 0 || remote == 0 || remote == 53) return null
            when (protocol) {
                6 -> {
                    if (length < start + 20) return null
                    val header = (u8(start + 12) shr 4) * 4
                    if (header < 20 || length <= start + header) return null
                }
                17 -> if (u16(start + 4) != length - start || length == start + 8) return null
                else -> return null
            }
            val size = if (v4) 4 else 16
            fun address(end: Int) = InetAddress.getByAddress(packet.copyOfRange(end - size, end))
            return VpnSocket(protocol, InetSocketAddress(address(start - size), local), InetSocketAddress(address(start), remote))
        }
    }

    /** A shared UID or system resolver does not identify an originating app. */
    fun owner(ctx: Context): String? = runCatching {
        val uid = ctx.getSystemService(ConnectivityManager::class.java).getConnectionOwnerUid(protocol, local, remote)
        if (uid < Process.FIRST_APPLICATION_UID || UserHandle.getUserHandleForUid(uid) != Process.myUserHandle()) return null
        if (uid == Process.myUid()) return null // tunnel transport can belong to ShieldLark
        ctx.packageManager.getPackagesForUid(uid)?.singleOrNull()?.takeIf { it.length <= 255 }
    }.getOrNull()
}

/** One packet can be background noise. Require repeated observations before showing context. */
internal class SampledApps {
    private val samples = ArrayDeque<Pair<Long, String>>()
    fun clear() = samples.clear()
    fun add(at: Long, pkg: String) {
        samples.addLast(at to pkg)
        while (samples.size > 24) samples.removeFirst()
    }
    fun frequent(flag: RateFlag): String? {
        if (!flag.upload) return null
        val counts = samples.filter { flag.at - it.first in 0L..flag.seconds * 1000L }
            .groupingBy { it.second }.eachCount()
        val top = counts.maxByOrNull { it.value } ?: return null
        return top.key.takeIf { top.value >= 3 && top.value * 2 > counts.values.sum() }
    }
}
