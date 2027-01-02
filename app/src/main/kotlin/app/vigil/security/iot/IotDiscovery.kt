package app.vigil.security.iot

import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import androidx.core.content.ContextCompat
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.Inet4Address
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap

/**
 * Passive IoT / smart-device discovery (task: "see when fridges and other electronics on
 * Wi-Fi/Bluetooth are out of date or use default credentials — including ones nearby that haven't
 * been added to the network yet"). PASSIVE ONLY, by explicit design decision: this never attempts
 * a login or sends any credential anywhere, on-network or off. Two tiers of result:
 *   - ON-NETWORK (DiscoveredDevice.onNetwork = true): devices already joined to the current Wi-Fi,
 *     found via SSDP/mDNS self-announcement (legitimate discovery protocols devices publish on
 *     purpose) plus a bounded TCP-connect sweep of the local /24 that only records whether a port
 *     is open and, for HTTP ports, the Server header a device chooses to send back — never
 *     anything past the local router, there is no way for a phone app to reach further than that.
 *   - NEARBY, NOT YET JOINED (onNetwork = false): devices visible over the air but not on any
 *     network — a BLE advertisement name, or a Wi-Fi SSID a device broadcasts for its own factory
 *     setup/pairing mode (e.g. "ESP_A1B2C3"). Reading these requires no connection of any kind.
 * Either way, the actual "is this a known issue" judgement happens server-side against a curated,
 * honest signatures list (see vigil/server/src/routes/iot.ts) rather than pretending this phone has
 * some omniscient vulnerability database.
 */
data class DiscoveredDevice(
    val id: String, // IP for on-network devices, BLE MAC or SSID for nearby-only ones
    val onNetwork: Boolean,
    val fingerprints: MutableList<Fingerprint> = mutableListOf(),
    var friendlyName: String? = null,
    /** What the device says about itself (no login): maker, model and firmware version, and where we read it. */
    var maker: String? = null,
    var model: String? = null,
    var firmware: String? = null,
    var firmwareFrom: String? = null,
)
data class Fingerprint(val matchType: String, val value: String)

object IotDiscovery {
    // Self-description collected during a scan (SSDP LOCATION URLs, mDNS TXT records), keyed by IP.
    private val ssdpLocations = ConcurrentHashMap<String, String>()
    private val mdnsAttrs = ConcurrentHashMap<String, Map<String, String>>()
    private val FW_TAGS = listOf("firmwareVersion", "softwareVersion", "fwVersion", "firmware", "swVersion", "versionNumber")
    private val FW_TXT = listOf("fw", "fv", "firmware", "fwversion", "srcvers", "vers", "sw", "version", "swvers")
    private val MODEL_TXT = listOf("md", "model", "ty", "product", "mdl")
    private val MAKER_TXT = listOf("manufacturer", "mfg", "usb_mfg", "vendor")

    private fun tag(xml: String, name: String) = Regex("<(?:\\w+:)?$name>\\s*([^<]{1,120}?)\\s*</", RegexOption.IGNORE_CASE).find(xml)?.groupValues?.get(1)?.trim()

    /** Reads the device's public UPnP description file (the same file any media app reads). No login, no other paths. */
    private fun upnpDescription(ip: String, location: String): Map<String, String>? = runCatching {
        val u = java.net.URL(location)
        if (u.host != ip || (u.protocol != "http" && u.protocol != "https")) return null // only the device that answered
        val c = (u.openConnection() as java.net.HttpURLConnection).apply { connectTimeout = 1500; readTimeout = 2000; instanceFollowRedirects = false }
        if (c.responseCode != 200) return null
        val xml = c.inputStream.use { inp -> String(inp.readNBytesCompat(64 * 1024)) }
        buildMap {
            tag(xml, "manufacturer")?.let { put("maker", it) }
            listOfNotNull(tag(xml, "modelName"), tag(xml, "modelNumber")).distinct().joinToString(" ").takeIf { it.isNotBlank() }?.let { put("model", it) }
            tag(xml, "friendlyName")?.let { put("name", it) }
            FW_TAGS.firstNotNullOfOrNull { tag(xml, it) }?.let { put("firmware", it) }
        }
    }.getOrNull()

    private fun java.io.InputStream.readNBytesCompat(max: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream(); val buf = ByteArray(8192); var total = 0
        while (total < max) { val n = read(buf, 0, minOf(buf.size, max - total)); if (n < 0) break; out.write(buf, 0, n); total += n }
        return out.toByteArray()
    }

    private val COMMON_PORTS = intArrayOf(80, 443, 8080, 23, 554, 1900)
    private val MDNS_SERVICE_TYPES = listOf(
        "_http._tcp.", "_googlecast._tcp.", "_airplay._tcp.", "_hap._tcp.", // HomeKit
        "_spotify-connect._tcp.", "_printer._tcp.", "_ipp._tcp.", "_sonos._tcp.", "_hue._tcp.",
    )

    /** Plain-language notes about what the LAST scan could not do (missing permission, not on Wi-Fi, radio off…).
     *  The UI shows these so "0 devices" is never mistaken for "nothing there". */
    @Volatile var lastScanNotes: List<String> = emptyList()
        private set

    suspend fun scan(ctx: Context, onProgress: (String) -> Unit = {}): List<DiscoveredDevice> = coroutineScope {
        val devices = ConcurrentHashMap<String, DiscoveredDevice>()
        ssdpLocations.clear(); mdnsAttrs.clear()
        val notes = java.util.Collections.synchronizedList(ArrayList<String>())
        fun record(id: String, onNetwork: Boolean, fp: Fingerprint, name: String? = null) {
            val d = devices.getOrPut(id) { DiscoveredDevice(id, onNetwork) }
            synchronized(d) { if (d.fingerprints.none { it == fp }) d.fingerprints += fp }
            if (name != null) d.friendlyName = name
        }

        val wifi = ctx.applicationContext.getSystemService(WifiManager::class.java)
        val multicastLock = runCatching { wifi?.createMulticastLock("vigil-iot-scan")?.apply { setReferenceCounted(true); acquire() } }.getOrNull()
        try {
            val subnet = localSubnetPrefix(ctx) // e.g. "192.168.1." or null if unavailable
            if (subnet == null) notes += "Not connected to a Wi-Fi/LAN network: devices on your network cannot be discovered. Connect to Wi-Fi and scan again."
            onProgress("Sending discovery broadcasts…")
            val ssdpJob = async(Dispatchers.IO) { runCatching { ssdpDiscover() }.getOrElse { notes += "SSDP discovery failed: ${it.message}"; emptyList() } }
            val mdnsJob = async(Dispatchers.IO) { runCatching { mdnsDiscover(ctx) }.getOrElse { notes += "mDNS discovery failed: ${it.message}"; emptyList() } }
            val nearbyWifiJob = async(Dispatchers.IO) { runCatching { nearbyWifiScan(ctx, notes) }.getOrElse { notes += "Nearby Wi-Fi scan failed: ${it.message}"; emptyList() } }
            val bleJob = async(Dispatchers.IO) { runCatching { bleScan(ctx, notes) }.getOrElse { notes += "Bluetooth scan failed: ${it.message}"; emptyList() } }
            for (r in ssdpJob.await()) record(r.first, true, Fingerprint("ssdp_server", r.second), r.third)
            for (r in mdnsJob.await()) record(r.first, true, Fingerprint("mdns_service", r.second), r.third)
            for (ssid in nearbyWifiJob.await()) record("ssid:$ssid", false, Fingerprint("wifi_ssid_setup", ssid))
            for (r in bleJob.await()) record("ble:${r.first}", false, Fingerprint("ble_name", r.second), r.second)

            // What each device says about itself: maker, model, firmware (from its UPnP description / mDNS TXT record).
            onProgress("Reading device details (maker, model, firmware)…")
            ssdpLocations.entries.take(25).map { (ip, loc) -> async(Dispatchers.IO) { ip to upnpDescription(ip, loc) } }.awaitAll().forEach { (ip, info) ->
                val d = devices[ip] ?: return@forEach
                if (info == null) return@forEach
                info["maker"]?.let { d.maker = it }; info["model"]?.let { d.model = it }
                info["firmware"]?.let { d.firmware = it; d.firmwareFrom = "the device's UPnP description" }
                if (d.friendlyName.isNullOrBlank() || d.friendlyName!!.startsWith("uuid:")) info["name"]?.let { d.friendlyName = it }
                listOfNotNull(d.maker, d.model).joinToString(" ").takeIf { it.isNotBlank() }?.let { record(ip, true, Fingerprint("upnp_model", it)) }
            }
            mdnsAttrs.forEach { (ip, a) ->
                val d = devices[ip] ?: return@forEach
                if (d.maker == null) MAKER_TXT.firstNotNullOfOrNull { a[it] }?.let { d.maker = it }
                if (d.model == null) MODEL_TXT.firstNotNullOfOrNull { a[it] }?.let { d.model = it }
                if (d.firmware == null) FW_TXT.firstNotNullOfOrNull { k -> a[k]?.takeIf { v -> v.any { it.isDigit() } } }?.let { d.firmware = it; d.firmwareFrom = "the device's network announcement (mDNS)" }
            }

            if (subnet != null) {
                onProgress("Scanning ${subnet}1-254 for open ports…")
                val semaphore = Semaphore(32)
                (1..254).map { host ->
                    async(Dispatchers.IO) {
                        semaphore.withPermit {
                            val ip = "$subnet$host"
                            for (port in COMMON_PORTS) {
                                val banner = tryConnect(ip, port) ?: continue
                                record(ip, true, Fingerprint("port_open", port.toString()))
                                // The device's own home page (what a browser shows before any login): Server header,
                                // page title and login-box name often name the brand and model even when it shares nothing else.
                                banner.split('\u0001').forEachIndexed { i, v ->
                                    if (v.isNotBlank()) record(ip, true, Fingerprint(listOf("http_server", "http_title", "http_realm")[i], v.take(120)))
                                }
                            }
                        }
                    }
                }.awaitAll()
            }
        } finally {
            runCatching { multicastLock?.release() }
        }
        lastScanNotes = notes.toList()
        devices.values.filter { it.fingerprints.isNotEmpty() }.sortedWith(compareByDescending<DiscoveredDevice> { it.onNetwork }.thenBy { it.id })
    }

    /** Sends one SSDP M-SEARCH and collects unicast replies for ~3s. No multicast group join needed
     *  to send; replies come back unicast to this socket. */
    private fun ssdpDiscover(): List<Triple<String, String, String?>> {
        val out = mutableListOf<Triple<String, String, String?>>()
        val socket = DatagramSocket().apply { soTimeout = 1000 }
        socket.use { s ->
            val msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n"
            val bytes = msg.toByteArray()
            s.send(DatagramPacket(bytes, bytes.size, InetSocketAddress("239.255.255.250", 1900)))
            val deadline = System.currentTimeMillis() + 3000
            val buf = ByteArray(2048)
            while (System.currentTimeMillis() < deadline) {
                try {
                    val packet = DatagramPacket(buf, buf.size)
                    s.receive(packet)
                    val text = String(packet.data, 0, packet.length)
                    val server = Regex("(?im)^SERVER:\\s*(.+)$").find(text)?.groupValues?.get(1)?.trim()
                    val friendly = Regex("(?im)^USN:\\s*(.+)$").find(text)?.groupValues?.get(1)?.trim()
                    val addr = packet.address?.hostAddress
                    Regex("(?im)^LOCATION:\\s*(\\S+)").find(text)?.groupValues?.get(1)?.trim()?.let { loc -> if (addr != null) ssdpLocations.putIfAbsent(addr, loc) }
                    if (server != null && addr != null) out += Triple(addr, server, friendly)
                } catch (e: SocketTimeoutException) { /* keep listening until the deadline: replies are spread over MX seconds */ }
            }
        }
        return out
    }

    /** NsdManager mDNS browse across a curated list of common IoT service types. Phase 1 browses all types in
     *  parallel for a fixed window and collects what is found; phase 2 resolves the finds ONE AT A TIME, because
     *  NsdManager.resolveService fails with FAILURE_ALREADY_ACTIVE when resolves overlap (pre-Android 14). */
    private suspend fun mdnsDiscover(ctx: Context): List<Triple<String, String, String?>> = coroutineScope {
        val nsd = ctx.applicationContext.getSystemService(NsdManager::class.java) ?: return@coroutineScope emptyList()
        val found = java.util.concurrent.ConcurrentLinkedQueue<Pair<String, NsdServiceInfo>>()
        MDNS_SERVICE_TYPES.map { serviceType ->
            async {
                val listener = object : NsdManager.DiscoveryListener {
                    override fun onDiscoveryStarted(regType: String?) {}
                    override fun onServiceFound(info: NsdServiceInfo) { found += serviceType.trimEnd('.') to info }
                    override fun onServiceLost(info: NsdServiceInfo?) {}
                    override fun onDiscoveryStopped(serviceType: String?) {}
                    override fun onStartDiscoveryFailed(serviceType: String?, errorCode: Int) {}
                    override fun onStopDiscoveryFailed(serviceType: String?, errorCode: Int) {}
                }
                val started = runCatching { nsd.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, listener) }.isSuccess
                if (started) {
                    delay(3000)
                    runCatching { nsd.stopServiceDiscovery(listener) }
                }
            }
        }.awaitAll()

        val results = ArrayList<Triple<String, String, String?>>()
        for ((type, info) in found.toList().distinctBy { it.second.serviceName + it.first }.take(40)) {
            val resolved = withTimeoutOrNull(2000) {
                kotlinx.coroutines.suspendCancellableCoroutine<NsdServiceInfo?> { cont ->
                    val ok = runCatching {
                        nsd.resolveService(info, object : NsdManager.ResolveListener {
                            override fun onResolveFailed(i: NsdServiceInfo?, errorCode: Int) { if (cont.isActive) cont.resumeWith(Result.success(null)) }
                            override fun onServiceResolved(r: NsdServiceInfo) { if (cont.isActive) cont.resumeWith(Result.success(r)) }
                        })
                    }.isSuccess
                    if (!ok && cont.isActive) cont.resumeWith(Result.success(null))
                }
            } ?: continue
            val ip = resolved.host?.hostAddress ?: continue
            runCatching {
                val attrs = resolved.attributes.mapNotNull { (k, v) -> v?.let { k.lowercase() to String(it).take(80) } }.toMap()
                if (attrs.isNotEmpty()) mdnsAttrs.merge(ip, attrs) { a, b -> a + b }
            }
            results += Triple(ip, type, resolved.serviceName)
        }
        results
    }

    /** Nearby Wi-Fi networks — including devices still in their own factory setup/pairing mode,
     *  broadcasting an open access point (e.g. "ESP_A1B2C3", "Govee_H6..._Setup") that nobody has
     *  joined to anything yet. This reads visible SSIDs only; it never attempts to join any of them.
     *  NOTE on data flow: the self-reported SSID names collected here (not personal data — SSIDs
     *  are broadcast in cleartext over the air to begin with) are sent to the server's /iot/check
     *  for matching against the public signatures list, same as every other fingerprint type. */
    private suspend fun nearbyWifiScan(ctx: Context, notes: MutableList<String>): List<String> {
        val wifi = ctx.applicationContext.getSystemService(WifiManager::class.java) ?: return emptyList()
        if (!wifi.isWifiEnabled) { notes += "Wi-Fi is off: nearby setup networks were not scanned."; return emptyList() }
        val hasFine = ContextCompat.checkSelfPermission(ctx, android.Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        val hasNearby = android.os.Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(ctx, android.Manifest.permission.NEARBY_WIFI_DEVICES) == PackageManager.PERMISSION_GRANTED
        if (!hasFine && !hasNearby) { notes += "Nearby Wi-Fi scan skipped: location / nearby-devices permission not granted."; return emptyList() }
        val lm = ctx.applicationContext.getSystemService(android.location.LocationManager::class.java)
        if (lm != null && android.os.Build.VERSION.SDK_INT >= 28 && !lm.isLocationEnabled && android.os.Build.VERSION.SDK_INT < 33) {
            notes += "Android needs the Location switch ON to return Wi-Fi scan results; nearby Wi-Fi results may be empty."
        }

        val resultsReady = CompletableDeferred<Unit>()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context?, intent: Intent?) { resultsReady.complete(Unit) }
        }
        ContextCompat.registerReceiver(ctx.applicationContext, receiver, IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION), ContextCompat.RECEIVER_NOT_EXPORTED)
        try {
            @Suppress("DEPRECATION") val started = runCatching { wifi.startScan() }.getOrDefault(false)
            // Throttled scans (Android 9+: 4 per 2 min foreground) never fire the broadcast — fall back to
            // whatever's already cached rather than hanging until the overall scan times out.
            if (started) withTimeoutOrNull(5000) { resultsReady.await() }
            else notes += "Android throttled the Wi-Fi scan; showing the most recent cached results."
        } finally {
            runCatching { ctx.applicationContext.unregisterReceiver(receiver) }
        }
        val own = @Suppress("DEPRECATION") runCatching { wifi.connectionInfo?.ssid?.trim('"') }.getOrNull()
        val nowUs = android.os.SystemClock.elapsedRealtime() * 1000
        return runCatching { wifi.scanResults }.getOrDefault(emptyList())
            .filter { nowUs - it.timestamp < 90_000_000L }   // only networks heard here, now (not cached from elsewhere)
            .mapNotNull { it.SSID?.takeIf { s -> s.isNotBlank() && s != own } }
            .distinct()
    }

    /** BLE advertisement scan: device NAMES only, read straight out of the advertisement payload
     *  (never a GATT connection, never BLUETOOTH_CONNECT) — this never pairs or connects to anything. */
    private suspend fun bleScan(ctx: Context, notes: MutableList<String>): List<Pair<String, String>> {
        val hasScanPerm = if (android.os.Build.VERSION.SDK_INT >= 31)
            ContextCompat.checkSelfPermission(ctx, android.Manifest.permission.BLUETOOTH_SCAN) == PackageManager.PERMISSION_GRANTED
        else ContextCompat.checkSelfPermission(ctx, android.Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        if (!hasScanPerm) { notes += "Bluetooth scan skipped: permission not granted."; return emptyList() }
        val adapter = ctx.applicationContext.getSystemService(BluetoothManager::class.java)?.adapter
        if (adapter == null) { notes += "This device has no Bluetooth."; return emptyList() }
        if (!adapter.isEnabled) { notes += "Bluetooth is off: nearby BLE devices were not scanned."; return emptyList() }
        val scanner = adapter.bluetoothLeScanner ?: run { notes += "Bluetooth LE scanner unavailable."; return emptyList() }

        val found = ConcurrentHashMap<String, String>() // mac -> name
        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                val name = result.scanRecord?.deviceName ?: return
                found[result.device.address] = name
            }
            override fun onScanFailed(errorCode: Int) { notes += "Bluetooth scan failed (error $errorCode)." }
        }
        return try {
            val ok = runCatching { scanner.startScan(callback) }.isSuccess
            if (ok) delay(5000)
            found.map { (mac, name) -> mac to name }
        } finally {
            runCatching { scanner.stopScan(callback) }
        }
    }

    private fun tryConnect(ip: String, port: Int): String? {
        return try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(ip, port), 200)
                if (port == 80 || port == 8080) {
                    // Same request a browser makes to open the page. No credentials are ever sent.
                    sock.soTimeout = 800
                    sock.getOutputStream().write("GET / HTTP/1.0\r\nHost: $ip\r\nUser-Agent: ShieldLark-Scan\r\n\r\n".toByteArray())
                    val reader = InputStreamReader(sock.getInputStream())
                    val sb = StringBuilder(); val buf = CharArray(2048)
                    while (sb.length < 8192) { val n = runCatching { reader.read(buf) }.getOrDefault(-1); if (n <= 0) break; sb.append(buf, 0, n) }
                    val text = sb.toString()
                    val server = Regex("(?im)^Server:\\s*(.+)$").find(text)?.groupValues?.get(1)?.trim() ?: ""
                    val title = Regex("(?is)<title[^>]*>\\s*(.*?)\\s*</title>").find(text)?.groupValues?.get(1)?.replace(Regex("\\s+"), " ")?.trim() ?: ""
                    val realm = Regex("(?im)^WWW-Authenticate:.*?realm=\"([^\"]+)\"").find(text)?.groupValues?.get(1)?.trim() ?: ""
                    listOf(server, title, realm).joinToString("\u0001")
                } else ""
            }
        } catch (e: Exception) { null }
    }

    /** Own IPv4 /24 prefix on the active Wi-Fi/Ethernet network, e.g. "192.168.1." — bounds the TCP sweep to the
     *  current LAN only. Uses the network's LinkProperties (WifiInfo.ipAddress is deprecated and unreliable on
     *  Android 12+). Returns null if not on Wi-Fi/Ethernet (cellular/VPN-only/offline). */
    private fun localSubnetPrefix(ctx: Context): String? {
        val cm = ctx.applicationContext.getSystemService(ConnectivityManager::class.java) ?: return null
        val net = cm.activeNetwork ?: return null
        val caps = cm.getNetworkCapabilities(net) ?: return null
        if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && !caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return null
        val addr = cm.getLinkProperties(net)?.linkAddresses?.map { it.address }?.firstOrNull { it is Inet4Address && !it.isLoopbackAddress } as? Inet4Address ?: return null
        val b = addr.address
        if (b.size != 4) return null
        return "${b[0].toInt() and 0xFF}.${b[1].toInt() and 0xFF}.${b[2].toInt() and 0xFF}."
    }
}
