package app.vigil.security.vpnguard

import app.vigil.security.i18n.tr
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.ui.MainActivity
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * Privacy VPN backed by a real WireGuard tunnel ([WireGuardTunnel]).
 *
 * Flow: parse the active server profile -> resolve endpoint -> open a protect()ed UDP socket ->
 * Noise IKpsk2 handshake (retried, cookie-aware) -> only then establish the TUN interface -> run
 * three threads: TUN->UDP (encrypt), UDP->TUN (decrypt), and a 1 s timer (keepalive, rekey,
 * stats, reconnect). If the network changes, the UDP socket is rebuilt and the handshake repeated.
 *
 * Kill switch: while the tunnel is down the TUN interface stays up with the full-tunnel routes, so
 * traffic is black-holed instead of leaking; with the kill switch off, a dead tunnel is torn down
 * (traffic resumes on the normal network) and the user is notified.
 *
 * DNS blocking: IPv4 DNS queries that pass through the TUN are checked against [DnsBlocker]; blocked
 * names are answered locally with NXDOMAIN.
 */
class VigilVpnService : VpnService() {

    companion object {
        /** The profile EnterpriseClient.getVigilVpn() saves: the only one that runs through Vigil's own VPN server. */
        private const val VIGIL_PROFILE = "ShieldLark VPN"
        private const val CHANNEL_ID = "vigil_vpn"
        private const val NOTIF_ID = app.vigil.security.core.NoticeIds.VPN
        private const val ACTION_DISCONNECT = "app.vigil.security.vpn.DISCONNECT"
        private const val DEFAULT_MTU = 1380          // fits WireGuard-over-IPv6 on a 1500 byte link and most PPPoE links
        private const val HANDSHAKE_ATTEMPTS = 4
        private const val FAIL_OPEN_AFTER_MS = 45_000L

        // Observable state
        val connectionState = MutableStateFlow(VpnState.DISCONNECTED)
        val connectedSince = MutableStateFlow(0L)
        val currentServerName = MutableStateFlow("")
        val currentServerLocation = MutableStateFlow("")
        val uploadSpeed = MutableStateFlow(0L)   // bytes/sec
        val downloadSpeed = MutableStateFlow(0L) // bytes/sec
        val totalBytesUp = MutableStateFlow(0L)
        val totalBytesDown = MutableStateFlow(0L)
        val totalPacketsUp = MutableStateFlow(0L)
        val totalPacketsDown = MutableStateFlow(0L)
        val dnsQueriesBlocked = MutableStateFlow(0)
        /** Last failure shown to the user ("" when none). Cleared when a new connection attempt starts. */
        val lastError = MutableStateFlow("")
        /** Epoch ms of the most recent completed WireGuard handshake (0 = none this session). */
        val lastHandshakeAt = MutableStateFlow(0L)
        /** Round-trip time of the last handshake in ms (-1 = unknown). */
        val handshakeRttMs = MutableStateFlow(-1)

        @Volatile private var instance: VigilVpnService? = null

        fun startVpn(ctx: Context) {
            val intent = Intent(ctx, VigilVpnService::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) ctx.startForegroundService(intent) else ctx.startService(intent)
        }

        fun stopVpn(ctx: Context) {
            val svc = instance
            if (svc != null) {
                svc.disconnect(null)
            } else {
                connectionState.value = VpnState.DISCONNECTED
                ctx.stopService(Intent(ctx, VigilVpnService::class.java))
            }
        }

        fun isRunning(): Boolean = instance != null && connectionState.value == VpnState.CONNECTED
    }

    // ---- session state ----
    private val active = AtomicBoolean(false)       // a session (connecting/connected/reconnecting) exists
    private val tunnelUp = AtomicBoolean(false)      // TUN established, packet threads should run
    private val cleaned = AtomicBoolean(true)
    @Volatile private var tunnel: WireGuardTunnel? = null
    @Volatile private var sock: DatagramSocket? = null
    @Volatile private var endpoint: InetSocketAddress? = null
    @Volatile private var vpnInterface: ParcelFileDescriptor? = null
    @Volatile private var tunOut: FileOutputStream? = null
    private val tunWriteLock = Any()
    @Volatile private var controlThread: Thread? = null

    @Volatile private var cookieSeen = false
    @Volatile private var networkChanged = false
    @Volatile private var lastNetwork: Network? = null
    private var connectivityCallback: ConnectivityManager.NetworkCallback? = null

    @Volatile private var connectionStartTime = 0L
    private var currentServerId = ""
    private var lastSpeedCheck = 0L
    private var lastBytesUp = 0L
    private var lastBytesDown = 0L

    override fun onCreate() {
        super.onCreate()
        instance = this
        createNotificationChannel()
        CrashReporter.guard("VigilVpnService.DnsBlocker") { DnsBlocker.init(this) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // startForegroundService() obliges us to call startForeground() quickly, whatever happens next.
        promoteToForeground(if (intent?.action == ACTION_DISCONNECT) "Disconnecting..." else "Connecting...")
        if (intent?.action == ACTION_DISCONNECT) {
            // From an older notice, made before a parent switched controls on: the screen asks for the PIN instead.
            if (active.get() && app.vigil.security.parental.ParentalLock.active()) { updateNotification("Ask a parent to disconnect. Tap to open ShieldLark"); return START_NOT_STICKY }
            disconnect(null)
            return START_NOT_STICKY
        }
        if (active.get()) return START_NOT_STICKY    // already connecting/connected
        connect()
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        // Another VPN app (or the user, via system settings) took over the VPN slot.
        disconnect("VPN permission was revoked by Android (another VPN may have taken over).")
    }

    override fun onDestroy() {
        disconnect(null)
        instance = null
        super.onDestroy()
    }

    // ======================================================================
    //  Connect
    // ======================================================================

    private fun connect() {
        if (!app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.VPN_GUARD)) {
            cleaned.set(false); disconnect("ShieldLark VPN is part of the Privacy plan and up."); return
        }
        val server = VpnConfigStore.getActiveServer()
        if (server == null) {
            val msg = "No VPN server configured. Import a WireGuard .conf first."
            EventLog.add(EventKind.SYSTEM, Severity.MEDIUM, "VPN: no server configured", "")
            cleaned.set(false)
            disconnect(msg)
            return
        }

        if (server.name == VIGIL_PROFILE && !app.vigil.security.core.ServiceFlags.vigilVpn.value) {
            cleaned.set(false); disconnect("ShieldLark VPN is turned off right now."); return
        }

        cleaned.set(false)
        active.set(true)
        tunnelUp.set(false)
        lastError.value = ""
        connectionState.value = VpnState.CONNECTING
        currentServerName.value = server.name
        currentServerLocation.value = server.location
        currentServerId = server.id
        connectionStartTime = 0L
        lastHandshakeAt.value = 0L
        handshakeRttMs.value = -1
        totalBytesUp.value = 0; totalBytesDown.value = 0; totalPacketsUp.value = 0; totalPacketsDown.value = 0
        uploadSpeed.value = 0; downloadSpeed.value = 0
        lastSpeedCheck = 0; lastBytesUp = 0; lastBytesDown = 0
        dnsQueriesBlocked.value = DnsBlocker.blockedToday.get()
        networkChanged = false
        lastNetwork = null

        controlThread = thread(name = "vigil-vpn-control") {
            try {
                val profile = if (server.name == VIGIL_PROFILE) refreshVigilProfile(server) ?: return@thread else server
                runSession(profile)
            } catch (e: InterruptedException) {
                // disconnect() requested
            } catch (t: Throwable) {
                CrashReporter.recordCaught("VigilVpnService.runSession", t)
                if (active.get()) disconnect("VPN error: ${t.message ?: t.javaClass.simpleName}")
            }
        }
    }

    @Volatile private var refreshedOnce = false

    private fun runSession(server: ServerProfile) {
        // 1. Keys
        val dec = java.util.Base64.getDecoder()
        val wg = try {
            WireGuardTunnel(
                localPrivateKey = dec.decode(server.privateKey.trim()),
                peerPublicKey = dec.decode(server.publicKey.trim()),
                presharedKey = server.presharedKey.trim().takeIf { it.isNotEmpty() }?.let { dec.decode(it) }
            )
        } catch (e: IllegalArgumentException) {
            disconnect("This server's keys are invalid (${e.message}). Re-import the .conf file.")
            return
        }
        tunnel = wg

        // 2. Endpoint + protected socket
        val ep = resolveEndpoint(server.endpoint)
        if (ep == null) {
            disconnect("Cannot resolve the server address \"${server.endpoint}\". Check your internet connection and the Endpoint in the config.")
            return
        }
        endpoint = ep
        if (!openSocket()) {
            disconnect("Could not create a protected network socket for the tunnel.")
            return
        }
        thread(name = "vigil-vpn-rx") { receiveLoop(wg) }

        // 3. Handshake (before the TUN exists, so a bad config never black-holes the phone)
        if (!handshakeWithRetries(wg, HANDSHAKE_ATTEMPTS)) {
            if (!active.get()) return
            // Vigil's own VPN: the server may have been rebuilt (new server key) or lost this phone's peer.
            // Ask the console for a fresh profile once and try again before giving up.
            if (server.name == "ShieldLark VPN" && !refreshedOnce) {
                refreshedOnce = true
                val fresh = runCatching { kotlinx.coroutines.runBlocking { app.vigil.security.enterprise.EnterpriseClient.getVigilVpn(this@VigilVpnService) } }.getOrNull()?.getOrNull()
                    ?.let { id -> VpnConfigStore.getServers().firstOrNull { it.id == id } }
                if (fresh != null && active.get()) {
                    EventLog.add(EventKind.SYSTEM, Severity.INFO, "VPN profile refreshed", "Retrying with the latest server settings")
                    return runSession(fresh)
                }
            }
            EventLog.add(EventKind.SYSTEM, Severity.MEDIUM, "VPN handshake failed", "${server.name} (${server.endpoint})")
            disconnect(if (server.name == "ShieldLark VPN")
                "The ShieldLark VPN server didn't answer (${server.endpoint}). It may be down or its UDP port blocked. Your internet still works without the VPN; try again later."
                else "No handshake reply from ${server.endpoint}. Check that the endpoint/port is reachable over UDP and the keys match the server.")
            return
        }
        refreshedOnce = false
        if (!active.get()) return

        // 4. TUN
        if (Prefs.vpnGuardEnabled) {          // the DNS guard uses the same VPN slot
            Prefs.vpnGuardEnabled = false
            runCatching { startService(Intent(this, LocalVpnService::class.java).setAction(LocalVpnService.ACTION_STOP)) }
        }
        val pfd = buildVpnInterface(server)
        if (pfd == null) {
            disconnect("Android refused to create the VPN interface. Re-approve the VPN permission and check Address/AllowedIPs in the config.")
            return
        }
        vpnInterface = pfd
        tunOut = FileOutputStream(pfd.fileDescriptor)
        tunnelUp.set(true)

        connectionStartTime = System.currentTimeMillis()
        connectedSince.value = connectionStartTime
        connectionState.value = VpnState.CONNECTED
        lastHandshakeAt.value = wg.lastHandshakeMs
        handshakeRttMs.value = wg.lastHandshakeRttMs
        updateNotification("Connected to ${server.name}")
        EventLog.add(EventKind.SYSTEM, Severity.INFO, "VPN connected", "${server.name} (${server.endpoint}), handshake ${wg.lastHandshakeRttMs} ms")
        runCatching {
            VpnConfigStore.updateServer(server.copy(lastConnected = connectionStartTime, lastLatencyMs = wg.lastHandshakeRttMs))
        }
        registerNetworkCallback()
        sendKeepalive(wg)     // confirms the session to the peer so it can start sending to us

        val tunIn = FileInputStream(pfd.fileDescriptor)
        thread(name = "vigil-vpn-tx") { outboundLoop(tunIn, wg) }

        timerLoop(wg, server)
    }

    private fun resolveEndpoint(text: String): InetSocketAddress? {
        val parsed = VpnConfigStore.parseEndpoint(text) ?: return null
        return try {
            val all = InetAddress.getAllByName(parsed.first)
            val chosen = all.firstOrNull { it is Inet4Address } ?: all.firstOrNull() ?: return null
            InetSocketAddress(chosen, parsed.second)
        } catch (_: Exception) {
            null
        }
    }

    /** Creates a fresh UDP socket that bypasses the VPN (essential: otherwise the tunnel would route into itself). */
    private fun openSocket(): Boolean {
        return try {
            val s = DatagramSocket()
            if (!protect(s)) {
                s.close()
                return false
            }
            s.soTimeout = 1000
            val old = sock
            sock = s
            runCatching { old?.close() }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun sendDatagram(data: ByteArray) {
        val s = sock ?: return
        val ep = endpoint ?: return
        try {
            s.send(DatagramPacket(data, data.size, ep))
        } catch (_: IOException) {
            // network unreachable / socket closed during a rebind: the timer loop re-establishes the session
        }
    }

    private fun sendKeepalive(wg: WireGuardTunnel) {
        val ka = wg.encryptTransport(ByteArray(0), 0) ?: return
        sendDatagram(ka)
    }

    /** Sends initiations until a response arrives. Returns true once a new session is established. */
    private fun handshakeWithRetries(wg: WireGuardTunnel, attempts: Int): Boolean {
        for (attempt in 0 until attempts) {
            if (!active.get()) return false
            val seen = wg.handshakesCompleted()
            cookieSeen = false
            sendDatagram(wg.createInitiation())
            var waited = 0L
            while (waited < WireGuardTunnel.REKEY_TIMEOUT_MS && active.get()) {
                if (wg.awaitHandshake(seen, 250)) return true
                waited += 250
                if (cookieSeen) break       // peer asked for a cookie: resend right away with mac2
            }
            if (wg.handshakesCompleted() > seen) return true
        }
        return false
    }

    // ======================================================================
    //  TUN interface
    // ======================================================================

    private fun buildVpnInterface(server: ServerProfile): ParcelFileDescriptor? {
        val builder = Builder()
            .setMtu(if (server.mtu in 576..1500) server.mtu else DEFAULT_MTU)
            .setSession("ShieldLark VPN - ${server.name}")
            .setBlocking(true)

        var addressCount = 0
        server.localAddress.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { addr ->
            val ip = addr.substringBefore("/")
            val defaultPrefix = if (ip.contains(":")) 128 else 32
            val prefix = addr.substringAfter("/", "").toIntOrNull() ?: defaultPrefix
            try {
                builder.addAddress(ip, prefix)
                addressCount++
            } catch (e: Exception) {
                EventLog.add(EventKind.SYSTEM, Severity.LOW, "VPN address rejected", "$addr: ${e.message}")
            }
        }
        if (addressCount == 0) {
            EventLog.add(EventKind.SYSTEM, Severity.HIGH, "VPN interface build failed", "No usable Address in the config")
            return null
        }

        var fullTunnelV4 = false
        server.allowedIPs.forEach { cidr ->
            val trimmed = cidr.trim()
            val ip = trimmed.substringBefore("/")
            val defaultPrefix = if (ip.contains(":")) 128 else 32
            val prefix = trimmed.substringAfter("/", "").toIntOrNull() ?: defaultPrefix
            try {
                builder.addRoute(ip, prefix)
                if (ip == "0.0.0.0" && prefix == 0) fullTunnelV4 = true
            } catch (e: Exception) {
                EventLog.add(EventKind.SYSTEM, Severity.LOW, "VPN route rejected", "$cidr: ${e.message}")
            }
        }

        // DNS: user override > server's DNS. Fall back to a public resolver only for full-tunnel configs
        // (for a split config it would not be routed through the tunnel).
        // Only IPv4 lookups can be screened, so IPv6 DNS servers are used only if the config has no IPv4 one.
        val configured = VpnConfigStore.customDns.ifEmpty { server.dns }.map { it.trim() }
        val dnsServers = configured.filter { ':' !in it }.ifEmpty { configured }
        var dnsAdded = 0
        dnsServers.forEach { dns ->
            try {
                builder.addDnsServer(dns.trim())
                dnsAdded++
            } catch (_: Exception) { }
        }
        if (dnsAdded == 0 && fullTunnelV4) {
            runCatching {
                builder.addDnsServer("1.1.1.1")
                builder.addDnsServer("1.0.0.1")
            }
        }

        // With strict Private DNS, encrypted lookups are the person's own choice and must get through.
        screenedDns = if (strictPrivateDns()) emptyList() else (if (dnsAdded == 0) listOf("1.1.1.1", "1.0.0.1") else dnsServers)
            .mapNotNull { d -> if (IPV4.matches(d)) runCatching { InetAddress.getByName(d).address }.getOrNull() else null }

        // Split tunneling: these apps bypass the VPN. Our own app always bypasses it so update checks and the
        // tunnel's own control traffic can never loop.
        VpnConfigStore.getSplitTunnelApps().forEach { pkg ->
            try { builder.addDisallowedApplication(pkg) } catch (_: Exception) { }
        }
        try { builder.addDisallowedApplication(packageName) } catch (_: Exception) { }

        builder.setConfigureIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))

        return try {
            builder.establish()
        } catch (e: Exception) {
            EventLog.add(EventKind.SYSTEM, Severity.HIGH, "VPN interface build failed", e.message ?: "")
            null
        }
    }

    // ======================================================================
    //  Packet threads
    // ======================================================================

    /** The VPN's DNS servers, to which encrypted lookups are refused so they can be screened. See [EncryptedDnsPolicy]. */
    @Volatile private var screenedDns: List<ByteArray> = emptyList()
    private val IPV4 = Regex("""\d{1,3}(\.\d{1,3}){3}""")

    private fun strictPrivateDns(): Boolean = runCatching {
        val cm = getSystemService(ConnectivityManager::class.java)
        cm.getLinkProperties(cm.activeNetwork)?.privateDnsServerName != null
    }.getOrDefault(false)

    /** TUN -> encrypt -> UDP. Also answers blocked DNS lookups locally. */
    private fun outboundLoop(input: FileInputStream, wg: WireGuardTunnel) {
        val buf = ByteArray(65535)
        while (tunnelUp.get()) {
            val len = try {
                input.read(buf)
            } catch (e: IOException) {
                if (!tunnelUp.get()) break
                try { Thread.sleep(20) } catch (_: InterruptedException) { break }
                continue
            }
            if (len < 0) break
            if (len == 0) continue
            try {
                if (tryBlockDns(buf, len)) continue
                if (EncryptedDnsPolicy.isEncryptedDns(buf, len, screenedDns)) continue
                val enc = wg.encryptTransport(buf, len) ?: continue     // no session (reconnecting): drop = kill switch
                sendDatagram(enc)
                app.vigil.security.traffic.TrafficWatch.forwarded(this, buf, len)
            } catch (e: Exception) {
                if (!tunnelUp.get()) break
            }
        }
    }

    /** If this packet is an IPv4 DNS query for a blocked name, write an NXDOMAIN reply into the TUN and return true. */
    /**
     * Answers an outgoing IPv4 DNS lookup locally when it must not reach the internet as-is: refused (NXDOMAIN) for
     * blocked names, or the search site's safe address for parental SafeSearch. Returns false for everything else.
     */
    private fun tryBlockDns(buf: ByteArray, len: Int): Boolean {
        // Cheap test first: only plain IPv4/UDP to port 53 is a DNS lookup; every other packet goes straight on.
        if (len < 28 || buf[0] != 0x45.toByte() || buf[9] != 17.toByte() || buf[22] != 0.toByte() || buf[23] != 53.toByte()) return false
        val pkt = Ipv4UdpPacket.parse(buf, len) ?: return false
        val name = DnsQuery.extractQuestionName(pkt.payload) ?: return false
        val reason = DnsBlocker.check(name)
        app.vigil.security.traffic.TrafficWatch.dns(name, reason?.label, this, pkt)
        val answer = if (reason != null) {
            DnsQuery.buildNxdomain(pkt.payload)?.also { dnsQueriesBlocked.value = DnsBlocker.blockedToday.get() }
        } else SafeSearchDns.answer(pkt.payload)
        answer ?: return false
        writeToTun(Ipv4UdpPacket.buildResponse(pkt, answer))
        runCatching { app.vigil.security.traffic.TrafficWatch.blockedLookup(this, reason, name, pkt) }
        return true
    }

    private fun writeToTun(packet: ByteArray) {
        val out = tunOut ?: return
        synchronized(tunWriteLock) {
            try { out.write(packet) } catch (_: IOException) { }
        }
    }

    /** UDP -> decrypt -> TUN. Also feeds handshake responses / cookie replies to the tunnel. */
    private fun receiveLoop(wg: WireGuardTunnel) {
        val buf = ByteArray(65535)
        while (active.get()) {
            if (tunnel !== wg) return   // a newer session (refreshed profile) took over
            val s = sock
            if (s == null || s.isClosed) {
                try { Thread.sleep(100) } catch (_: InterruptedException) { return }
                continue
            }
            val dp = DatagramPacket(buf, buf.size)
            try {
                s.receive(dp)
            } catch (_: SocketTimeoutException) {
                continue
            } catch (_: IOException) {
                if (!active.get()) return
                try { Thread.sleep(100) } catch (_: InterruptedException) { return }
                continue
            }
            val len = dp.length
            try {
                when (WireGuardTunnel.messageType(buf, len)) {
                    WireGuardTunnel.MSG_TRANSPORT -> {
                        val d = wg.decryptTransport(buf, len)
                        if (d != null && !d.isKeepalive) writeToTun(d.packet)
                    }
                    WireGuardTunnel.MSG_HANDSHAKE_RESP -> {
                        if (wg.consumeResponse(buf, len)) {
                            lastHandshakeAt.value = wg.lastHandshakeMs
                            handshakeRttMs.value = wg.lastHandshakeRttMs
                            if (tunnelUp.get()) sendKeepalive(wg)
                        }
                    }
                    WireGuardTunnel.MSG_COOKIE_REPLY -> {
                        if (wg.consumeCookieReply(buf, len)) cookieSeen = true
                    }
                }
            } catch (_: Exception) {
                // a malformed datagram must never kill the receive loop
            }
        }
    }

    // ======================================================================
    //  Timer: keepalive, rekey, reconnect, stats
    // ======================================================================

    /** Vigil VPN asks the console again before each connection: that re-registers this phone on the VPN node (for example on
     *  the 1st, after the month's data ran out) and refuses once the allowance is used up. Offline, the saved profile is used. */
    private fun refreshVigilProfile(server: ServerProfile): ServerProfile? {
        val e = kotlinx.coroutines.runBlocking { app.vigil.security.enterprise.EnterpriseClient.getVigilVpn(this@VigilVpnService) }.exceptionOrNull()
        if (e is app.vigil.security.enterprise.EnterpriseClient.VpnCapReached || e is app.vigil.security.enterprise.EnterpriseClient.PlanRequired ||
            e is app.vigil.security.enterprise.EnterpriseClient.VpnServiceOff) {
            disconnect(e.message); return null
        }
        return VpnConfigStore.getActiveServer()?.takeIf { it.name == VIGIL_PROFILE } ?: server
    }

    @Volatile private var allowanceCheckAt = 0L
    /** Checks this month's Vigil VPN data in the background. Near the limit it warns once; at the limit (the console has
     *  taken this phone off the VPN node) it turns the tunnel off, even with Kill Switch on, so the phone isn't left offline,
     *  and switches to Network Guard so ad and tracker blocking stays on. */
    private fun checkVigilAllowance() {
        thread(name = "vigil-vpn-usage", isDaemon = true) {
            val r = kotlinx.coroutines.runBlocking { app.vigil.security.enterprise.EnterpriseClient.vigilVpnUsage() }
            val off = r.exceptionOrNull() as? app.vigil.security.enterprise.EnterpriseClient.VpnServiceOff
            if (off != null && active.get()) {
                // Vigil switched the VPN off: back to the normal connection, with Network Guard's blocking.
                EventLog.add(EventKind.SYSTEM, Severity.INFO, "ShieldLark VPN turned off", off.message ?: "")
                app.vigil.security.core.Notifier.alert(this, "ShieldLark VPN is off", "ShieldLark turned its VPN off for now. Network Guard takes over the blocking you turned on.", Severity.LOW, route = "vpn")
                disconnect(off.message)
                runCatching { androidx.core.content.ContextCompat.startForegroundService(applicationContext, Intent(applicationContext, LocalVpnService::class.java)) }
                return@thread
            }
            val u = r.getOrNull() ?: return@thread
            val sp = getSharedPreferences("vigil_vpn", MODE_PRIVATE)
            if (u.capped && active.get()) {
                val msg = u.message ?: "This month's ShieldLark VPN data is used up."
                EventLog.add(EventKind.SYSTEM, Severity.INFO, "ShieldLark VPN data used up", msg)
                app.vigil.security.core.Notifier.alert(this, "ShieldLark VPN data used up", "$msg Network Guard takes over the blocking you turned on.", Severity.MEDIUM, route = "vpn")
                disconnect(msg)
                runCatching { androidx.core.content.ContextCompat.startForegroundService(applicationContext, Intent(applicationContext, LocalVpnService::class.java)) }
            } else if (u.capBytes != null && u.usedBytes >= u.capBytes * 9 / 10 && sp.getString("warned", "") != u.resetsOn) {
                sp.edit().putString("warned", u.resetsOn).apply()
                app.vigil.security.core.Notifier.alert(this, "ShieldLark VPN data almost used", "You've used ${app.vigil.security.enterprise.EnterpriseClient.VpnUsage.gb(u.usedBytes)} of this month's ${app.vigil.security.enterprise.EnterpriseClient.VpnUsage.gb(u.capBytes)}. It starts over on ${u.resetsLabel}.", Severity.LOW, route = "vpn")
            }
        }
    }

    private fun timerLoop(wg: WireGuardTunnel, server: ServerProfile) {
        var lastNotify = 0L
        var downSince = 0L
        var lastAttempt = 0L
        var backoffMs = WireGuardTunnel.REKEY_TIMEOUT_MS

        while (active.get()) {
            Thread.sleep(1000)
            if (!active.get()) break
            val now = System.currentTimeMillis()

            updateStats(wg, now)

            // Vigil VPN's monthly data: every 10 minutes, and as soon as the tunnel goes down.
            if (server.name == VIGIL_PROFILE && (now - allowanceCheckAt >= 600_000L || (downSince != 0L && allowanceCheckAt < downSince))) {
                allowanceCheckAt = now
                checkVigilAllowance()
            }

            // Network switched (Wi-Fi <-> mobile): the old socket is bound to the dead network.
            if (networkChanged) {
                networkChanged = false
                val re = resolveEndpoint(server.endpoint)
                if (re != null) endpoint = re
                openSocket()
                lastAttempt = 0
                if (connectionState.value == VpnState.CONNECTED) {
                    connectionState.value = VpnState.RECONNECTING
                    updateNotification("Network changed, reconnecting...")
                }
                if (handshakeWithRetries(wg, 2)) {
                    onTunnelRecovered(wg, server)
                    downSince = 0
                    continue
                }
            }

            val expired = wg.isExpired()
            if (!expired && !wg.needsHandshake()) {
                if (connectionState.value == VpnState.RECONNECTING) onTunnelRecovered(wg, server)
                downSince = 0
                backoffMs = WireGuardTunnel.REKEY_TIMEOUT_MS
            } else if (now - lastAttempt >= backoffMs) {
                // Rekey (session older than 2 min) or recover (session expired)
                lastAttempt = now
                if (expired && downSince == 0L) {
                    downSince = now
                    connectionState.value = VpnState.RECONNECTING
                    updateNotification(if (VpnConfigStore.killSwitchEnabled) "Tunnel down - traffic blocked (kill switch)" else "Tunnel down, reconnecting...")
                    EventLog.add(EventKind.SYSTEM, Severity.MEDIUM, "VPN tunnel lost",
                        if (VpnConfigStore.killSwitchEnabled) "Kill switch active: traffic is blocked until it reconnects." else "Trying to reconnect.")
                }
                if (handshakeWithRetries(wg, 1)) {
                    if (downSince != 0L) EventLog.add(EventKind.SYSTEM, Severity.INFO, "VPN tunnel restored", server.name)
                    onTunnelRecovered(wg, server)
                    downSince = 0
                    backoffMs = WireGuardTunnel.REKEY_TIMEOUT_MS
                } else {
                    backoffMs = (backoffMs * 2).coerceAtMost(30_000L)
                    if (downSince != 0L && !VpnConfigStore.killSwitchEnabled && now - downSince >= FAIL_OPEN_AFTER_MS) {
                        disconnect("The VPN tunnel dropped and could not reconnect, so it was turned off. Enable Kill Switch to block traffic instead.")
                        return
                    }
                }
            }

            // Persistent keepalive keeps NAT mappings open
            val ka = server.keepaliveInterval
            if (ka > 0 && !wg.isExpired() && now - wg.lastSentMs >= ka * 1000L) sendKeepalive(wg)

            if (now - lastNotify >= 5000 && connectionState.value == VpnState.CONNECTED) {
                lastNotify = now
                updateNotification("${server.name}  up ${fmtBytes(totalBytesUp.value)}  down ${fmtBytes(totalBytesDown.value)}")
            }
        }
    }

    private fun onTunnelRecovered(wg: WireGuardTunnel, server: ServerProfile) {
        lastHandshakeAt.value = wg.lastHandshakeMs
        handshakeRttMs.value = wg.lastHandshakeRttMs
        if (connectionState.value == VpnState.RECONNECTING) {
            connectionState.value = VpnState.CONNECTED
            updateNotification("Connected to ${server.name}")
        }
    }

    private fun updateStats(wg: WireGuardTunnel, now: Long) {
        val up = wg.bytesSent.get()
        val down = wg.bytesReceived.get()
        totalBytesUp.value = up
        totalBytesDown.value = down
        totalPacketsUp.value = wg.packetsSent.get()
        totalPacketsDown.value = wg.packetsReceived.get()
        if (lastSpeedCheck > 0) {
            val elapsed = (now - lastSpeedCheck).coerceAtLeast(1)
            uploadSpeed.value = ((up - lastBytesUp) * 1000 / elapsed).coerceAtLeast(0)
            downloadSpeed.value = ((down - lastBytesDown) * 1000 / elapsed).coerceAtLeast(0)
        }
        lastBytesUp = up
        lastBytesDown = down
        lastSpeedCheck = now
        dnsQueriesBlocked.value = DnsBlocker.blockedToday.get()
    }

    private fun fmtBytes(b: Long): String = when {
        b >= 1_073_741_824L -> "%.1f GB".format(java.util.Locale.US, b / 1_073_741_824.0)
        b >= 1_048_576L -> "%.1f MB".format(java.util.Locale.US, b / 1_048_576.0)
        b >= 1024L -> "%.0f KB".format(java.util.Locale.US, b / 1024.0)
        else -> "$b B"
    }

    // ======================================================================
    //  Disconnect
    // ======================================================================

    /** Tears everything down. [error] (if any) is surfaced to the UI via [lastError]. Safe to call repeatedly. */
    fun disconnect(error: String?) {
        if (!cleaned.compareAndSet(false, true)) {
            if (!active.get()) {
                stopForegroundSafely()
                stopSelf()
            }
            return
        }
        active.set(false)
        tunnelUp.set(false)
        if (error != null) {
            lastError.value = error
            EventLog.add(EventKind.SYSTEM, Severity.MEDIUM, "VPN stopped", error)
        }

        val start = connectionStartTime
        if (start > 0 && currentServerId.isNotEmpty()) {
            EventLog.add(EventKind.SYSTEM, Severity.INFO, "VPN disconnected", currentServerName.value)
        }
        connectionStartTime = 0

        unregisterNetworkCallback()
        val ctl = controlThread
        controlThread = null
        if (ctl != null && ctl !== Thread.currentThread()) ctl.interrupt()

        runCatching { sock?.close() }
        sock = null
        runCatching { vpnInterface?.close() }      // unblocks the TUN reader thread
        vpnInterface = null
        tunOut = null
        tunnel?.destroy()
        tunnel = null

        connectionState.value = if (error != null) VpnState.ERROR else VpnState.DISCONNECTED
        connectedSince.value = 0L
        uploadSpeed.value = 0
        downloadSpeed.value = 0
        totalBytesUp.value = 0
        totalBytesDown.value = 0
        totalPacketsUp.value = 0
        totalPacketsDown.value = 0

        stopForegroundSafely()
        stopSelf()
    }

    private fun stopForegroundSafely() {
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
    }

    // ======================================================================
    //  Network monitoring (reconnect on Wi-Fi <-> mobile switches)
    // ======================================================================

    private fun registerNetworkCallback() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val previous = lastNetwork
                lastNetwork = network
                if (previous != network) networkChanged = true
            }

            override fun onLost(network: Network) {
                if (network == lastNetwork) {
                    lastNetwork = null
                    EventLog.add(EventKind.SYSTEM, Severity.LOW, "VPN: underlying network lost",
                        if (VpnConfigStore.killSwitchEnabled) "Kill switch keeps traffic blocked until a network returns." else "")
                }
            }
        }
        try {
            lastNetwork = cm.activeNetwork
            cm.registerDefaultNetworkCallback(callback)
            connectivityCallback = callback
        } catch (_: Exception) { }
    }

    private fun unregisterNetworkCallback() {
        val cb = connectivityCallback ?: return
        connectivityCallback = null
        runCatching { (getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager).unregisterNetworkCallback(cb) }
    }

    // ======================================================================
    //  Notifications
    // ======================================================================

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(CHANNEL_ID, tr("ShieldLark VPN"), NotificationManager.IMPORTANCE_LOW).apply {
                description = tr("VPN connection status")
                setShowBadge(false)
            }
            (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).createNotificationChannel(channel)
        }
    }

    private fun promoteToForeground(text: String) {
        try {
            val n = buildNotification(text)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIF_ID, n)
            }
        } catch (e: Exception) {
            CrashReporter.recordCaught("VigilVpnService.startForeground", e)
        }
    }

    private fun buildNotification(text: String): Notification {
        val contentIntent = PendingIntent.getActivity(
            // Its own number: with 0 it could share, and overwrite, another notice's route.
            this, 8020,
            Intent(this, MainActivity::class.java).apply { putExtra("route", "vpn") },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val disconnectIntent = PendingIntent.getService(
            this, 1,
            Intent(this, VigilVpnService::class.java).apply { action = ACTION_DISCONNECT },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        return builder
            .setContentTitle(tr("ShieldLark VPN"))
            .setContentText(tr(text))
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(contentIntent)
            // While parental controls are on, disconnecting needs the parental PIN, which only Vigil's own screen can ask for.
            .apply { if (!app.vigil.security.parental.ParentalLock.active()) addAction(Notification.Action.Builder(
                Icon.createWithResource(this@VigilVpnService, android.R.drawable.ic_menu_close_clear_cancel), tr("Disconnect"), disconnectIntent
            ).build()) }
            .setOngoing(true)
            .build()
    }

    private fun updateNotification(text: String) {
        runCatching {
            (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).notify(NOTIF_ID, buildNotification(text))
        }
    }
}

enum class VpnState {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    RECONNECTING,
    ERROR
}
