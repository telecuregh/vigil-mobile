package app.vigil.security.vpnguard

import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.license.Licensing
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.FileDescriptor
import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

/**
 * Network Guard: screens the phone's DNS lookups without a VPN server.
 *
 * How lookups reach it. The guard opens a VPN interface and names a private address inside it ([DNS_ADDRESS]) as the
 * phone's DNS server. Android sends every ordinary lookup to a VPN's DNS server when it has one; a VPN that names none is
 * skipped for DNS, whatever its routes say. The guard answers blocked names itself and passes the rest to the DNS servers
 * of the network the phone is really on, through sockets kept outside the tunnel.
 *
 * What it leaves alone. The only route is that one private address, so no other traffic enters this process. Both address
 * families are allowed explicitly, because Android blocks a family a VPN says nothing about.
 *
 * When it can't work it steps aside. The tunnel is taken down, and lookups go the ordinary way, if strict Private DNS is on,
 * if the test lookup doesn't come through, or if no answers arrive while the network works. If the process dies, Android
 * removes the interface by itself.
 *
 * What it can't see. Apps with their own encrypted DNS, and apps that pick a network by hand.
 */
class LocalVpnService : VpnService() {

    /** Everything below that changes state runs on this one thread, so start, stop and network changes can't overlap. */
    private val control: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "vigil-guard") }
    private val lookups = ThreadPoolExecutor(0, 32, 30, TimeUnit.SECONDS, SynchronousQueue()) { r -> Thread(r, "vigil-guard-dns") }
    private val direct = Executor { it.run() }

    // Touched only on the control thread.
    private var wanted = false
    private var tunnel: Tunnel? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    private val views = HashMap<Network, NetView>()
    private var session = 0
    private var pauses = 0
    private var pausedUntil = 0L
    @Volatile private var checkRound = 0
    private var privateDnsReported = false
    private var lockdownReported = false
    private var lockdownPolling = false

    /** Where lookups go now. Replaced as a whole when the network changes. */
    private class Upstream(val network: Network, val view: NetView, val encrypted: Boolean, val sockets: DnsForwarder)
    @Volatile private var upstream: Upstream? = null
    @Volatile private var health = UpstreamHealth()
    private val selfCheck = SelfCheck { java.security.SecureRandom().nextLong() }

    /** So that stopping never cancels a start that came in right after it. */
    @Volatile private var latestStart = 0

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latestStart = startId
        if (intent?.action == ACTION_STOP) { post { GuardMemory.setEnd(this, GuardEnd.NONE); stopGuard(byPerson = true, error = "", startId) }; return START_NOT_STICKY }
        // Restarted by Android after the process was closed: only carry on if the person still wants the guard.
        if (intent == null && !Prefs.vpnGuardEnabled) { stopSelf(); return START_NOT_STICKY }
        showNotification(status.value)
        val again = intent?.action == ACTION_CHECK
        post { if (!wanted) startGuard() else if (again) { pausedUntil = 0L; evaluate(recheck = true) } }
        return START_STICKY
    }

    /** Another VPN took the slot (for example the Vigil VPN), or the person took the permission away. */
    override fun onRevoke() {
        post {
            // Android doesn't say which of the two it was. If another VPN is seen, Protection watch corrects this.
            GuardMemory.setEnd(this, if (NetworkFilter.now().vpnWanted) GuardEnd.NONE else GuardEnd.DISCONNECTED)
            stopGuard(byPerson = true, error = "")
            app.vigil.security.parental.ParentalWatch.checkSoon()
        }
    }

    override fun onDestroy() {
        post { stopGuard(byPerson = false, error = ""); control.shutdownNow() }
        lookups.shutdown()
        super.onDestroy()
    }

    private fun post(block: () -> Unit) {
        try {
            control.execute { try { block() } catch (t: Throwable) { CrashReporter.recordCaught("LocalVpnService", t) } }
        } catch (_: RejectedExecutionException) { }       // already shutting down
    }

    private fun later(delayMs: Long, block: () -> Unit) {
        try {
            control.schedule({ try { block() } catch (t: Throwable) { CrashReporter.recordCaught("LocalVpnService", t) } }, delayMs, TimeUnit.MILLISECONDS)
        } catch (_: RejectedExecutionException) { }
    }

    // ---- start and stop ----

    private fun startGuard() {
        lastError.value = ""
        if (!Licensing.has(Licensing.Feature.VPN_GUARD)) { stopGuard(byPerson = true, error = "Network Guard is part of the Privacy plan and up."); return }
        wanted = true
        Prefs.vpnGuardEnabled = true
        GuardMemory.setEnd(this, GuardEnd.NONE)
        DnsBlocker.init(this)
        setStatus(GuardStatus(GuardState.STARTING))
        watchNetworks()
        // The first network usually arrives within a moment. If there is none, say so instead of "starting" forever.
        later(1500) { if (wanted && upstream == null && status.value.state == GuardState.STARTING) evaluate() }
        val s = ++session
        later(TICK_MS) { tick(s) }
        EventLog.add(EventKind.SYSTEM, Severity.INFO, "Network Guard turned on", "")
    }

    /** [byPerson]: the guard is not wanted any more. False when Android closes the service: then the wish stays saved. */
    private fun stopGuard(byPerson: Boolean, error: String, startId: Int = latestStart) {
        val was = wanted
        wanted = false
        closeTunnel()
        callback?.let { cb -> runCatching { getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) } }
        callback = null
        views.clear()
        upstream = null
        if (byPerson) Prefs.vpnGuardEnabled = false
        lastError.value = error
        setStatus(GuardStatus(GuardState.OFF))
        if (error.isNotEmpty()) EventLog.add(EventKind.SYSTEM, Severity.MEDIUM, "Network Guard could not start", error)
        else if (was) EventLog.add(EventKind.SYSTEM, Severity.INFO, if (byPerson) "Network Guard turned off" else "Network Guard was closed by Android", "")
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        stopSelf(startId)
    }

    private fun setStatus(s: GuardStatus) {
        if (status.value == s) return
        status.value = s
        isActive.value = s.active
        // Protection watch hears of a change when it happens, not hours later. It waits by itself before it says anything.
        if (s.state != GuardState.STARTING && s.state != GuardState.CHECKING && s.state != GuardState.NO_NETWORK) runCatching { app.vigil.security.guardian.Guardian.checkSoon(this) }
        if (s.on) showNotification(s)
    }

    private fun showNotification(s: GuardStatus) {
        val text = if (s.on) s.line else "Starting"
        val n = Notifier.serviceNotification(this, "ShieldLark Network Guard", text)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            else startForeground(NOTIF_ID, n)
        } catch (e: Exception) {
            CrashReporter.recordCaught("LocalVpnService.startForeground", e)
        }
    }

    // ---- the network the phone is on ----

    private fun watchNetworks() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        // A request leaves VPNs out unless told otherwise, so this never reports the guard's own tunnel.
        val request = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            private val caps = HashMap<Network, NetworkCapabilities>()
            private val links = HashMap<Network, LinkProperties>()
            override fun onCapabilitiesChanged(network: Network, c: NetworkCapabilities) { caps[network] = c; publish(network) }
            override fun onLinkPropertiesChanged(network: Network, l: LinkProperties) { links[network] = l; publish(network) }
            override fun onLost(network: Network) {
                caps.remove(network); links.remove(network)
                post { if (views.remove(network) != null) networkChanged() }
            }
            private fun publish(network: Network) {
                val l = links[network] ?: return
                val c = caps[network] ?: return
                val view = NetView(
                    id = network.networkHandle,
                    dnsServers = l.dnsServers,
                    validated = c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                    rank = when {
                        c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 3
                        c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 2
                        c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 1
                        else -> 0
                    },
                    strictDns = l.privateDnsServerName,
                )
                val encrypted = l.isPrivateDnsActive
                post {
                    // With the best-network callback there is only ever one; the older callback lists them all.
                    if (Build.VERSION.SDK_INT >= 31) views.keys.retainAll(setOf(network))
                    val sameView = views.put(network, view) == view
                    val changed = if (encrypted) encryptedDns.add(network) else encryptedDns.remove(network)
                    if (!sameView || changed) networkChanged()
                }
            }
        }
        callback = cb
        val handler = Handler(Looper.getMainLooper())
        if (Build.VERSION.SDK_INT >= 31) cm.registerBestMatchingNetworkCallback(request, cb, handler)
        else cm.registerNetworkCallback(request, cb, handler)
    }

    /** Networks whose own DNS server Android already talks to encrypted (Private DNS "Automatic"). */
    private val encryptedDns = HashSet<Network>()

    private fun networkChanged() {
        if (!wanted) return
        val view = GuardPolicy.pick(views.values)
        val network = views.entries.firstOrNull { it.value === view }?.key
        val old = upstream
        if (view == null || network == null) upstream = null
        else {
            val encrypted = network in encryptedDns
            if (old == null || old.network != network || old.view.dnsServers != view.dnsServers || old.encrypted != encrypted || old.view.strictDns != view.strictDns) {
                upstream = Upstream(network, view, encrypted, DnsForwarder(view.dnsServers,
                    prepareUdp = { protect(it) && runCatching { network.bindSocket(it) }.isSuccess },
                    prepareTcp = { protect(it) && runCatching { network.bindSocket(it) }.isSuccess }))
                health = UpstreamHealth()
                pausedUntil = 0L                         // a new network deserves a new try
                evaluate(recheck = true)
                return
            }
            if (old.view != view) upstream = Upstream(network, view, encrypted, old.sockets)
        }
        evaluate()
    }

    // ---- deciding what to do ----

    /** Brings the tunnel in line with the network. [recheck] also repeats the test lookup when the tunnel is already up. */
    private fun evaluate(recheck: Boolean = false) {
        if (!wanted) return
        val up = upstream
        if (up == null) {
            checkRound++                                 // a test still running says nothing about the next network
            setStatus(GuardStatus(GuardState.NO_NETWORK))
            return
        }
        if (!GuardPolicy.tunnelAllowed(up.view)) {
            closeTunnel()
            setStatus(GuardStatus(GuardState.PRIVATE_DNS, "Android sends every lookup straight to ${up.view.strictDns}, so Network Guard can't check them."))
            if (!privateDnsReported) {
                privateDnsReported = true
                EventLog.add(EventKind.SYSTEM, Severity.LOW, "Network Guard can't work with your Private DNS setting", "Lookups go straight to ${up.view.strictDns}. Set Private DNS to Automatic to use Network Guard.")
            }
            return
        }
        privateDnsReported = false
        if (android.os.SystemClock.elapsedRealtime() < pausedUntil) return
        // "Always-on" with "Block connections without VPN": Android lets nothing leave the phone except through this tunnel,
        // which carries lookups only. The guard can't repair that, and "Active" would hide why nothing loads.
        if (runCatching { isLockdownEnabled }.getOrDefault(false)) {
            if (tunnel == null && !openTunnel()) return
            checkRound++
            setStatus(GuardStatus(GuardState.LOCKDOWN, "\"Block connections without VPN\" is on for ShieldLark in Android's VPN settings. Network Guard only checks lookups, so with that setting nothing else can get through. Turn it off, or connect the ShieldLark VPN."))
            if (!lockdownReported) {
                lockdownReported = true
                EventLog.add(EventKind.SYSTEM, Severity.MEDIUM, "An Android setting blocks this phone's internet", "\"Block connections without VPN\" does not work with Network Guard. Turn it off in Android's VPN settings.")
                Notifier.alert(this, "Your internet is blocked by an Android setting", "Turn off \"Block connections without VPN\" for ShieldLark in Android's VPN settings. Tap to see how.", Severity.MEDIUM, route = "vpn")
            }
            if (!lockdownPolling) {
                lockdownPolling = true
                later(LOCKDOWN_MS) { lockdownPolling = false; if (wanted && status.value.state == GuardState.LOCKDOWN) evaluate(recheck = true) }
            }
            return
        }
        lockdownReported = false
        val fresh = tunnel == null
        if (fresh && !openTunnel()) return
        if (fresh || recheck || status.value.state !in listOf(GuardState.CHECKING, GuardState.ACTIVE)) startCheck()
    }

    /** Every quarter hour: is the plan still valid, and do lookups still pass through? */
    private fun tick(started: Int) {
        if (!wanted || started != session) return         // left over from before the guard was turned off and on
        if (!Licensing.has(Licensing.Feature.VPN_GUARD)) { stopGuard(byPerson = true, error = "Network Guard is part of the Privacy plan and up."); return }
        evaluate(recheck = true)
        later(TICK_MS) { tick(started) }
    }

    /** Asks for a made-up name the way any app would, and looks whether it arrived in the tunnel. */
    private fun startCheck() {
        val round = ++checkRound
        if (status.value.state != GuardState.ACTIVE) setStatus(GuardStatus(GuardState.CHECKING))
        thread(name = "vigil-guard-check", isDaemon = true) {
            var passed = false
            for (attempt in 1..5) {
                val name = selfCheck.newName()
                val found = runCatching { InetAddress.getAllByName(name).toList() }.getOrDefault(emptyList())
                passed = selfCheck.passed(name, found)
                if (passed || round != checkRound) break
                Thread.sleep(700L * attempt)             // right after the tunnel opens, Android needs a moment
            }
            post {
                if (!wanted || round != checkRound || tunnel == null) return@post
                if (passed) { pauses = 0; setStatus(GuardStatus(GuardState.ACTIVE)) }
                else pause("Lookups on this phone aren't reaching the guard.")
            }
        }
    }

    /** Steps aside: ordinary DNS takes over at once. Tries again later, or as soon as the network changes. */
    private fun pause(why: String) {
        closeTunnel()
        pauses++
        val wait = GuardPolicy.retryDelayMs(pauses)
        pausedUntil = android.os.SystemClock.elapsedRealtime() + wait
        setStatus(GuardStatus(GuardState.PAUSED, "$why ShieldLark stepped aside so your internet keeps working, and will try again soon."))
        if (pauses == 1) EventLog.add(EventKind.SYSTEM, Severity.LOW, "Network Guard paused", why)
        later(wait + 500) { if (wanted && tunnel == null) evaluate() }
    }

    // ---- the tunnel ----

    private class Tunnel(val pfd: ParcelFileDescriptor, val wakeRead: FileDescriptor, val wakeWrite: FileDescriptor) {
        val writeLock = Any()
        @Volatile var open = true
        lateinit var tcp: TunTcpDns
        lateinit var worker: Thread
    }

    private fun openTunnel(): Boolean {
        val builder = Builder()
            .setSession("ShieldLark Network Guard")
            .addAddress(TUNNEL_ADDRESS, 32)
            .addDnsServer(DNS_ADDRESS)                   // without this, Android never sends lookups here
            .addRoute(DNS_ADDRESS, 32)
            .allowFamily(OsConstants.AF_INET)
            .allowFamily(OsConstants.AF_INET6)
            .allowBypass()                               // apps that choose a network themselves (a car, a TV stick) keep working
            .setMetered(false)                           // take over "metered or not" from the real network
            .setMtu(1500)
        val pfd = try { builder.establish() } catch (e: Exception) { CrashReporter.recordCaught("LocalVpnService.establish", e); null }
        if (pfd == null) {
            GuardMemory.setEnd(this, GuardEnd.FAILED)
            stopGuard(byPerson = true, error = "Android didn't allow Network Guard to start. Turn it on again and tap OK when Android asks. If another VPN app is set to Always-on, turn that off first.")
            return false
        }
        val pipe = try { Os.pipe() } catch (e: ErrnoException) { runCatching { pfd.close() }; pause("The guard could not start."); return false }
        val t = Tunnel(pfd, pipe[0], pipe[1])
        t.tcp = TunTcpDns(
            server = InetAddress.getByName(DNS_ADDRESS).address,
            emit = { write(t, it) },
            clock = { android.os.SystemClock.elapsedRealtime() },
            newSeq = { java.util.concurrent.ThreadLocalRandom.current().nextInt() },
            onQuery = { key, query -> submit({ t.tcp.answer(key, it) }, query) },
        )
        tunnel = t
        holdsVpn = true
        t.worker = thread(name = "vigil-guard-tun") { readLoop(t) }
        return true
    }

    private fun closeTunnel() {
        checkRound++
        val t = tunnel ?: return
        tunnel = null
        holdsVpn = false
        t.open = false
        runCatching { Os.write(t.wakeWrite, byteArrayOf(1), 0, 1) }
        // The reader must be gone before the interface is closed: a read in progress would keep the tunnel alive.
        runCatching { t.worker.join(2000) }
        synchronized(t.writeLock) { runCatching { t.pfd.close() } }
        runCatching { Os.close(t.wakeRead) }
        runCatching { Os.close(t.wakeWrite) }
    }

    private fun readLoop(t: Tunnel) {
        val buf = ByteArray(32_767)
        val tun = StructPollfd().apply { fd = t.pfd.fileDescriptor; events = OsConstants.POLLIN.toShort() }
        val wake = StructPollfd().apply { fd = t.wakeRead; events = OsConstants.POLLIN.toShort() }
        val fds = arrayOf(tun, wake)
        try {
            while (t.open) {
                // A wake-up once a second is only needed while a TCP lookup is open; otherwise sleep until a packet comes.
                Os.poll(fds, if (t.tcp.open > 0) 1000 else -1)
                if (!t.open || wake.revents.toInt() != 0) return
                if (t.tcp.open > 0) t.tcp.tick()
                val r = tun.revents.toInt()
                if (r and OsConstants.POLLIN != 0) {
                    val len = try { Os.read(t.pfd.fileDescriptor, buf, 0, buf.size) }
                        catch (e: ErrnoException) { if (e.errno == OsConstants.EAGAIN || e.errno == OsConstants.EINTR) continue else throw e }
                    if (len > 0) packet(t, buf, len)
                } else if (r != 0) break                 // Android removed the interface
            }
        } catch (e: Exception) {
            if (t.open) CrashReporter.recordCaught("LocalVpnService.readLoop", e)
        }
        if (t.open) post { if (tunnel === t) pause("Android closed the guard's connection.") }
    }

    private fun packet(t: Tunnel, buf: ByteArray, len: Int) {
        if (t.tcp.onPacket(buf, len)) return
        val p = Ipv4UdpPacket.parse(buf, len) ?: return
        if (p.destPort != 53 || p.destIp != DNS_ADDRESS) return
        submit({ answer -> if (answer != null) write(t, Ipv4UdpPacket.buildResponse(p, DnsWire.fitUdp(p.payload, answer))) }, p.payload, p)
    }

    /** Works on one lookup on a worker thread. [reply] gets the answer, or null for something that deserves none. */
    private fun submit(reply: (ByteArray?) -> Unit, query: ByteArray, source: Ipv4UdpPacket? = null) {
        try {
            lookups.execute {
                val answer = try { lookUp(query, source) } catch (t: Throwable) {
                    CrashReporter.recordCaught("LocalVpnService.lookUp", t); DnsWire.reply(query, DnsWire.SERVFAIL)
                }
                runCatching { reply(answer) }
            }
        } catch (_: RejectedExecutionException) { reply(DnsWire.reply(query, DnsWire.SERVFAIL)) }   // too many at once: the app asks again
    }

    private fun write(t: Tunnel, packet: ByteArray) {
        synchronized(t.writeLock) {
            if (!t.open) return
            try { Os.write(t.pfd.fileDescriptor, packet, 0, packet.size) } catch (_: Exception) { }   // the app asks again
        }
    }

    // ---- one lookup ----

    private fun lookUp(query: ByteArray, source: Ipv4UdpPacket?): ByteArray? {
        val q = DnsWire.question(query) ?: return DnsWire.rejectMalformed(query)
        selfCheck.answer(q.name, query)?.let { return it }
        // The web filter's own test name must get here too, or parental controls would call a working filter broken.
        if (app.vigil.security.parental.WebFilterCheck.sawLookup(q.name)) return DnsWire.reply(query, DnsWire.NXDOMAIN)
        LocalNames.rcodeFor(q.name)?.let { return DnsWire.reply(query, it) }
        // "No such name" covers every record type at once: IPv4, IPv6 and the HTTPS record browsers use for a head start.
        if (screenDomain(q.name, source)) return DnsWire.reply(query, DnsWire.NXDOMAIN)
        // Parental SafeSearch / YouTube Restricted Mode: answered here with the search site's safe address.
        SafeSearchDns.answer(query)?.let { return it }

        val up = upstream ?: return DnsWire.reply(query, DnsWire.SERVFAIL)
        val answer = (if (up.encrypted) system(up.network, query) else null) ?: up.sockets.resolve(query)
        if (answer != null) { health.answered(); return answer }
        if (up.view.validated && upstream === up && health.failed(android.os.SystemClock.elapsedRealtime())) {
            health = UpstreamHealth()
            post { if (tunnel != null && upstream?.network == up.network) pause("The network's DNS server stopped answering the guard.") }
        }
        return DnsWire.reply(query, DnsWire.SERVFAIL)
    }

    /**
     * Lets Android do the lookup on [network]. Used when Android already encrypts lookups to that network's DNS server
     * (Private DNS "Automatic"), so turning the guard on doesn't turn private lookups into readable ones.
     */
    private fun system(network: Network, query: ByteArray): ByteArray? {
        val done = CountDownLatch(1)
        val out = AtomicReference<ByteArray?>()
        val cancel = CancellationSignal()
        DnsResolver.getInstance().rawQuery(network, query, DnsResolver.FLAG_EMPTY, direct, cancel, object : DnsResolver.Callback<ByteArray> {
            override fun onAnswer(answer: ByteArray, rcode: Int) { out.set(answer); done.countDown() }
            override fun onError(error: DnsResolver.DnsException) { done.countDown() }
        })
        if (!done.await(3, TimeUnit.SECONDS)) { cancel.cancel(); return null }
        return out.get()?.takeIf { it.size >= 12 }?.let { DnsWire.withIdOf(query, it) }?.takeIf { DnsWire.answers(query, it) }
    }

    private val orgBlockReported = java.util.concurrent.ConcurrentHashMap<String, Long>()

    /**
     * True if the lookup must be refused (organization blocklist or Vigil's DNS blocklists). A name is never flagged for how
     * it looks (its ending, or a dynamic-DNS provider): that says nothing about whether it is harmful.
     */
    private fun screenDomain(domain: String, source: Ipv4UdpPacket?): Boolean {
        val host = domain.trimEnd('.').lowercase()
        val orgBlocked = EnterpriseClient.isBlockedHost(host)
        val reason = if (orgBlocked) null else DnsBlocker.check(host)
        val listBlocked = reason != null
        app.vigil.security.traffic.TrafficWatch.dns(host, if (orgBlocked) "Organization policy" else reason?.label, this, source)
        if (orgBlocked) {
            // Apps retry a refused lookup many times a minute. Every one is blocked, but it is reported once per host per hour.
            val now = System.currentTimeMillis()
            val last = orgBlockReported[host] ?: 0L
            if (now - last > 3_600_000L) {
                if (orgBlockReported.size > 500) orgBlockReported.clear()
                orgBlockReported[host] = now
                EventLog.add(EventKind.LINK, Severity.HIGH, "DNS lookup blocked: $host", "This host is on your organization's shared blocklist.", host, 0.7f)
                Notifier.alert(this, "Network guard blocked a lookup", "$host is on your organization's blocklist.", Severity.HIGH, route = "vpn")
            }
        } else if (listBlocked) {
            blockedCount.value = blockedCount.value + 1
            runCatching { app.vigil.security.traffic.TrafficWatch.blockedLookup(this, reason, host, source) }
        }
        return orgBlocked || listBlocked
    }

    companion object {
        const val ACTION_STOP = "app.vigil.security.vpnguard.STOP"
        /** Try again now, for example after the person changed Private DNS. */
        const val ACTION_CHECK = "app.vigil.security.vpnguard.CHECK"
        // FIX: Changed from 42 to avoid collision with CallAudioService which also uses 42.
        private const val NOTIF_ID = app.vigil.security.core.NoticeIds.NETWORK_GUARD
        private const val TUNNEL_ADDRESS = "10.19.19.2"
        private const val DNS_ADDRESS = "10.19.19.1"
        private const val TICK_MS = 15 * 60_000L
        private const val LOCKDOWN_MS = 30_000L

        /** What the guard is really doing, in detail. */
        val status = MutableStateFlow(GuardStatus(GuardState.OFF))
        /** True only while lookups are proven to pass through the guard (see [SelfCheck]). Not the same as "switched on". */
        val isActive = MutableStateFlow(false)
        /** Why the last start attempt failed ("" if it did not). */
        val lastError = MutableStateFlow("")
        /** Lookups refused since the app process started. */
        val blockedCount = MutableStateFlow(0)

        /** True while the guard holds Android's one VPN slot, proven or not. */
        @Volatile var holdsVpn = false
            private set

        fun start(ctx: Context) {
            Prefs.vpnGuardEnabled = true
            androidx.core.content.ContextCompat.startForegroundService(ctx, Intent(ctx, LocalVpnService::class.java))
        }
    }
}
