package app.vigil.security.vpnguard

import android.content.Context
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.KeystoreCrypto
import app.vigil.security.core.Severity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.util.UUID

/**
 * Encrypted storage and management of VPN server configurations, connection history,
 * split-tunnel preferences, and trusted/untrusted Wi-Fi networks.
 * All sensitive data (private keys, server configs) is AES-256-GCM encrypted via KeystoreCrypto.
 */
object VpnConfigStore {
    private const val KEY_ALIAS = "vigil_vpn_config_key"
    private lateinit var configFile: File
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true; prettyPrint = false }
    @Volatile private var configData: VpnConfigData = VpnConfigData()
    private val lock = Any()

    private val _servers = MutableStateFlow<List<ServerProfile>>(emptyList())
    private val _activeServerId = MutableStateFlow("")
    /** Observable list of imported servers: UIs collect this so they refresh after an import/delete. */
    val serversFlow: StateFlow<List<ServerProfile>> get() = _servers
    /** Observable id of the server the next connection will use. */
    val activeServerIdFlow: StateFlow<String> get() = _activeServerId

    private fun publish() {
        _servers.value = configData.servers.toList()
        _activeServerId.value = configData.activeServerId
    }

    private fun mutate(block: (VpnConfigData) -> VpnConfigData) {
        synchronized(lock) {
            configData = block(configData)
            persist()
            publish()
        }
    }

    fun init(ctx: Context) {
        synchronized(lock) {
            configFile = File(ctx.filesDir, "vpn/config.enc")
            File(ctx.filesDir, "vpn/history.json").delete()   // older versions kept a connection history nobody could see
            configFile.parentFile?.mkdirs()
            load()
            publish()
        }
    }

    // --- Server profiles ---

    fun getServers(): List<ServerProfile> = configData.servers.toList()

    fun getServer(id: String): ServerProfile? = configData.servers.find { it.id == id }

    fun getActiveServer(): ServerProfile? = configData.servers.find { it.id == configData.activeServerId }

    fun setActiveServer(id: String) {
        if (configData.servers.none { it.id == id }) return
        mutate { it.copy(activeServerId = id) }
    }

    fun addServer(profile: ServerProfile): String {
        val id = profile.id.ifEmpty { UUID.randomUUID().toString() }
        val server = profile.copy(id = id)
        mutate { d ->
            d.copy(
                servers = d.servers + server,
                activeServerId = if (d.activeServerId.isEmpty() || d.servers.none { it.id == d.activeServerId }) id else d.activeServerId
            )
        }
        EventLog.add(EventKind.SYSTEM, Severity.INFO, "VPN server added", server.name)
        return id
    }

    fun updateServer(profile: ServerProfile) {
        mutate { d -> d.copy(servers = d.servers.map { if (it.id == profile.id) profile else it }) }
    }

    fun deleteServer(id: String) {
        mutate { d ->
            val remaining = d.servers.filter { it.id != id }
            d.copy(
                servers = remaining,
                activeServerId = if (d.activeServerId == id) remaining.firstOrNull()?.id ?: "" else d.activeServerId
            )
        }
    }

    // --- Import WireGuard .conf ---

    /** Outcome of parsing a .conf: either a profile or a human-readable reason it can't be used. */
    class ImportResult(val profile: ServerProfile?, val error: String?)

    /** Splits "host:port", "[v6]:port", "v4:port" or bare "host" (default port 51820). Null if invalid. */
    fun parseEndpoint(endpoint: String): Pair<String, Int>? {
        val e = endpoint.trim()
        if (e.isEmpty()) return null
        val host: String
        val portText: String?
        if (e.startsWith("[")) {
            val close = e.indexOf(']')
            if (close < 2) return null
            host = e.substring(1, close)
            val rest = e.substring(close + 1)
            portText = when {
                rest.isEmpty() -> null
                rest.startsWith(":") -> rest.substring(1)
                else -> return null
            }
        } else {
            val colons = e.count { it == ':' }
            when {
                colons == 0 -> { host = e; portText = null }
                colons == 1 -> { host = e.substringBefore(':'); portText = e.substringAfter(':') }
                else -> { host = e; portText = null }     // bare IPv6 literal without a port
            }
        }
        if (host.isBlank()) return null
        val port = if (portText == null) 51820 else (portText.toIntOrNull() ?: return null)
        if (port !in 1..65535) return null
        return host to port
    }

    private fun isBase64Key32(v: String): Boolean = try {
        java.util.Base64.getDecoder().decode(v.trim()).size == 32
    } catch (_: IllegalArgumentException) { false }

    private fun isIpLiteral(v: String): Boolean {
        val t = v.trim()
        if (t.isEmpty()) return false
        val v4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
        if (v4.matches(t)) return t.split('.').all { it.toInt() in 0..255 }
        return t.contains(':') && t.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
    }

    private fun isCidr(v: String): Boolean {
        val parts = v.trim().split('/')
        if (parts.size > 2 || !isIpLiteral(parts[0])) return false
        if (parts.size == 1) return true
        val prefix = parts[1].toIntOrNull() ?: return false
        return prefix in 0..(if (parts[0].contains(':')) 128 else 32)
    }

    /**
     * Parse WireGuard `.conf` text. Handles BOMs, CRLF, `#` comments (full-line and trailing), repeated
     * Address/DNS/AllowedIPs lines, DNS lists mixed with search domains, IPv6 endpoints, optional
     * PresharedKey and PersistentKeepalive, and validates that every key is a 32-byte base64 value.
     */
    fun parseWireGuardConf(content: String, name: String = "Imported Server"): ImportResult {
        var privateKey = ""
        val addresses = ArrayList<String>()
        val dnsList = ArrayList<String>()
        var mtu = 0
        var publicKey = ""
        var presharedKey = ""
        var endpoint = ""
        val allowed = ArrayList<String>()
        var keepalive = -1   // -1 = not specified
        var section = ""
        var peers = 0
        var obfuscated = false

        content.removePrefix("\uFEFF").lineSequence().forEach { rawLine ->
            val line = rawLine.substringBefore('#').trim()
            if (line.isEmpty()) return@forEach
            when {
                line.startsWith("[") -> {
                    section = line.trim('[', ']', ' ').lowercase()
                    if (section == "peer") peers++
                }
                else -> {
                    val eq = line.indexOf('=')
                    if (eq <= 0) return@forEach
                    val key = line.substring(0, eq).trim().lowercase()
                    val value = line.substring(eq + 1).trim()
                    when (section) {
                        "interface" -> when (key) {
                            "privatekey" -> privateKey = value
                            "address" -> value.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { addresses.add(it) }
                            "dns" -> value.split(',', ' ').map { it.trim() }.filter { it.isNotEmpty() }.forEach { dnsList.add(it) }
                            "mtu" -> mtu = value.toIntOrNull() ?: 0
                            "jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4" -> obfuscated = true
                        }
                        "peer" -> if (peers == 1) when (key) {      // only the first peer is used
                            "publickey" -> publicKey = value
                            "presharedkey" -> presharedKey = value
                            "endpoint" -> endpoint = value
                            "allowedips" -> value.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { allowed.add(it) }
                            "persistentkeepalive" -> keepalive = if (value.equals("off", true)) 0 else (value.toIntOrNull() ?: 0)
                        }
                    }
                }
            }
        }

        fun fail(msg: String) = ImportResult(null, msg)
        if (obfuscated) return fail("This is an AmneziaWG config (obfuscation parameters). Only standard WireGuard is supported.")
        if (peers == 0) return fail("No [Peer] section found.")
        if (privateKey.isEmpty()) return fail("Missing [Interface] PrivateKey.")
        if (!isBase64Key32(privateKey)) return fail("PrivateKey is not a valid 32-byte base64 key.")
        if (publicKey.isEmpty()) return fail("Missing [Peer] PublicKey.")
        if (!isBase64Key32(publicKey)) return fail("Peer PublicKey is not a valid 32-byte base64 key.")
        if (presharedKey.isNotEmpty() && !isBase64Key32(presharedKey)) return fail("PresharedKey is not a valid 32-byte base64 key.")
        if (endpoint.isEmpty()) return fail("Missing [Peer] Endpoint (a client config needs host:port).")
        if (parseEndpoint(endpoint) == null) return fail("Endpoint \"$endpoint\" is not a valid host:port.")
        if (addresses.isEmpty()) return fail("Missing [Interface] Address.")
        val badAddr = addresses.firstOrNull { !isCidr(it) }
        if (badAddr != null) return fail("Address \"$badAddr\" is not a valid IP/prefix.")
        val badAllowed = allowed.firstOrNull { !isCidr(it) }
        if (badAllowed != null) return fail("AllowedIPs entry \"$badAllowed\" is not a valid CIDR.")

        val profile = ServerProfile(
            name = name,
            endpoint = endpoint.trim(),
            publicKey = publicKey.trim(),
            privateKey = privateKey.trim(),
            presharedKey = presharedKey.trim(),
            localAddress = addresses.joinToString(", "),
            dns = dnsList.filter { isIpLiteral(it) },     // non-IP DNS entries are search domains
            allowedIPs = allowed.ifEmpty { listOf("0.0.0.0/0", "::/0") },
            keepaliveInterval = if (keepalive < 0) 25 else keepalive.coerceIn(0, 65535),   // 25 s keeps mobile NAT mappings alive when unspecified
            mtu = if (mtu in 576..1500) mtu else 0,
        )
        return ImportResult(profile, null)
    }

    /** Parse a .conf into a profile (not yet stored); null if invalid. Use [parseWireGuardConf] for the reason. */
    fun importWireGuardConf(content: String, name: String = "Imported Server"): ServerProfile? {
        val r = try { parseWireGuardConf(content, name) } catch (e: Exception) {
            EventLog.add(EventKind.SYSTEM, Severity.LOW, "Failed to import WireGuard config", e.message ?: "parse error")
            return null
        }
        if (r.profile == null) EventLog.add(EventKind.SYSTEM, Severity.LOW, "Failed to import WireGuard config", r.error ?: "")
        return r.profile
    }



    // --- Split tunneling ---

    fun getSplitTunnelApps(): Set<String> = configData.splitTunnelApps.toSet()

    fun setSplitTunnelApps(apps: Set<String>) {
        mutate { it.copy(splitTunnelApps = apps.toList()) }
    }



    // --- Kill Switch ---

    var killSwitchEnabled: Boolean
        get() = configData.killSwitch
        set(value) { mutate { it.copy(killSwitch = value) } }

    // --- DNS blocking inside the tunnel ---

    var dnsBlockingEnabled: Boolean
        get() = configData.dnsBlocking
        set(value) { mutate { it.copy(dnsBlocking = value) } }

    // --- Auto-connect ---


    // --- Trusted Wi-Fi networks ---







    // --- DNS settings ---

    var customDns: List<String>
        get() = configData.customDns
        set(value) { mutate { it.copy(customDns = value) } }










    // --- Generate local key pair ---

    fun generateKeyPair(): Pair<String, String> {
        val priv = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
        // Clamp per RFC 7748 so the stored private key is already in canonical WireGuard form
        priv[0] = (priv[0].toInt() and 248).toByte()
        priv[31] = (priv[31].toInt() and 127).toByte()
        priv[31] = (priv[31].toInt() or 64).toByte()
        val pub = WireGuardTunnel.publicKeyFor(priv)
        val enc = java.util.Base64.getEncoder()
        return enc.encodeToString(priv) to enc.encodeToString(pub)
    }

    // --- Persistence (encrypted) ---

    private fun persist() {
        if (!::configFile.isInitialized) return
        try {
            val plaintext = json.encodeToString(configData).toByteArray()
            val encrypted = KeystoreCrypto.seal(KEY_ALIAS, plaintext)
            plaintext.fill(0)
            configFile.writeBytes(encrypted)
        } catch (e: Exception) {
            EventLog.add(EventKind.SYSTEM, Severity.MEDIUM, "Failed to save VPN config", e.message ?: "")
        }
    }

    private fun load() {
        if (!::configFile.isInitialized || !configFile.exists()) return
        try {
            val encrypted = configFile.readBytes()
            val plaintext = KeystoreCrypto.open(KEY_ALIAS, encrypted)
            configData = json.decodeFromString(String(plaintext))
            plaintext.fill(0)
        } catch (e: Exception) {
            EventLog.add(EventKind.SYSTEM, Severity.LOW, "VPN config load failed, starting fresh", e.message ?: "")
            configData = VpnConfigData()
        }
    }


}

// --- Data classes ---

@Serializable
data class ServerProfile(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val endpoint: String,               // host:port
    val publicKey: String,              // Base64-encoded peer public key
    val privateKey: String,             // Base64-encoded local private key
    val presharedKey: String = "",       // Base64-encoded optional PSK
    val localAddress: String = "",       // e.g., "10.0.0.2/32"
    val dns: List<String> = listOf("1.1.1.1", "1.0.0.1"),
    val allowedIPs: List<String> = listOf("0.0.0.0/0", "::/0"),
    val keepaliveInterval: Int = 25,
    val mtu: Int = 0,                    // 0 = default (1380)
    val location: String = "",           // display: "US East", "Frankfurt", etc.
    val lastConnected: Long = 0,
    val lastLatencyMs: Int = -1,
)



@Serializable
private data class VpnConfigData(
    val servers: List<ServerProfile> = emptyList(),
    val activeServerId: String = "",
    val splitTunnelApps: List<String> = emptyList(),
    val killSwitch: Boolean = false,
    val dnsBlocking: Boolean = true,
    val customDns: List<String> = emptyList(),
)
