package app.vigil.security.ai

import android.Manifest
import android.annotation.SuppressLint
import android.app.KeyguardManager
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.usb.UsbManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import app.vigil.security.baseline.CareReading
import app.vigil.security.core.*
import app.vigil.security.email.EmailOAuthManager
import app.vigil.security.email.ImapMail
import app.vigil.security.email.MailSignIn
import app.vigil.security.license.Licensing
import app.vigil.security.voice.spokenWordsOf

/** Local snapshot. Never feed peripheral names, mailbox addresses or message bodies to the planner. */
internal object PhoneCheckup {
    const val SOURCE = "Phone checkup"
    private val query = Regex("""(?:(?:what is|whats|what devices are|show me (?:everything|all devices)) connected to (?:my phone|this phone|vigil|you)|(?:show|list)(?: me)? (?:my )?connected devices|(?:run |do )?(?:a )?(?:full )?phone checkup|(?:check|review) (?:my|this) phone(?: and tell me what to fix first)?)(?: right now| now)?""")
    fun requested(input: String, followUp: Boolean): Boolean {
        if (input.length > 120 || '\n' in input) return false
        val words = spokenWordsOf(input).removePrefix("hey vigil ").removePrefix("vigil ").removePrefix("please ")
        return query.matches(words) || followUp && words in setOf("check again", "refresh", "what should i fix first", "whats the priority")
    }

    private fun network(ctx: Context): String {
        val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return "I couldn’t check your network"
        val current = cm.activeNetwork ?: return "Your phone has no active default network"
        val caps = cm.getNetworkCapabilities(current) ?: return "I couldn’t check your network"
        val kinds = listOf(NetworkCapabilities.TRANSPORT_WIFI to "Wi-Fi", NetworkCapabilities.TRANSPORT_CELLULAR to "Mobile data",
            NetworkCapabilities.TRANSPORT_ETHERNET to "Ethernet", NetworkCapabilities.TRANSPORT_VPN to "VPN",
            NetworkCapabilities.TRANSPORT_BLUETOOTH to "Bluetooth").filter { caps.hasTransport(it.first) }
        val link = kinds.joinToString(" and ") { it.second }.ifBlank { "another network" }
        return "You’re using $link" + if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) ""
            else ", but Android hasn’t verified internet access"
    }

    @SuppressLint("MissingPermission")
    private fun bluetooth(ctx: Context): String {
        val adapter = ctx.getSystemService(BluetoothManager::class.java)?.adapter ?: return "Bluetooth isn’t available"
        if (Build.VERSION.SDK_INT >= 31 && ctx.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED)
            return "I need Nearby devices permission to check Bluetooth"
        if (!adapter.isEnabled) return "Bluetooth is off"
        val profiles = listOf(BluetoothProfile.HEADSET to "calls", BluetoothProfile.A2DP to "media", BluetoothProfile.GATT to "low energy")
        val active = profiles.filter { adapter.getProfileConnectionState(it.first) == BluetoothProfile.STATE_CONNECTED }
        return if (active.isEmpty()) "Bluetooth is on, but Android reports no call, media or low energy connection"
            else "Bluetooth is connected for " + active.joinToString { it.second }
    }

    data class Next(val words: String, val route: String)
    fun priority(warnings: Int?, gaps: List<FeatureHealth.Item>?, lapsed: Int?, lowMemory: Boolean?): Next {
        val first = gaps?.firstOrNull()
        return when {
            warnings == 1 -> Next("I found one warning in the last hour. I’d check that first.", "log")
            warnings != null && warnings > 1 -> Next("I found $warnings warnings in the last hour. I’d review those first.", "log")
            lapsed != null && lapsed > 0 -> Next("Reconnect your email so ShieldLark can check new mail.", "email")
            first != null -> Next(when (first.state) {
                FeatureHealth.State.REQUIRES_PERMISSION -> "I’d start by reviewing the permissions for ${first.name}."
                FeatureHealth.State.BLOCKED -> "${first.name} is blocked. I’d check why first."
                FeatureHealth.State.UNAVAILABLE -> "${first.name} isn’t available on this phone."
                else -> "I’d start with the warning in ${first.name}."
            }, first.route)
            lowMemory == true -> Next("Android reports low memory. Close unused apps and check again.", "protect")
            warnings == null || gaps == null -> Next("Some checks were unavailable. Review protection access first.", "protect")
            else -> Next("No urgent issue stood out in these checks. This isn’t a full device scan.", "protect")
        }
    }

    fun answer(ctx: Context, question: String = ""): Answer {
        if (ctx.getSystemService(KeyguardManager::class.java)?.isDeviceLocked != false)
            return Answer(SOURCE, "Unlock your phone to run a checkup.")
        val now = System.currentTimeMillis()
        val care = runCatching { CareReading.read(ctx) }.getOrNull()
        val warnings = runCatching { EventLog.reviewEvents()?.let { events ->
            UpdateReview.current(events).count { it.ts in (now - 3_600_000L)..now && it.severity >= Severity.MEDIUM }
        } }.getOrNull()
        val gaps = runCatching { PersonalAi.priority(PersonalAi.health(ctx)).distinctBy { it.route } }.getOrNull()
        val mailAllowed = Licensing.has(Licensing.Feature.EMAIL)
        val mail = if (!mailAllowed) null else runCatching {
            val accounts = ImapMail.accounts(ctx).map { it.email } + EmailOAuthManager.accounts(ctx).map { it.email }
            val expired = MailSignIn.lapsed(ctx)
            accounts.size to accounts.count { it.lowercase() in expired }
        }.getOrNull()
        val next = priority(warnings, gaps, mail?.second, care?.lowMemory)
        val network = runCatching { network(ctx) }.getOrDefault("I couldn’t check your network")
        val radio = runCatching { bluetooth(ctx) }.getOrDefault("I couldn’t check Bluetooth")
        val usb = runCatching { ctx.getSystemService(UsbManager::class.java).deviceList.size }.getOrNull()
        val lines = listOf(
            next.words, "", "Connections · ${PersonalAi.time(now)}",
            network, radio, "USB devices visible to Android · ${usb ?: "Unknown"}",
            when { !mailAllowed -> "Email protection · Plan required"
                mail == null -> "Mail account status unavailable"
                else -> "Mail accounts set up · ${mail.first} · Sign in again · ${mail.second}" },
            "", "Phone and protection",
            "Battery · ${care?.battery?.let { "$it%" } ?: "Unknown"}" + if (care?.plugged == true) " · Plugged in" else "",
            "Free storage · ${care?.freeMB?.let { "%.1f GB".format(it / 1000.0) } ?: "Unknown"}",
            "Warnings in the last hour · ${warnings ?: "Unknown"}",
            "Protection areas needing attention · ${gaps?.size ?: "Unknown"}"
        ) + gaps.orEmpty().take(3).map { "• ${it.name} · ${PersonalAi.label(it.state)}" }
        val usbSummary = when (usb) {
            null -> "I couldn’t check USB."
            0 -> "I don’t see any USB devices."
            1 -> "I see one USB device."
            else -> "I see $usb USB devices."
        }
        val connections = "$network. $radio. $usbSummary"
        val focus = spokenWordsOf(question)
        val summary = when {
            "connected" in focus -> connections
            "fix first" in focus || "priority" in focus -> next.words
            else -> "${next.words} $connections"
        }
        return Answer(SOURCE, lines.joinToString("\n"), next.route,
            note = "Only connections Android exposes are shown. Say “check again” for a fresh reading.",
            spoken = summary)
    }
}
