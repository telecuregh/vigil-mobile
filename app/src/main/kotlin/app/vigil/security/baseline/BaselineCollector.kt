package app.vigil.security.baseline

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import android.provider.Telephony
import android.telecom.TelecomManager
import android.view.accessibility.AccessibilityManager
import app.vigil.security.privacy.PermissionAuditor
import app.vigil.security.vpnguard.NetworkFilter
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.text.DateFormat
import java.util.concurrent.ConcurrentHashMap
import javax.security.auth.x500.X500Principal

/**
 * Reads each facet of the phone with the API Android offers for it. Every facet is read on its own: when one cannot be
 * read (Android refuses, the phone lacks the feature, an API fails) it is reported as unavailable with the reason, and
 * the others are unaffected. Nothing here guesses: a value that could not be read is left out, never filled in.
 *
 * What an ordinary app can and cannot read (checked against the Android source for API 29 to 36):
 *  - App list, versions, signing certificates, installer: PackageManager, with QUERY_ALL_PACKAGES on Android 11+.
 *  - Enabled accessibility services, notification readers: Settings.Secure keys Android keeps readable.
 *  - Device admins, default texting and phone app, user-installed certificates: public APIs, no permission.
 *  - "Install unknown apps", "display over other apps", VPN approval: the per-app switches (AppOps) are readable.
 *  - Private DNS mode and server, USB and wireless debugging: Settings.Global keys Android keeps readable.
 *  - Which app is the always-on VPN: readable on Android 10 and 11. From Android 12 the key is not on Android's
 *    readable list, so the read is refused; the item is then left out and the facet says so. Whether "block
 *    connections without VPN" is on stays readable.
 *  - Which app owns a connected VPN: never readable for another app, so only "a VPN is connected" is noted.
 * Every read is attempted and judged by what the phone answers, not by its version number, so a phone that behaves
 * differently from the Android source is still reported truthfully.
 */
internal object BaselineCollector {
    /** Facets that cost a setting read or a short list. */
    val QUICK: Set<Facet> = setOf(
        Facet.ACCESSIBILITY, Facet.DEVICE_ADMIN, Facet.NOTIFICATION_LISTENER, Facet.DEFAULT_SMS, Facet.DEFAULT_DIALER,
        Facet.VPN, Facet.PRIVATE_DNS, Facet.CA_CERTS, Facet.USB_DEBUG,
    )
    /** Facets built from one pass over every installed app. */
    val APP_BASED: Set<Facet> = setOf(Facet.APPS, Facet.INSTALL_SOURCES, Facet.OVERLAY)

    /**
     * Raise this whenever a change here alters what an unchanged phone reads as (a key format, a tracked attribute, a
     * new sensitive-power code). The engine then replaces the stored snapshot quietly instead of reporting the
     * difference as drift.
     */
    const val SHAPE = 1

    private const val REFUSED = "Android does not let apps read this on this phone."
    private const val OP_INSTALL = "android:request_install_packages"
    private const val OP_VPN = "android:activate_vpn"
    private const val OP_PLATFORM_VPN = "android:activate_platform_vpn"
    private const val PERM_OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
    private const val PERM_INSTALL = "android.permission.REQUEST_INSTALL_PACKAGES"
    /** PermissionAuditor's permission groups that count as sensitive here; their ids are the codes in [Policy.RISKY_LABELS]. */
    private val RISKY_GROUPS = setOf("sms", "phone", "contacts", "location", "mic", "camera")

    fun collect(ctx: Context, facets: Set<Facet>, reason: String, callEndedAt: Long = 0L, now: Long = System.currentTimeMillis()): Observation {
        val app = ctx.applicationContext
        val readings = LinkedHashMap<Facet, Reading>()
        val facts = Facts(app)
        if (facets.any { it in APP_BASED }) {
            // One pass feeds three facets. If the pass itself fails all three are unavailable; otherwise each is built alone.
            var scan: AppScan? = null
            var problem: Throwable? = null
            try { scan = AppScan(app, facts) } catch (t: Throwable) { problem = t }
            for (f in APP_BASED) if (f in facets) {
                val s = scan
                readings[f] = if (s == null) failed(problem ?: IllegalStateException()) else read {
                    when (f) { Facet.APPS -> s.apps(); Facet.OVERLAY -> s.overlay(); else -> s.installSources() }
                }
            }
        }
        for (f in facets) if (f !in APP_BASED) readings[f] = read {
            when (f) {
                Facet.ACCESSIBILITY -> accessibility(app, facts)
                Facet.DEVICE_ADMIN -> deviceAdmins(app, facts)
                Facet.NOTIFICATION_LISTENER -> notificationListeners(app, facts)
                Facet.DEFAULT_SMS -> defaultSms(app, facts)
                Facet.DEFAULT_DIALER -> defaultDialer(app, facts)
                Facet.VPN -> vpn(app, facts)
                Facet.PRIVATE_DNS -> privateDns(app)
                Facet.CA_CERTS -> userCertificates()
                else -> debugging(app)
            }
        }
        return Observation(now, reason, Build.FINGERPRINT.orEmpty(), readings, SHAPE, callEndedAt)
    }

    private inline fun read(block: () -> Reading): Reading = try { block() } catch (t: Throwable) { failed(t) }

    /** The reason is shown to the person, so it names what happened without pretending to know more. */
    private fun failed(t: Throwable): Reading = when (t) {
        is SecurityException -> Reading.Unavailable(REFUSED)
        else -> Reading.Unavailable("ShieldLark could not read this on this phone (${t.javaClass.simpleName}).")
    }

    /**
     * True when the per-app switch named [op] is set to "allowed" for that app. Throws for a switch this version of
     * Android does not know, which makes the facet unavailable instead of silently empty.
     */
    @Suppress("DEPRECATION")
    private fun switchedOn(ops: AppOpsManager, op: String, uid: Int, pkg: String): Boolean =
        ops.unsafeCheckOpNoThrow(op, uid, pkg) == AppOpsManager.MODE_ALLOWED

    // ---- facts about an app, shared by every facet ----

    private val labels = ConcurrentHashMap<String, String>()

    private class Facts(private val ctx: Context) {
        val pm: PackageManager = ctx.packageManager
        private val cache = HashMap<String, Map<String, String>>()
        private val infos = HashMap<String, ApplicationInfo?>()

        fun info(pkg: String): ApplicationInfo? = infos.getOrPut(pkg) {
            try {
                if (Build.VERSION.SDK_INT >= 33) pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
                else @Suppress("DEPRECATION") pm.getApplicationInfo(pkg, 0)
            } catch (_: PackageManager.NameNotFoundException) { null }
        }

        fun label(pkg: String, ai: ApplicationInfo? = info(pkg), version: Long = 0): String {
            ai ?: return pkg
            // Loading a label opens the app's resources, so it is done once per app version and language.
            val key = "$pkg|$version|${ctx.resources.configuration.locales.toLanguageTags()}"
            return labels.getOrPut(key) { runCatching { pm.getApplicationLabel(ai).toString().trim() }.getOrDefault("").ifEmpty { pkg } }
        }

        fun installer(pkg: String): String = try {
            (if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName
            else @Suppress("DEPRECATION") pm.getInstallerPackageName(pkg)).orEmpty()
        } catch (_: PackageManager.NameNotFoundException) { "" } catch (_: IllegalArgumentException) { "" }

        /** Where the app came from: built in or not, and who installed it. Used by the severity rules of every facet. */
        fun origin(pkg: String, ai: ApplicationInfo? = info(pkg)): Map<String, String> = cache.getOrPut(pkg) {
            val system = ai != null && (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val installer = if (ai == null) "" else installer(pkg)
            buildMap {
                put(Attr.SYSTEM, if (system) "1" else "0")
                put(Attr.INSTALLER, installer)
                if (!system && installer.isNotEmpty() && installer !in Policy.KNOWN_STORES) put(Attr.INSTALLER_LABEL, label(installer))
            }
        }
    }

    // ---- apps, and the two special accesses read from the same pass ----

    private class AppScan(ctx: Context, private val facts: Facts) {
        private val pm = facts.pm
        private val own = ctx.packageName
        private val ops: AppOpsManager = ctx.getSystemService(AppOpsManager::class.java) ?: throw IllegalStateException("no AppOps")
        private val packages: List<PackageInfo>
        private val launchable: Set<String>
        private val declares: Map<String, Set<String>>

        init {
            // From Android 11 the list is filtered unless QUERY_ALL_PACKAGES is held. A filtered list changes for
            // reasons that have nothing to do with installs, so it is not used at all.
            if (Build.VERSION.SDK_INT >= 30 && ctx.checkSelfPermission("android.permission.QUERY_ALL_PACKAGES") != PackageManager.PERMISSION_GRANTED)
                throw SecurityException("app list is filtered")
            packages = installed().filter { it.packageName != own && it.applicationInfo != null }
            launchable = activities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
            // Disabled components are included: what an app declares should not flicker when it switches a component on.
            val all = PackageManager.MATCH_DISABLED_COMPONENTS
            declares = mapOf(
                "accessibility" to services(Intent("android.accessibilityservice.AccessibilityService"), all),
                "notifications" to services(Intent("android.service.notification.NotificationListenerService"), all),
                "vpn" to services(Intent("android.net.VpnService"), all),
                "admin" to receivers(Intent("android.app.action.DEVICE_ADMIN_ENABLED"), all),
            )
        }

        private fun installed(): List<PackageInfo> {
            val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES
            return try { list(flags) } catch (t: SecurityException) { throw t } catch (_: Throwable) {
                // One answer too large for the system to hand over: ask for the names, then for each app alone.
                // If any single app then fails, the whole read fails, because a list with holes would look like removals.
                list(0).map { one(it.packageName, flags) }
            }
        }

        private fun list(flags: Int): List<PackageInfo> =
            if (Build.VERSION.SDK_INT >= 33) pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
            else @Suppress("DEPRECATION") pm.getInstalledPackages(flags)

        private fun one(pkg: String, flags: Int): PackageInfo =
            if (Build.VERSION.SDK_INT >= 33) pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(flags.toLong()))
            else @Suppress("DEPRECATION") pm.getPackageInfo(pkg, flags)

        private fun services(intent: Intent, flags: Int): Set<String> =
            (if (Build.VERSION.SDK_INT >= 33) pm.queryIntentServices(intent, PackageManager.ResolveInfoFlags.of(flags.toLong()))
            else @Suppress("DEPRECATION") pm.queryIntentServices(intent, flags)).mapNotNull { it.serviceInfo?.packageName }.toSet()

        private fun receivers(intent: Intent, flags: Int): Set<String> =
            (if (Build.VERSION.SDK_INT >= 33) pm.queryBroadcastReceivers(intent, PackageManager.ResolveInfoFlags.of(flags.toLong()))
            else @Suppress("DEPRECATION") pm.queryBroadcastReceivers(intent, flags)).mapNotNull { it.activityInfo?.packageName }.toSet()

        private fun activities(intent: Intent, flags: Int): Set<String> =
            (if (Build.VERSION.SDK_INT >= 33) pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(flags.toLong()))
            else @Suppress("DEPRECATION") pm.queryIntentActivities(intent, flags)).mapNotNull { it.activityInfo?.packageName }.toSet()

        fun apps(): Reading {
            val items = packages.map { pi ->
                val ai = pi.applicationInfo!!
                val pkg = pi.packageName
                val origin = facts.origin(pkg, ai)
                val requested = pi.requestedPermissions?.toSet().orEmpty()
                val risky = buildList {
                    for ((code, set) in declares) if (pkg in set) add(code)
                    for (g in PermissionAuditor.GROUPS) if (g.id in RISKY_GROUPS && g.perms.any { it in requested }) add(g.id)
                    if (PERM_OVERLAY in requested) add("overlay")
                    if (PERM_INSTALL in requested) add("install")
                }.sorted()
                val (signer, lineage) = signers(pi)
                Item(pkg, facts.label(pkg, ai, pi.longVersionCode), pkg, buildMap {
                    putAll(origin)
                    put(Attr.VERSION, pi.longVersionCode.toString())
                    pi.versionName?.takeIf { it.isNotBlank() }?.let { put(Attr.VERSION_NAME, it) }
                    put(Attr.SIGNER, signer)
                    if (lineage.isNotEmpty()) put(Attr.LINEAGE, lineage)
                    put(Attr.RISKY, risky.joinToString(","))
                    // Built-in apps without an icon are normal (services, providers); only apps a person added count.
                    put(Attr.HIDDEN, if (origin[Attr.SYSTEM] != "1" && pkg !in launchable) "1" else "0")
                    put(Attr.INSTALLED_AT, pi.firstInstallTime.toString())
                    put(Attr.UPDATED_AT, pi.lastUpdateTime.toString())
                })
            }
            val builtIn = items.count { it.isSystem }
            return Reading.Ok(items, "${items.size - builtIn} installed by you or a store, $builtIn that came with the phone.")
        }

        /**
         * The certificate that signs the app now, and the older ones it proved it may replace. Android returns the
         * history oldest first with the current certificate last. An app signed by several signers at once has no
         * history and cannot change them, so there the whole set is its identity.
         */
        private fun signers(pi: PackageInfo): Pair<String, String> {
            val info = pi.signingInfo ?: return "" to ""
            if (info.hasMultipleSigners()) return info.apkContentsSigners.orEmpty().map { sha256(it.toByteArray()) }.sorted().joinToString("+") to ""
            val history = info.signingCertificateHistory.orEmpty().map { sha256(it.toByteArray()) }
            val current = history.lastOrNull() ?: return "" to ""
            return current to history.dropLast(1).filter { it != current }.joinToString(",")
        }

        /** Same rule as the Privacy dashboard: the person (or the store on their behalf) switched it on for this app. */
        private fun allowed(pi: PackageInfo, permission: String, op: String): Boolean {
            if (pi.requestedPermissions?.contains(permission) != true) return false
            return switchedOn(ops, op, pi.applicationInfo!!.uid, pi.packageName)
        }

        private fun special(permission: String, op: String): Reading = Reading.Ok(
            packages.filter { allowed(it, permission, op) }.map { pi ->
                Item(pi.packageName, facts.label(pi.packageName, pi.applicationInfo, pi.longVersionCode), pi.packageName, facts.origin(pi.packageName, pi.applicationInfo))
            },
        )

        fun overlay(): Reading = special(PERM_OVERLAY, AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW)
        fun installSources(): Reading = special(PERM_INSTALL, OP_INSTALL)
    }

    // ---- services a person switches on in Settings ----

    private fun components(raw: String?): List<ComponentName> = Readings.components(raw).map { (pkg, cls) -> ComponentName(pkg, cls) }

    private fun componentItem(facts: Facts, cn: ComponentName, subtitle: String = ""): Item {
        val pkg = cn.packageName
        return Item(Readings.componentKey(pkg, cn.className), facts.label(pkg), pkg, buildMap {
            putAll(facts.origin(pkg))
            put(Attr.SUBTITLE, subtitle.ifEmpty { cn.className.substringAfterLast('.') })
        })
    }

    private fun accessibility(ctx: Context, facts: Facts): Reading {
        val enabled = try {
            components(Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES))
        } catch (_: SecurityException) {
            // The setting is documented as readable; if a phone refuses it anyway, the accessibility manager knows the same list.
            val am = ctx.getSystemService(AccessibilityManager::class.java) ?: throw SecurityException("no accessibility manager")
            am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .mapNotNull { it.resolveInfo?.serviceInfo }.map { ComponentName(it.packageName, it.name) }
        }
        return Reading.Ok(enabled.map { cn ->
            val name = runCatching {
                (if (Build.VERSION.SDK_INT >= 33) facts.pm.getServiceInfo(cn, PackageManager.ComponentInfoFlags.of(0))
                else @Suppress("DEPRECATION") facts.pm.getServiceInfo(cn, 0)).loadLabel(facts.pm).toString().trim()
            }.getOrDefault("")
            componentItem(facts, cn, name)
        })
    }

    private fun notificationListeners(ctx: Context, facts: Facts): Reading =
        Reading.Ok(components(Settings.Secure.getString(ctx.contentResolver, "enabled_notification_listeners")).map { componentItem(facts, it) })

    private fun deviceAdmins(ctx: Context, facts: Facts): Reading {
        val dpm = ctx.getSystemService(DevicePolicyManager::class.java)
            ?: return Reading.Unavailable("This phone has no device admin feature.")
        return Reading.Ok(dpm.activeAdmins.orEmpty().map { cn ->
            val role = when {
                runCatching { dpm.isDeviceOwnerApp(cn.packageName) }.getOrDefault(false) -> "Manages the whole phone (device owner)"
                runCatching { dpm.isProfileOwnerApp(cn.packageName) }.getOrDefault(false) -> "Manages this profile (profile owner)"
                else -> ""
            }
            componentItem(facts, cn, role)
        })
    }

    // ---- default apps ----

    private fun holder(facts: Facts, label: String, pkg: String?): Reading {
        val p = pkg.orEmpty()
        return Reading.Ok(listOf(Item(Policy.DEFAULT_KEY, label, p, buildMap {
            put(Attr.VALUE, p)
            if (p.isNotEmpty()) { put(Attr.VALUE_LABEL, facts.label(p)); putAll(facts.origin(p)) }
        })))
    }

    private fun defaultSms(ctx: Context, facts: Facts): Reading =
        holder(facts, "Default texting app", Telephony.Sms.getDefaultSmsPackage(ctx))

    private fun defaultDialer(ctx: Context, facts: Facts): Reading {
        val telecom = ctx.getSystemService(TelecomManager::class.java)
            ?: return Reading.Unavailable("This phone has no phone-call service.")
        return holder(facts, "Default phone app", telecom.defaultDialerPackage)
    }

    // ---- VPN ----

    private fun vpn(ctx: Context, facts: Facts): Reading {
        val pm = facts.pm
        val ops = ctx.getSystemService(AppOpsManager::class.java) ?: throw IllegalStateException("no AppOps")
        if (Build.VERSION.SDK_INT >= 30 && ctx.checkSelfPermission("android.permission.QUERY_ALL_PACKAGES") != PackageManager.PERMISSION_GRANTED)
            throw SecurityException("app list is filtered")
        // Android records the person's "allow this app to set up a VPN" answer as a per-app switch. That switch is what
        // makes an app a VPN app on this phone, whether or not it is connected right now.
        val vpnOps = if (Build.VERSION.SDK_INT >= 30) listOf(OP_VPN, OP_PLATFORM_VPN) else listOf(OP_VPN)
        val apps = if (Build.VERSION.SDK_INT >= 33) pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
            else @Suppress("DEPRECATION") pm.getInstalledApplications(0)
        val items = ArrayList<Item>()
        for (ai in apps) {
            if (vpnOps.none { switchedOn(ops, it, ai.uid, ai.packageName) }) continue
            items += Item(Policy.VPN_APP_PREFIX + ai.packageName, facts.label(ai.packageName, ai), ai.packageName, facts.origin(ai.packageName, ai))
        }
        val notes = ArrayList<String>()
        // Whether a VPN is connected, and whether it is Vigil's own. Android lets only one VPN run at a time, and while
        // another app is the always-on VPN it does not let Vigil's start, so "Vigil's VPN is up" also tells whose kill
        // switch "Block connections without VPN" is on a phone that hides the always-on app's name (Android 12+).
        val oursUp = runCatching { NetworkFilter.now().holdsVpn }.getOrDefault(false)
        var alwaysOurs = false
        try {
            val always = Settings.Secure.getString(ctx.contentResolver, "always_on_vpn_app").orEmpty()
            alwaysOurs = always == ctx.packageName
            items += Item(Policy.VPN_ALWAYS_ON, "Always-on VPN", always, buildMap {
                put(Attr.VALUE, always)
                if (always.isNotEmpty()) { put(Attr.VALUE_LABEL, facts.label(always)); putAll(facts.origin(always)) }
            })
        } catch (_: SecurityException) {
            notes += "This version of Android does not let apps see which VPN is set to always-on."
        }
        try {
            val lockdown = Settings.Secure.getInt(ctx.contentResolver, "always_on_vpn_lockdown", 0) == 1
            items += Item(Policy.VPN_LOCKDOWN, "Block connections without VPN", "", buildMap {
                put(Attr.VALUE, onOff(lockdown)); put(Attr.VALUE_LABEL, onOff(lockdown))
                // The switch itself names no app. Marked when it can only be Vigil's own kill switch, which Vigil's VPN
                // screen recommends, so following that advice is recorded as a note and not as a risky change.
                if (lockdown && (alwaysOurs || oursUp)) put(Attr.OWN, "1")
            })
        } catch (_: SecurityException) {
            notes += "This phone does not let apps see whether \"Block connections without VPN\" is on."
        }
        runCatching {
            val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return@runCatching
            @Suppress("DEPRECATION")
            val connected = cm.allNetworks.any { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
            val ours = NetworkFilter.now().holdsVpn
            notes.add(0, when {
                !connected -> "No VPN is connected right now."
                ours -> "ShieldLark's own VPN is connected right now."
                else -> "A VPN that is not ShieldLark's is connected right now. Android does not tell apps which app runs it."
            })
        }
        return Reading.Ok(items, notes.joinToString(" "))
    }

    // ---- private DNS ----

    private fun privateDns(ctx: Context): Reading {
        val value = try {
            Readings.privateDns(
                Settings.Global.getString(ctx.contentResolver, "private_dns_mode"),
                Settings.Global.getString(ctx.contentResolver, "private_dns_specifier"))
        } catch (_: SecurityException) {
            // The public route: what the connected network is using. It cannot tell "off" from "not connected",
            // so it only answers when it is sure.
            val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: throw SecurityException("no connectivity manager")
            val lp = cm.activeNetwork?.let { cm.getLinkProperties(it) } ?: return Reading.Unavailable(REFUSED)
            val host = lp.privateDnsServerName?.trim()?.lowercase()
            when {
                !host.isNullOrEmpty() -> Policy.DNS_HOST + host
                lp.isPrivateDnsActive -> "automatic"
                else -> return Reading.Unavailable(REFUSED)
            }
        }
        return Reading.Ok(listOf(Item(Policy.DNS_KEY, "Private DNS", "", mapOf(Attr.VALUE to value, Attr.VALUE_LABEL to Readings.privateDnsLabel(value)))))
    }

    // ---- certificates a person or an app added ----

    private fun userCertificates(): Reading {
        // Android's own list of trusted certificates. Entries named "user:" were added on this phone; "system:" ones
        // came with Android and change with system updates, so they are not part of this facet.
        val store = KeyStore.getInstance("AndroidCAStore")
        store.load(null, null)
        val items = ArrayList<Item>()
        for (alias in store.aliases()) {
            if (!alias.startsWith("user:")) continue
            val cert = store.getCertificate(alias) as? X509Certificate ?: throw IllegalStateException("unreadable certificate")
            val issuer = name(cert.issuerX500Principal)
            val expires = DateFormat.getDateInstance(DateFormat.MEDIUM).format(cert.notAfter)
            items += Item(sha256(cert.encoded), name(cert.subjectX500Principal), "", mapOf(Attr.SUBTITLE to "issued by $issuer, expires $expires"))
        }
        return Reading.Ok(items)
    }

    private fun name(p: X500Principal): String = Readings.certificateName(p.getName(X500Principal.RFC2253))

    // ---- debugging ----

    private fun onOff(on: Boolean) = if (on) "on" else "off"

    private fun debugging(ctx: Context): Reading {
        val cr = ctx.contentResolver
        fun flag(key: String, label: String, on: Boolean) = Item(key, label, "", mapOf(Attr.VALUE to onOff(on), Attr.VALUE_LABEL to onOff(on)))
        val items = ArrayList<Item>()
        items += flag(Policy.USB, "USB debugging", Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1)
        items += flag(Policy.USB_DEVELOPER, "Developer options", Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1)
        var note = ""
        if (Build.VERSION.SDK_INT >= 30) {
            try { items += flag(Policy.USB_WIRELESS, "Wireless debugging", Settings.Global.getInt(cr, "adb_wifi_enabled", 0) == 1) }
            catch (_: SecurityException) { note = "This phone does not let apps see whether wireless debugging is on." }
        }
        return Reading.Ok(items, note)
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
