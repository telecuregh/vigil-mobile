package app.vigil.security.iot

import android.app.NotificationManager
import android.content.Context
import android.os.Build
import androidx.work.*
import app.vigil.security.core.*
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.identity.PrivacyActivity
import app.vigil.security.license.Licensing
import java.io.File
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

internal data class HomeSession(val token: String, val connection: HomeWifi)
internal data class HomeStatus(val home: HomeLedger? = null, val loaded: Boolean = false,
    val error: Boolean = false, val message: String = "", val busy: Boolean = false)

/** The optional watch never calls the full device scanner or uploads the inventory. */
internal object HomeGuardian {
    private const val JOB = "vigil_home_check"
    private const val FILE = "smart_home.v1"
    private val checks = Mutex()
    private val state = MutableStateFlow(HomeStatus())
    val status = state.asStateFlow()
    private fun file(ctx: Context) = File(ctx.noBackupFilesDir, FILE)
    private fun allowed() = !PrivacyActivity.paused.value && Licensing.has(Licensing.Feature.IOT_SCANNER)
    private fun active(token: String) = state.value.home?.token == token && !state.value.error && allowed()

    @Synchronized fun load(ctx: Context): HomeLedger? {
        if (!state.value.loaded) {
            state.value = try {
                val home = PrivateRecords(file(ctx)).read { Json.decodeFromString<HomeLedger>(it) }
                HomeStatus(home, loaded = true)
            } catch (_: Exception) { HomeStatus(loaded = true, error = true) }
        }
        return state.value.home
    }

    @Synchronized private fun save(ctx: Context, before: HomeLedger?, after: HomeLedger): Boolean {
        if (state.value.error || state.value.home != before) return false
        try {
            val records = PrivateRecords(file(ctx))
            if (records.read { Json.decodeFromString<HomeLedger>(it) } != before) return false
            records.write(Json.encodeToString(after))
        } catch (_: Exception) {
            state.value = state.value.copy(error = true)
            return false
        }
        state.value = state.value.copy(home = after)
        if (after.history.any { it.review && it !in before?.history.orEmpty() }) {
            runCatching { Notifier.alert(ctx, "Home Guardian", "Review changes to your saved home devices or services.",
                Severity.MEDIUM, route = "iot", id = NoticeIds.HOME_GUARDIAN) }
        }
        return true
    }

    suspend fun enable(ctx: Context, connection: HomeWifi): Boolean {
        if (load(ctx) != null || !allowed() || HomeRadio.current(ctx) != connection) return false
        return enroll(ctx, connection)
    }

    // Do not hold the ledger lock while waiting for Android's network callback.
    @Synchronized private fun enroll(ctx: Context, connection: HomeWifi): Boolean {
        if (state.value.home != null || !allowed()) return false
        val home = HomeLedger(UUID.randomUUID().toString(), connection.key,
            history = listOf(HomeEvent(HomeChange.START, System.currentTimeMillis())))
        if (!save(ctx, null, home)) return false
        runCatching { schedule(ctx) }.onFailure {
            state.value = state.value.copy(message = "Couldn’t schedule checks. Reopen ShieldLark to try again.")
        }
        return true
    }

    @Synchronized fun forget(ctx: Context): Boolean {
        val f = file(ctx)
        if (f.exists() && !f.delete()) return false
        state.value = HomeStatus(loaded = true)
        runCatching { WorkManager.getInstance(ctx).cancelUniqueWork(JOB) }
        dismiss(ctx)
        return true
    }

    private fun dismiss(ctx: Context) {
        runCatching { ctx.getSystemService(NotificationManager::class.java)?.cancel(NoticeIds.HOME_GUARDIAN) }
    }

    @Synchronized fun reviewed(ctx: Context, shown: HomeLedger) {
        if (save(ctx, shown, shown.reviewed())) dismiss(ctx)
    }

    @Synchronized fun notePassword(ctx: Context, shown: HomeLedger, device: HomeDevice, choice: PasswordChoice?): Boolean {
        if (!active(shown.token)) return false
        val updated = shown.notePassword(device, choice, System.currentTimeMillis()) ?: return false
        return save(ctx, shown, updated)
    }

    // Capture both the enrollment and Android network handle before the interactive scan.
    suspend fun session(ctx: Context): HomeSession? {
        val home = load(ctx) ?: return null
        if (!active(home.token)) return null
        return HomeSession(home.token, HomeRadio.current(ctx)?.takeIf { it.key == home.wifi } ?: return null)
    }

    suspend fun record(ctx: Context, session: HomeSession?, devices: List<HomeDevice>) {
        if (session == null || devices.isEmpty() || session != session(ctx)) return
        recordCurrent(ctx, session, devices)
    }

    @Synchronized private fun recordCurrent(ctx: Context, session: HomeSession, devices: List<HomeDevice>) {
        if (!active(session.token)) return
        val home = state.value.home ?: return
        val next = home.inventory(devices, System.currentTimeMillis())
        if (home != next) save(ctx, home, next)
    }

    @Synchronized private fun change(ctx: Context, token: String, update: (HomeLedger) -> HomeLedger) {
        if (!active(token)) return
        val home = state.value.home ?: return
        val next = update(home)
        if (home != next) save(ctx, home, next)
    }

    // Only an enrolled, active home receives local reminders. No inventory is sent.
    fun refreshGuides(ctx: Context, response: kotlinx.serialization.json.JsonObject? = null): SetupCatalog {
        val guides = SetupGuides.load(ctx, response)
        val token = state.value.home?.token ?: return guides
        change(ctx, token) { it.withGuides(guides, System.currentTimeMillis()) }
        return guides
    }

    @Synchronized private fun report(token: String, busy: Boolean, message: String) {
        if (state.value.home?.token == token) state.value = state.value.copy(busy = busy, message = message)
    }

    @Synchronized private fun schedule(ctx: Context) {
        if (state.value.home == null) return
        val work = PeriodicWorkRequestBuilder<HomeCheckWorker>(6, TimeUnit.HOURS)
            .setInitialDelay(6, TimeUnit.HOURS)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()).build()
        WorkManager.getInstance(ctx).enqueueUniquePeriodicWork(JOB, ExistingPeriodicWorkPolicy.KEEP, work)
    }

    suspend fun check(ctx: Context, force: Boolean = false, appOpened: Boolean = false) {
        val home = load(ctx) ?: return
        val token = home.token
        if (!active(token) || !checks.tryLock()) return
        var message = ""
        var started = false
        try {
            if (appOpened) schedule(ctx)
            val now = System.currentTimeMillis()
            if (home.devices.any { now - it.seen > HomeLedger.RETAIN } || home.signals.any { now - it.last > HomeLedger.RETAIN })
                change(ctx, token) { current -> current.copy(
                    devices = current.devices.filter { now - it.seen <= HomeLedger.RETAIN },
                    signals = current.signals.filter { now - it.last <= HomeLedger.RETAIN }) }
            val look = home.lookDue(now, force)
            val catalog = home.catalogDue(now, force)
            if (!look && !catalog) return
            started = true
            report(token, true, "Checking…")
            if (look && Build.VERSION.SDK_INT >= 33) {
                val session = session(ctx)
                if (session == null || session.token != token) {
                    message = "Waiting for Android to confirm your saved Wi-Fi."
                } else {
                    PrivacyActivity.note(PrivacyActivity.Use.HOME)
                    val entries = HomeRadio.advertised(ctx, session.connection) { active(token) }
                    currentCoroutineContext().ensureActive()
                    if (entries == null || session != session(ctx)) {
                        message = "Couldn’t confirm a reading on your saved Wi-Fi."
                    } else {
                        if (entries.isEmpty()) message = "No services responded. Some devices stay quiet."
                        change(ctx, token) { it.observe(entries, System.currentTimeMillis()) }
                    }
                }
            }
            // Only a generic list is fetched, using normal Vigil authentication.
            // The comparison uses the most recent locally saved versions.
            if (catalog && active(token)) {
                PrivacyActivity.note(PrivacyActivity.Use.HOME_CATALOG)
                val list = EnterpriseClient.iotKnownIssues().getOrNull()
                currentCoroutineContext().ensureActive()
                if (active(token)) refreshGuides(ctx, list)
                if (list?.get("firmware") is kotlinx.serialization.json.JsonArray) {
                    val rows = firmwareEntries(list)
                    change(ctx, token) { it.catalog(rows, System.currentTimeMillis()) }
                } else message = "Firmware list unavailable. Previous results kept."
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            message = "Home check interrupted. Try again later."
        } finally {
            if (started) report(token, false, message)
            checks.unlock()
        }
    }
}

class HomeCheckWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        HomeGuardian.check(applicationContext)
        Result.success()
    }
}
