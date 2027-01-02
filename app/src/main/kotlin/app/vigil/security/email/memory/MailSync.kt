package app.vigil.security.email.memory

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Prefs
import app.vigil.security.edition.Edition
import app.vigil.security.license.Licensing
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlin.concurrent.withLock
import kotlinx.coroutines.withContext
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock

/** Keeps what Vigil remembers of every connected mailbox up to date. The phone talks to the mail provider directly; nothing goes to Vigil's server. */
internal object MailSync {
    /** Goes up whenever something was learned, so screens redraw. */
    val changed = MutableStateFlow(0)
    /** Mailboxes that could not be read the last time, by address. */
    val failed = MutableStateFlow<Map<String, String>>(emptyMap())
    val reading = MutableStateFlow(false)
    private val locks = java.util.concurrent.ConcurrentHashMap<String, ReentrantLock>()

    fun allowed(ctx: Context): Boolean = Edition.FULL && Licensing.has(Licensing.Feature.EMAIL) && Prefs.mailMemory
    fun ready(ctx: Context): Boolean = allowed(ctx) && MailBoxes.accounts(ctx).isNotEmpty()

    /**
     * The newest emails of every mailbox, all at the same time. [waitMs]: how long to wait for slow ones; they finish on
     * their own. Returns the mailboxes that did not answer in time.
     */
    fun refresh(ctx: Context, waitMs: Long): List<String> {
        if (!ready(ctx)) return emptyList()
        val accounts = MailBoxes.accounts(ctx)
        val pool = Executors.newFixedThreadPool(accounts.size.coerceIn(1, 6)) { r -> Thread(r, "vigil-mail").apply { isDaemon = true } }
        val runs = accounts.map { a -> a to pool.submit { account(ctx, a, 0) } }
        pool.shutdown()
        val end = System.nanoTime() + waitMs * 1_000_000
        val late = runs.filter { (_, f) -> runCatching { f.get((end - System.nanoTime()).coerceAtLeast(1), TimeUnit.NANOSECONDS) }.isFailure }.map { it.first }
        return (late + failed.value.keys).distinct()
    }

    /** Newest first, then older mail until [budgetMs] is used up. True when every mailbox has been read to its beginning. */
    fun learn(ctx: Context, budgetMs: Long): Boolean {
        if (!ready(ctx)) return true
        val accounts = MailBoxes.accounts(ctx)
        MailStore.get(ctx).keepOnly(accounts)
        reading.value = true
        try {
            val p = ctx.getSharedPreferences("vigil_email_sync", Context.MODE_PRIVATE)
            if (p.getInt("mail_rules", 1) < RULES) { MailStore.get(ctx).recheckRisky(); p.edit().putInt("mail_rules", RULES).apply() }
            val end = System.currentTimeMillis() + budgetMs
            accounts.forEachIndexed { i, a -> account(ctx, a, ((end - System.currentTimeMillis()) / (accounts.size - i)).coerceAtLeast(1)) }
            MailStore.get(ctx).trim()
            whoWrites(ctx)
        } finally { reading.value = false; changed.value++ }
        // Older mail than the newest 20,000 would be thrown away again.
        return MailStore.get(ctx).count() >= MailStore.MAX || accounts.all { it in failed.value || MailStore.get(ctx).known(it).complete }
    }

    /** Who normally writes to this person, from their own mail, so that real senders are known as such. */
    private fun whoWrites(ctx: Context) {
        val seen = ArrayList<app.vigil.security.email.FamiliarSenders.Learned>()
        fun domain(a: String) = app.vigil.security.ml.UrlFeaturizer.siteOf(a.substringAfterLast('@', "").trimEnd('>', ' ').lowercase())
        MailStore.get(ctx).each { m ->
            if (m.sent) Regex("[\\w.+-]+@[\\w.-]+").findAll(m.to).forEach { seen += app.vigil.security.email.FamiliarSenders.Learned(domain(it.value), m.at, true, false) }
            else seen += app.vigil.security.email.FamiliarSenders.Learned(domain(m.address), m.at, false, m.risk > 0)
        }
        app.vigil.security.email.FamiliarSenders.learn(ctx, seen)
    }

    private val cleanup = Executors.newSingleThreadExecutor()
    /** Outlive the settings screen and purge only once an outstanding read has released its lock. */
    fun forget(ctx: Context, account: String) {
        val app = ctx.applicationContext
        cleanup.execute {
            CrashReporter.guard("MailSync.forget") {
                locks.getOrPut(account.lowercase()) { ReentrantLock() }.withLock {
                    MailStore.get(app).forget(account)
                    failed.update { it - account }
                    changed.value++
                }
            }
        }
    }

    private fun account(ctx: Context, account: String, olderMs: Long) {
        val lock = locks.getOrPut(account.lowercase()) { ReentrantLock() }
        if (!lock.tryLock(if (olderMs == 0L) 5 else 60, TimeUnit.SECONDS)) return
        try {
            fun connected() = allowed(ctx) && MailBoxes.accounts(ctx).any { it.equals(account, true) }
            if (!connected()) return
            val boxes = MailBoxes.open(ctx, account)
            try {
                val store = MailStore.get(ctx)
                val available = boxes.filter { b ->
                    if (!connected()) return
                    try {
                        newest(store, b)
                        true
                    } catch (e: MissingArchive) {
                        // Some accounts have no archive. If one disappeared, retain it as stale.
                        if (store.place(b.box) != null) throw e
                        false
                    }
                }
                val end = System.currentTimeMillis() + olderMs
                if (olderMs > 0) for (b in available) while (System.currentTimeMillis() < end && store.count() < MailStore.MAX) {
                    if (!connected()) return
                    if (!older(store, b)) break
                }
            } finally { boxes.forEach { runCatching { it.close() } } }
            failed.update { it - account }
        } catch (t: Throwable) {
            failed.update { it + (account to (t.message ?: t.javaClass.simpleName)) }
            if (t !is java.io.IOException && t !is javax.mail.MessagingException && t !is IllegalStateException) CrashReporter.recordCaught("MailSync", t)
        } finally { lock.unlock(); changed.value++ }
    }

    /** The newest page: new emails in, deleted ones out, read marks brought up to date. */
    internal fun newest(store: MailMemory, b: MailBox) {
        val page = b.refs(null)
        val known = store.times(b.box, page.map { it.id })
        val place = store.place(b.box)
        if (page.isEmpty()) { store.delete(store.idsAfter(b.box, 0)); store.setPlace(b.account, b.box, MailMemory.Place(null, true)); return }
        val fresh = page.filter { it.id !in known }
        for (part in fresh.chunked(25)) store.put(b.box, b.fetch(part))
        for (r in page) if (r.unread != null && r.id in known) store.mark(r.id, r.unread)
        val times = store.times(b.box, page.map { it.id })
        val oldest = times.values.minOrNull() ?: return
        // A day of slack: servers list by arrival, and that can differ a little from the time on the email.
        val here = page.map { it.id }.toSet()
        store.delete(store.idsAfter(b.box, oldest + 86_400_000L).filter { it !in here })
        // Away for so long that nothing on the page was known: the older part is walked again, skipping what is there.
        if (place == null || known.isEmpty()) store.setPlace(b.account, b.box, MailMemory.Place(b.after(page, oldest), false))
    }

    /** One page further back. False when there is nothing older. */
    internal fun older(store: MailMemory, b: MailBox): Boolean {
        val place = store.place(b.box) ?: return false
        if (place.done || place.cursor == null) return false
        val page = b.refs(place.cursor)
        if (page.isEmpty()) { store.setPlace(b.account, b.box, place.copy(done = true)); return false }
        val known = store.times(b.box, page.map { it.id })
        for (part in page.filter { it.id !in known }.chunked(25)) store.put(b.box, b.fetch(part))
        val oldest = store.times(b.box, page.map { it.id }).values.minOrNull()
        val next = oldest?.let { b.after(page, it) }
        // No step back means the server keeps giving the same page: stop rather than go round.
        store.setPlace(b.account, b.box, if (next == null || next == place.cursor) place.copy(done = true) else MailMemory.Place(next, false))
        changed.value++
        return next != null && next != place.cursor
    }

    // ── In the background ────────────────────────────────────────────────────────

    /** Goes up when the email rules change enough that old judgments should not be kept. */
    private const val RULES = 2
    private const val WORK = "vigil_mail_memory"

    /** Reads older mail bit by bit, on Wi-Fi only: years of mail are a lot of data. */
    fun schedule(ctx: Context, again: Boolean = false) {
        if (!ready(ctx)) return
        try {
            val r = OneTimeWorkRequestBuilder<MailMemoryWorker>()
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.UNMETERED).setRequiresBatteryNotLow(true).build())
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 1, TimeUnit.MINUTES)
                .setInitialDelay(if (again) 20 else 0, TimeUnit.SECONDS).build()
            WorkManager.getInstance(ctx.applicationContext).enqueueUniqueWork(WORK, if (again) ExistingWorkPolicy.APPEND_OR_REPLACE else ExistingWorkPolicy.KEEP, r)
        } catch (e: Throwable) { CrashReporter.recordCaught("MailSync.schedule", e) }
    }

    fun forgetAll(ctx: Context) {
        runCatching { WorkManager.getInstance(ctx.applicationContext).cancelUniqueWork(WORK) }
        MailStore.get(ctx).forgetAll(); failed.value = emptyMap(); changed.value++
    }
}

class MailMemoryWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        try {
            if (!MailSync.learn(applicationContext, 7 * 60_000L)) MailSync.schedule(applicationContext, again = true)
            Result.success()
        } catch (e: Throwable) { CrashReporter.recordCaught("MailMemoryWorker", e); Result.retry() }
    }
}
