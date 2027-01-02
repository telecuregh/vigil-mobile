package app.vigil.security.vault

import android.content.Context
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import app.vigil.security.BuildConfig
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.license.Licensing
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Decides when the vault syncs and runs one sync at a time, off the main thread: a few seconds after a change, after
 * an unlock, when the vault screen opens, and on "Sync now". Only while the vault is unlocked and the plan includes
 * the vault. A failed sync changes nothing on the phone; it is tried again a few times and then waits for the next
 * of those moments.
 */
object VaultSyncManager {
    private const val AFTER_CHANGE_MS = 3_000L
    private const val OPENED_MIN_GAP_MS = 60_000L
    private val RETRY_MS = longArrayOf(30_000L, 120_000L, 600_000L)
    private const val TICKET_POLL_MS = 3_000L
    private const val JOIN_WAIT_MS = 10 * 60_000L
    /** While the new phone shows its code, waiting counts as using the vault for this long, so a short auto-lock does not end the pairing. */
    private const val JOIN_KEEP_OPEN_MS = 3 * 60_000L
    private const val MAX_CODE_TRIES = 3

    private lateinit var app: Context
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val oneAtATime = Mutex()
    private var waiting: Job? = null
    private var retries = 0
    @Volatile private var lastFinished = 0L
    private val clock = VaultSyncProtocol.Clock({ System.currentTimeMillis() }, { Thread.sleep(it) })
    private val transport by lazy { VaultSyncHttp({ EnterpriseClient.baseUrl() }, { EnterpriseClient.authHeaders(app) }, "ShieldLark/${BuildConfig.VERSION_NAME}") }

    private val _running = MutableStateFlow(false)
    /** True while Vigil is talking to the server about the vault. */
    val running: StateFlow<Boolean> get() = _running

    /** Called by [VaultStore.init]. Cheap and safe to call again. */
    fun attach(ctx: Context) {
        app = ctx.applicationContext ?: ctx
        VaultStore.onLocalChange = { if (VaultStore.syncState.value != null) { reset(); schedule(AFTER_CHANGE_MS) } }
        VaultStore.onUnlocked = { if (VaultStore.syncState.value != null) { reset(); schedule(0) } }
    }

    fun allowed() = Licensing.has(Licensing.Feature.VAULT)

    /** The vault screen came to the front. Does nothing if a sync finished within the last minute. */
    fun vaultOpened() {
        if (VaultStore.syncState.value == null) return
        if (lastFinished != 0L && SystemClock.elapsedRealtime() - lastFinished < OPENED_MIN_GAP_MS) return
        reset(); schedule(0)
    }

    @Synchronized private fun reset() { retries = 0 }

    @Synchronized private fun schedule(afterMs: Long) {
        waiting?.cancel()
        waiting = scope.launch { delay(afterMs); launchSync() }
    }

    /** Not a child of the waiting job: a change made during a sync must not cancel that sync, only follow it. */
    private fun launchSync() { scope.launch { syncNow() } }

    /** One sync, now. Safe to call from any thread; waits its turn if one is already running. */
    suspend fun syncNow(): VaultSyncOutcome = work {
        val outcome = syncHere()
        lastFinished = SystemClock.elapsedRealtime()
        retryAfter(outcome)
        outcome
    }

    private fun syncHere(): VaultSyncOutcome {
        val state = VaultStore.syncState.value ?: return VaultSyncOutcome.NOT_READY
        val problem = when {
            !allowed() -> VaultSyncOutcome.PLAN_REQUIRED
            state.server.isNotEmpty() && state.server != EnterpriseClient.baseUrl() -> VaultSyncOutcome.WRONG_SERVER
            else -> null
        }
        if (problem != null) {
            VaultStore.syncPort.update { it.copy(lastTryAt = System.currentTimeMillis(), lastOutcome = problem.name) }
            return problem
        }
        val outcome = VaultSyncProtocol.sync(VaultStore.syncPort, transport, clock)
        if (outcome == VaultSyncOutcome.GONE || outcome == VaultSyncOutcome.CODE_CHANGED)
            EventLog.add(EventKind.VAULT, Severity.INFO, "Vault sync stopped on this phone", if (outcome == VaultSyncOutcome.GONE) "The copy on the server is gone. Your items are still on this phone." else "The sync code was changed on another phone. Your items are still on this phone.")
        return outcome
    }

    @Synchronized private fun retryAfter(outcome: VaultSyncOutcome) {
        val temporary = outcome == VaultSyncOutcome.OFFLINE || outcome == VaultSyncOutcome.SERVER_ERROR || outcome == VaultSyncOutcome.BUSY || outcome == VaultSyncOutcome.TOO_MANY_REQUESTS
        if (outcome == VaultSyncOutcome.OK) { retries = 0; if ((VaultStore.syncState.value?.attachmentsWaiting ?: 0) > 0 && moreFilesToMove()) schedule(AFTER_CHANGE_MS); return }
        if (!temporary || retries >= RETRY_MS.size || !VaultStore.unlocked.value) return
        schedule(RETRY_MS[retries++])
    }

    private var lastWaiting = -1
    /** A sync moves a limited number of files. Go on while the number still waiting keeps falling; otherwise they wait for another phone. */
    private fun moreFilesToMove(): Boolean {
        val now = VaultStore.syncState.value?.attachmentsWaiting ?: 0
        val go = now > 0 && (lastWaiting < 0 || now < lastWaiting)
        lastWaiting = if (go) now else -1
        return go
    }

    private suspend fun work(block: () -> VaultSyncOutcome): VaultSyncOutcome = withContext(Dispatchers.IO) {
        oneAtATime.withLock {
            _running.value = true
            try { block() }
            catch (e: CancellationException) { throw e }
            catch (e: Exception) { report(e); VaultSyncOutcome.SERVER_ERROR }
            finally { _running.value = false }
        }
    }

    /** Only the kind of error is recorded: messages of parser errors quote what they were reading. */
    private fun report(e: Exception) = CrashReporter.recordCaught("VaultSync", IllegalStateException(e.javaClass.simpleName).apply { stackTrace = e.stackTrace })

    // ---- What the person can do ---------------------------------------------------------------------------------------------

    private fun deviceId() = VaultSyncCrypto.hex(VaultSyncCrypto.randomBytes(8))
    fun deviceName(): String = (runCatching { Settings.Global.getString(app.contentResolver, Settings.Global.DEVICE_NAME) }.getOrNull()?.trim()?.takeIf { it.isNotEmpty() } ?: Build.MODEL.orEmpty().ifEmpty { "Android phone" }).take(40)

    // These run in this object's own scope: leaving the screen half-way must not cut a change of keys in two.
    suspend fun turnOn(): VaultSyncOutcome = finish {
        when {
            !allowed() -> VaultSyncOutcome.PLAN_REQUIRED
            VaultStore.syncState.value != null -> VaultSyncOutcome.OK
            !VaultStore.unlocked.value -> VaultSyncOutcome.NOT_READY
            else -> VaultSyncProtocol.enable(VaultStore.syncPort, transport, clock, deviceId(), deviceName(), EnterpriseClient.baseUrl())
                .also { if (VaultStore.syncState.value != null) log("Vault sync turned on") }
        }
    }

    /** [filesLeft] gets the number of attached files that would be lost for good when the answer is FILES_WAITING. */
    suspend fun changeCode(loseUpTo: Int = 0, filesLeft: (Int) -> Unit = {}): VaultSyncOutcome = finish {
        if (!allowed()) VaultSyncOutcome.PLAN_REQUIRED
        else VaultSyncProtocol.rotate(VaultStore.syncPort, transport, clock, loseUpTo, filesLeft).also { if (it == VaultSyncOutcome.OK) log("Vault sync code changed") }
    }

    /** False when sync could not be turned off here (the vault locked itself meanwhile). */
    suspend fun stopHere(): Boolean = finish {
        if (VaultSyncProtocol.leave(VaultStore.syncPort, transport, clock)) { log("Vault sync turned off on this phone"); VaultSyncOutcome.OK } else VaultSyncOutcome.NOT_READY
    } == VaultSyncOutcome.OK

    suspend fun deleteServerCopy(loseUpTo: Int = 0): VaultSyncProtocol.DeleteResult {
        var result = VaultSyncProtocol.DeleteResult(VaultSyncProtocol.Deleted.FAILED, VaultSyncOutcome.SERVER_ERROR)
        finish {
            result = VaultSyncProtocol.deleteServerCopy(VaultStore.syncPort, transport, loseUpTo)
            if (result.result == VaultSyncProtocol.Deleted.VERIFIED) log("Vault copy deleted from the server")
            result.outcome
        }
        return result
    }

    /** Sends the keys to the phone whose code was scanned. The digits may be shown only after [waitForReceipt] says CONFIRMED. */
    suspend fun offer(publicKey: ByteArray): VaultSyncProtocol.OfferResult {
        var result = VaultSyncProtocol.OfferResult(VaultSyncOutcome.SERVER_ERROR)
        finish {
            result = if (allowed()) VaultSyncProtocol.offer(VaultStore.syncPort, transport, publicKey) else VaultSyncProtocol.OfferResult(VaultSyncOutcome.PLAN_REQUIRED)
            if (result.outcome == VaultSyncOutcome.OK) log("A phone was given the key to this vault's sync")
            result.outcome
        }
        return result
    }

    /**
     * Waits until the new phone has answered with the receipt for this very ticket. Problems with the connection are waited
     * out; [onTrouble] is told about them, on a background thread. Returns WAITING when the time a ticket lives is over without an answer.
     */
    suspend fun waitForReceipt(offer: VaultSyncPairing.Offer, onTrouble: (VaultSyncOutcome?) -> Unit): VaultSyncProtocol.ReceiptResult = withContext(Dispatchers.IO) {
        val started = SystemClock.elapsedRealtime()
        var last = VaultSyncProtocol.ReceiptResult(VaultSyncProtocol.Receipt.WAITING)
        while (SystemClock.elapsedRealtime() - started < JOIN_WAIT_MS) {
            last = VaultSyncProtocol.checkReceipt(transport, offer)
            when (last.receipt) {
                VaultSyncProtocol.Receipt.CONFIRMED, VaultSyncProtocol.Receipt.NOT_OURS -> return@withContext last
                VaultSyncProtocol.Receipt.WAITING -> onTrouble(null)
                VaultSyncProtocol.Receipt.FAILED ->
                    if (last.outcome == VaultSyncOutcome.OFFLINE || last.outcome == VaultSyncOutcome.SERVER_ERROR) onTrouble(last.outcome)
                    else return@withContext last
            }
            if (SystemClock.elapsedRealtime() - started < JOIN_KEEP_OPEN_MS) VaultStore.touch()
            delay(TICKET_POLL_MS)
        }
        VaultSyncProtocol.ReceiptResult(VaultSyncProtocol.Receipt.WAITING)
    }

    private suspend fun finish(block: () -> VaultSyncOutcome): VaultSyncOutcome {
        var out = VaultSyncOutcome.SERVER_ERROR
        scope.launch { out = work(block) }.join()
        return out
    }

    private fun log(title: String) { EventLog.add(EventKind.VAULT, Severity.INFO, title, "") }

    // ---- Joining from this phone ------------------------------------------------------------------------------------------------

    sealed interface Join {
        data object None : Join
        /** Show this code; the other phone scans or types it. */
        class ShowCode(val qrText: String, val typed: String, val problem: VaultSyncOutcome?) : Join
        /** The keys have arrived; telling the other phone so, which it needs before it shows its digits. */
        class Answering(val problem: VaultSyncOutcome?) : Join
        /** The keys have arrived. They are used only after the 6 digits match. */
        class EnterDigits(val wrongTries: Int) : Join
        data object Working : Join
        class Failed(val reason: JoinFailure, val outcome: VaultSyncOutcome = VaultSyncOutcome.OK) : Join
        data object Done : Join
    }
    enum class JoinFailure { TIMED_OUT, ALREADY_USED, NOT_FOR_THIS_PHONE, WRONG_DIGITS, VAULT_LOCKED, NEEDS_PASSWORD, SERVER }

    private val _join = MutableStateFlow<Join>(Join.None)
    val join: StateFlow<Join> get() = _join
    private var joinJob: Job? = null
    private var arrived: VaultSyncPairing.Opened? = null
    private var tries = 0
    private var ownerVerified = false

    /**
     * Shows this phone's code. With anything in the vault, [password] must be the master password, because whoever's phone answers gets
     * all of it. False when it is not; the characters are wiped here.
     */
    suspend fun startJoin(password: CharArray?): Boolean {
        val verified = password != null && withContext(Dispatchers.Default) { try { VaultStore.verifyPassword(password) } finally { password.fill('\u0000') } }
        if (!VaultJoinRules.mayJoin(VaultStore.items.value.size, verified)) return false
        beginJoin(verified)
        return true
    }

    @Synchronized private fun beginJoin(verified: Boolean) {
        endJoin()
        ownerVerified = verified
        if (!allowed()) { _join.value = Join.Failed(JoinFailure.SERVER, VaultSyncOutcome.PLAN_REQUIRED); return }
        if (!VaultStore.unlocked.value) { _join.value = Join.Failed(JoinFailure.VAULT_LOCKED); return }
        val joiner = VaultSyncPairing.newJoiner()
        val typed = VaultSyncPairing.grouped(joiner.code)
        _join.value = Join.ShowCode(joiner.qrText, typed, null)
        joinJob = scope.launch {
            try { waitForTicket(joiner, typed) } finally { joiner.wipe() }
        }
    }

    private suspend fun waitForTicket(joiner: VaultSyncPairing.Joiner, typed: String) {
        val started = SystemClock.elapsedRealtime()
        while (true) {
            delay(TICKET_POLL_MS)
            val waited = SystemClock.elapsedRealtime() - started
            if (!VaultStore.unlocked.value) { set(Join.Failed(JoinFailure.VAULT_LOCKED)); return }
            if (waited > JOIN_WAIT_MS) { set(Join.Failed(JoinFailure.TIMED_OUT)); return }
            if (waited < JOIN_KEEP_OPEN_MS) VaultStore.touch()
            val r = VaultSyncProtocol.takeTicket(transport, joiner)
            when (r.ticket) {
                VaultSyncProtocol.Ticket.WAITING -> set(Join.ShowCode(joiner.qrText, typed, null))
                VaultSyncProtocol.Ticket.READY -> { answer(joiner, r.opened!!, started); return }
                VaultSyncProtocol.Ticket.USED_OR_EXPIRED -> { set(Join.Failed(JoinFailure.ALREADY_USED)); return }
                VaultSyncProtocol.Ticket.NOT_FOR_THIS_PHONE -> { set(Join.Failed(JoinFailure.NOT_FOR_THIS_PHONE)); return }
                VaultSyncProtocol.Ticket.FAILED ->
                    if (r.outcome == VaultSyncOutcome.OFFLINE || r.outcome == VaultSyncOutcome.SERVER_ERROR) set(Join.ShowCode(joiner.qrText, typed, r.outcome))
                    else { set(Join.Failed(JoinFailure.SERVER, r.outcome)); return }
            }
        }
    }

    /** Sends the receipt, however long the connection takes, and only then asks for the digits: the other phone has none to show before. */
    private suspend fun answer(joiner: VaultSyncPairing.Joiner, opened: VaultSyncPairing.Opened, started: Long) {
        var handedOver = false
        try {
            while (true) {
                val outcome = VaultSyncProtocol.leaveReceipt(transport, joiner, opened)
                when {
                    outcome == VaultSyncOutcome.OK -> { handedOver = true; received(opened); return }
                    outcome != VaultSyncOutcome.OFFLINE && outcome != VaultSyncOutcome.SERVER_ERROR -> { set(Join.Failed(JoinFailure.SERVER, outcome)); return }
                    SystemClock.elapsedRealtime() - started > JOIN_WAIT_MS -> { set(Join.Failed(JoinFailure.TIMED_OUT)); return }
                }
                set(Join.Answering(outcome))
                delay(TICKET_POLL_MS)
                if (!VaultStore.unlocked.value) { set(Join.Failed(JoinFailure.VAULT_LOCKED)); return }
            }
        } finally { if (!handedOver) opened.keys.wipe() }
    }

    /** Ignored once the person closed the pairing: the job is then no longer the current one. */
    private suspend fun set(step: Join) { val me = kotlinx.coroutines.currentCoroutineContext()[Job]; synchronized(this) { if (me == joinJob) _join.value = step } }
    private suspend fun received(opened: VaultSyncPairing.Opened) {
        val me = kotlinx.coroutines.currentCoroutineContext()[Job]
        synchronized(this) { if (me == joinJob) { arrived = opened; tries = 0; _join.value = Join.EnterDigits(0) } else opened.keys.wipe() }
    }

    /** The person typed the digits the other phone shows. After three wrong tries the keys are thrown away. */
    @Synchronized fun enterDigits(digits: String) {
        val opened = arrived ?: return
        if (!VaultSyncPairing.confirmMatches(opened.confirmCode, digits)) {
            tries++
            if (tries >= MAX_CODE_TRIES) { endJoin(); _join.value = Join.Failed(JoinFailure.WRONG_DIGITS) } else _join.value = Join.EnterDigits(tries)
            return
        }
        arrived = null
        // Something was put in the vault since an empty one began to join.
        if (!VaultJoinRules.mayJoin(VaultStore.items.value.size, ownerVerified)) { opened.keys.wipe(); endJoin(); _join.value = Join.Failed(JoinFailure.NEEDS_PASSWORD); return }
        _join.value = Join.Working
        scope.launch {
            try {
                val outcome = finish {
                    if (!VaultStore.unlocked.value) VaultSyncOutcome.NOT_READY
                    else VaultSyncProtocol.join(VaultStore.syncPort, transport, clock, opened.keys, deviceId(), deviceName(), EnterpriseClient.baseUrl(), opened.revision)
                }
                // Once the keys are saved this phone is in the group, even if its first sync has to wait for the internet.
                val joined = VaultStore.syncState.value != null
                if (joined) log("This phone joined your vault's sync")
                _join.value = when {
                    joined -> Join.Done
                    outcome == VaultSyncOutcome.NOT_READY -> Join.Failed(JoinFailure.VAULT_LOCKED)
                    else -> Join.Failed(JoinFailure.SERVER, outcome)
                }
                if (joined && outcome != VaultSyncOutcome.OK) retryAfter(outcome)
            } finally { opened.keys.wipe() }
        }
    }

    /** Closes the pairing and forgets everything about it. */
    @Synchronized fun endJoin() {
        joinJob?.cancel(); joinJob = null
        arrived?.keys?.wipe(); arrived = null; ownerVerified = false
        _join.value = Join.None
    }
}
