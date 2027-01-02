package app.vigil.security.ai

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.ComponentCallbacks2
import android.content.Context
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Color
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import app.vigil.security.BuildConfig
import app.vigil.security.ai.live.VisionMemory
import app.vigil.security.core.CrashReporter
import app.vigil.security.enterprise.EnterpriseClient
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * The language model on this phone: which one is here, which one is running, and the one place that starts, uses and stops
 * it. Nothing in this file sends text anywhere. The only network use is the download of the model file itself.
 *
 * Every blocking function must be called from a background thread.
 */
object LocalLlm {
    sealed class State {
        object NotInstalled : State()
        data class Downloading(val pct: Int, val done: Long = 0, val total: Long = 0, val checking: Boolean = false) : State()
        /** The download goes on by itself: on Wi-Fi, or a little later. */
        data class Waiting(val pct: Int, val wifi: Boolean) : State()
        object Ready : State()
        data class Failed(val why: String) : State()
        object Unsupported : State()
        object Off : State()
    }
    /** What is loaded right now. */
    data class Running(val model: AiModel, val backend: String)

    /** Set by the natural voice while it is loaded, so that it gives its memory back before a model is loaded. */
    @Volatile var beforeLoad: (() -> Unit)? = null
    private fun makeRoom() { if (engine == null) beforeLoad?.invoke() }

    val state = MutableStateFlow<State>(State.NotInstalled)
    val running = MutableStateFlow<Running?>(null)

    private val queue = TurnQueue { endLook() }
    private val clock = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "vigil-ai-idle").apply { isDaemon = true } }
    private var sleep: ScheduledFuture<*>? = null
    private const val IDLE_MS = 4 * 60_000L
    /** Shorter when Vigil is not on the screen: the memory belongs to the app in front. */
    private const val IDLE_HIDDEN_MS = 25_000L
    private const val WAIT_CHAT_MS = 90_000L
    private const val WAIT_CHECK_MS = 60_000L

    // Touched only inside the queue.
    private var engine: LlmEngine? = null
    private var chat: LlmChat? = null
    private var open: ChatMemory.Open? = null
    /** Conversations that have read their instructions and nothing else. Copies of these answer, so instructions are read once. */
    private val primed = HashMap<String, LlmChat>()
    /** The reply being written, for [stop]. */
    @Volatile private var writing: LlmChat? = null
    @Volatile private var stopAsked = false
    @Volatile private var watching = false
    /** The live look being written, and whether it was told to end. */
    @Volatile private var looking: LlmChat? = null
    @Volatile private var lookEnds = false
    /** When a person's question or a check last used the engine. A live look does not take it away from them right after. */
    @Volatile private var usedAt = 0L
    /** Counts live looks, so that memory is not freed for a screen that was opened again at once. */
    @Volatile private var looks = 0

    // ---- The phone and the person's choice ----

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("personal_ai", Context.MODE_PRIVATE)
    private fun dir(ctx: Context) = File(ctx.filesDir, "llm")
    private fun workDir(ctx: Context) = File(ctx.noBackupFilesDir, "llm-work").apply { mkdirs() }
    private fun files(ctx: Context) = ModelDownload(dir(ctx))
    /** Changes with the app and with Android itself: either can repair or break a graphics driver. */
    private val build: String get() = "${BuildConfig.VERSION_CODE}-${Build.VERSION.INCREMENTAL.hashCode()}"
    private fun chips(ctx: Context): BackendMemory = prefs(ctx).let { p -> BackendMemory({ p.getString(it, null) }, { k, v -> p.edit().putString(k, v).commit() }) }

    fun supported(): Boolean = Build.SUPPORTED_64_BIT_ABIS.contains("arm64-v8a") || AiLab.enabled

    fun phone(ctx: Context): PhoneSpecs {
        val am = ctx.getSystemService(ActivityManager::class.java)
        val memory = ActivityManager.MemoryInfo().also { am.getMemoryInfo(it) }
        return PhoneSpecs(supported(), memory.totalMem / 1_048_576L, am.isLowRamDevice)
    }

    private fun now(ctx: Context): PhoneNow {
        val memory = ActivityManager.MemoryInfo().also { ctx.getSystemService(ActivityManager::class.java).getMemoryInfo(it) }
        val power = ctx.getSystemService(PowerManager::class.java)
        val battery = ctx.getSystemService(BatteryManager::class.java)
        return PhoneNow(memory.availMem / 1_048_576L, memory.lowMemory, power.currentThermalStatus,
            runCatching { battery.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) }.getOrDefault(-1).let { if (it in 0..100) it else -1 },
            runCatching { battery.isCharging }.getOrDefault(false), power.isPowerSaveMode)
    }

    /** The person's choice, or the best one for this phone until they make one. */
    fun choice(ctx: Context): AiChoice = prefs(ctx).getString("ai_choice", null)?.let { saved -> AiChoice.entries.firstOrNull { it.name == saved } }
        // A phone too small for the new models that already has the old one keeps it, rather than finding the AI switched off.
        ?: AiTier.recommended(phone(ctx)).let { if (it == AiChoice.OFF && has(ctx, AiModels.OLD)) AiChoice.FAST else it }
    fun choose(ctx: Context, choice: AiChoice) {
        val before = wanted(ctx)
        prefs(ctx).edit().putString("ai_choice", choice.name).apply()
        // A download for the model no longer wanted must not go on using data and storage.
        if (wanted(ctx) != before) { cancelDownload(ctx); state.value = State.NotInstalled }
        clock.execute { queue.run(TurnQueue.Who.CHAT, WAIT_CHAT_MS) { if (engine != null && running.value?.model != active(ctx)) unload() } }
        refresh(ctx)
    }

    fun has(ctx: Context, model: AiModel) = files(ctx).target(model).length() == model.bytes
    private fun here(ctx: Context) = AiModels.ALL.filter { has(ctx, it) }.map { it.id }.toSet()
    private fun broken(ctx: Context) = AiModels.ALL.filter { prefs(ctx).getString("broken:${it.id}", null) == build }.map { it.id }.toSet()

    /** The model the person's choice stands for on this phone, installed or not. */
    fun wanted(ctx: Context): AiModel? = AiTier.modelFor(choice(ctx), phone(ctx))
    /** The model that answers now, or null. */
    fun active(ctx: Context): AiModel? = AiTier.active(choice(ctx), phone(ctx), here(ctx), broken(ctx))
    fun installed(ctx: Context): Boolean = active(ctx) != null

    fun refresh(ctx: Context) {
        val now = state.value
        state.value = when {
            !supported() -> State.Unsupported
            choice(ctx) == AiChoice.OFF -> State.Off
            now is State.Downloading || now is State.Waiting -> now
            now is State.Failed -> now
            // Remembered across restarts, so that "Try again" is still offered.
            wanted(ctx)?.let { has(ctx, it) && it.id in broken(ctx) } == true -> State.Failed(CANNOT_START)
            wanted(ctx)?.let { has(ctx, it) } == true -> State.Ready
            wanted(ctx) == null && active(ctx) != null -> State.Ready
            wanted(ctx) == null && active(ctx) == null -> State.Unsupported
            else -> State.NotInstalled
        }
    }

    // ---- Getting a model onto the phone ----

    /** The model that ships inside this copy of the app, if any: the private build can carry one so chat works without a download. */
    private fun packed(ctx: Context): Pair<AiModel, String>? = (AiModels.OFFERED.map { it to "models/${it.file}" } + (AiModels.OLD to "models/qwen.task"))
        .firstOrNull { (model, path) -> runCatching { ctx.assets.openFd(path).use { it.length == model.bytes } }.getOrDefault(false) }
    fun bundled(ctx: Context): Boolean = packed(ctx) != null

    /** True when a model can answer. Unpacks the one inside the app when there is no other; never downloads. */
    fun prepare(ctx: Context): Boolean {
        if (!supported()) { state.value = State.Unsupported; return false }
        if (choice(ctx) == AiChoice.OFF) { state.value = State.Off; return false }
        if (!installed(ctx) && !prefs(ctx).getBoolean("model_removed", false)) packed(ctx)?.let { (model, path) -> unpack(ctx, model, path) }
        return installed(ctx)
    }

    private fun unpack(ctx: Context, model: AiModel, path: String) = synchronized(files) {
        if (has(ctx, model)) return@synchronized
        val target = files(ctx).target(model)
        val tmp = File(target.path + ".install")
        try {
            target.parentFile?.mkdirs()
            check(tmp.parentFile!!.usableSpace > AiTier.spaceNeeded(model, 0))
            ctx.assets.open(path).use { input ->
                tmp.outputStream().use { out ->
                    val buf = ByteArray(1 shl 17)
                    var done = 0L
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        out.write(buf, 0, n)
                        done += n
                        state.value = State.Downloading((done * 100 / model.bytes).toInt(), done, model.bytes)
                    }
                    out.fd.sync()
                }
            }
            check(ModelDownload.sha256(tmp) == model.sha256)
            check(tmp.renameTo(target))
            state.value = State.Ready
        } catch (t: Exception) {
            CrashReporter.recordCaught("LocalLlm.unpack", t)
            state.value = State.Failed("Cannot prepare offline AI. Check free storage and retry in AI settings.")
        } finally { tmp.delete() }
    }
    private val files = Any()

    /** Starts (or goes on with) the download of the chosen model, on Wi-Fi unless [mobileData]. Returns at once. */
    fun download(ctx: Context, mobileData: Boolean = false) {
        val model = wanted(ctx) ?: return refresh(ctx)
        prefs(ctx).edit().putBoolean("model_removed", false).putBoolean("no_auto", false).remove("broken:${model.id}").remove("loading:${model.id}").apply()
        if (has(ctx, model)) { state.value = State.Ready; return }
        state.value = State.Waiting(pct(ctx, model), !mobileData)
        ModelWorker.start(ctx, mobileData)
    }
    @Volatile private var lookedAuto = false
    /**
     * Smart is what Vigil is meant to run on, so it is fetched without being asked: on Wi-Fi, once Vigil is opened. Not for
     * someone who chose Fast, Max or Off, and not after they paused or removed it. Call off the main thread.
     */
    fun fetchDefault(ctx: Context) {
        if (lookedAuto) return
        lookedAuto = true
        if (!app.vigil.security.edition.Edition.FULL || !supported() || !app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.AI_ASSISTANT)) return
        if (AiTier.fetchByItself(choice(ctx), phone(ctx), here(ctx), prefs(ctx).getBoolean("no_auto", false)) &&
            ctx.filesDir.usableSpace >= AiTier.spaceNeeded(AiModels.SMART, files(ctx).have(AiModels.SMART)) &&
            state.value !is State.Downloading && state.value !is State.Waiting) download(ctx)
    }

    /** Counts the times a person called a download off, so that the one already running says nothing more. */
    @Volatile private var cancels = 0
    private fun cancelDownload(ctx: Context) { cancels++; ModelWorker.stop(ctx) }
    fun pause(ctx: Context) { prefs(ctx).edit().putBoolean("no_auto", true).apply(); cancelDownload(ctx); state.value = State.NotInstalled; refresh(ctx) }

    private fun pct(ctx: Context, model: AiModel) = (files(ctx).have(model) * 100 / model.bytes).toInt()
    /** What is already here of a download that has not finished, in percent. */
    fun partial(ctx: Context): Int = wanted(ctx)?.let { pct(ctx, it) } ?: 0

    /** One stretch of the download, from [ModelWorker]. True when it should be tried again later. */
    internal fun fetch(ctx: Context, keepGoing: () -> Boolean): Boolean = synchronized(files) {
        val model = wanted(ctx) ?: return false
        var shown = -1
        val mine = cancels
        val result = files(ctx).run(model, EnterpriseClient.baseUrl() + "/models/" + model.file,
            EnterpriseClient.authHeaders(ctx) + ("User-Agent" to "ShieldLark/${BuildConfig.VERSION_NAME}"), { cancels == mine && keepGoing() }) { done, checking ->
            val pct = (done * 1000 / model.bytes).toInt() + if (checking) 10_000 else 0
            if (pct != shown && cancels == mine) { shown = pct; state.value = State.Downloading((done * 100 / model.bytes).toInt(), done, model.bytes, checking) }
        }
        if (cancels != mine && result !is ModelDownload.Result.Done) return false
        when (result) {
            ModelDownload.Result.Done -> { state.value = State.Ready; proveNew(ctx, model); false }
            is ModelDownload.Result.Paused -> { state.value = State.Waiting(pct(ctx, model), wifi = result.why == ModelDownload.Why.NETWORK); true }
            is ModelDownload.Result.Refused -> {
                state.value = State.Failed(when (result.why) {
                    ModelDownload.Why.NO_SPACE -> "Not enough free storage. This AI needs about ${AiModel.text(AiTier.spaceNeeded(model, files(ctx).have(model)))} free."
                    ModelDownload.Why.PLAN -> "The on-device AI is part of ShieldLark Premium."
                    ModelDownload.Why.NOT_THERE -> "The on-device AI isn't available on the server yet."
                    ModelDownload.Why.WRONG_FILE -> "The downloaded file was not the one ShieldLark expects, so it was deleted. Try again later."
                    else -> "The server could not send the on-device AI. Try again later."
                })
                false
            }
        }
    }

    /** Starts the new model once and asks it the test question. Only after a right answer is the old file deleted. */
    private fun proveNew(ctx: Context, model: AiModel) {
        queue.run(TurnQueue.Who.WARM, WAIT_CHAT_MS) {
            makeRoom()
            if (AiTier.hold(model, now(ctx), background = false) != AiTier.Hold.NONE) return@run   // tried again at the first question
            load(ctx, model)
            unloadSoon(ctx)
        }
    }

    private fun dropOld(ctx: Context, works: AiModel) {
        // The Fast model only chats, so a phone using it keeps the old one to judge messages.
        if (works.legacy || works == AiModels.FAST) return
        val old = files(ctx).target(AiModels.OLD)
        if (old.exists()) old.delete()
        File(old.path + ".part").delete()
    }

    /** A finished or half-downloaded copy is on the phone. */
    fun onDisk(ctx: Context, model: AiModel) = files(ctx).target(model).exists() || files(ctx).part(model).exists()

    fun remove(ctx: Context, model: AiModel) {
        // Only the chosen model is ever being downloaded. Removing another one leaves that download alone, and does not wait for it.
        val downloading = model == wanted(ctx)
        if (downloading) cancelDownload(ctx)
        queue.run(TurnQueue.Who.CHAT, WAIT_CHAT_MS) { if (running.value?.model == model) unload() }
        fun delete() {
            files(ctx).target(model).delete()
            files(ctx).part(model).delete()
            workDir(ctx).listFiles()?.filter { it.name.startsWith(model.file) }?.forEach { it.delete() }
        }
        if (downloading) synchronized(files) { delete() } else delete()
        prefs(ctx).edit().putBoolean("model_removed", true).apply { if (downloading) putBoolean("no_auto", true) }.remove("broken:${model.id}").remove("loading:${model.id}").apply()
        if (downloading || state.value !is State.Downloading && state.value !is State.Waiting) state.value = State.NotInstalled
        refresh(ctx)
    }

    // ---- Starting and stopping the engine (inside the queue only) ----

    private const val CANNOT_START = "This phone couldn't start the on-device AI."
    /** How long a conversation the running engine holds. */
    private var openContext = 0
    /** Failures of the largest model while it was writing, since the app started. */
    private var maxFaults = 0

    /** This model is not used again until the app or Android changes, or the person taps "Try again". */
    private fun setAside(ctx: Context, model: AiModel) {
        unload()
        prefs(ctx).edit().putString("broken:${model.id}", build).apply()
    }

    /** It broke while writing. Once can be chance for the largest model; twice sets it aside. */
    private fun faulted(ctx: Context, model: AiModel) {
        if (model == AiModels.MAX && ++maxFaults >= 2) setAside(ctx, model)
    }

    /** [active], or a smaller model that is here when the free memory is too little for it just now. */
    private fun fitting(ctx: Context, background: Boolean): AiModel? {
        val first = active(ctx) ?: return null
        if (running.value?.model == first) return first
        // The model loaded now is let go before another is started, so its memory counts as free.
        val snapshot = now(ctx).let { it.copy(freeMb = it.freeMb + (running.value?.model?.needsFreeMb ?: 0)) }
        if (AiTier.hold(first, snapshot, background) != AiTier.Hold.MEMORY) return first
        val here = here(ctx) - broken(ctx)
        return AiTier.smaller(first).firstOrNull { it.id in here && AiTier.hold(it, snapshot, background) == AiTier.Hold.NONE } ?: first
    }

    private fun load(ctx: Context, model: AiModel): LlmEngine? {
        settleNotes(ctx)
        usedAt = now()
        engine?.let { if (running.value?.model == model) return it }
        unload()
        val file = files(ctx).target(model)
        verifyOnce(ctx, model, file)
        val memory = chips(ctx)
        // The largest model can end the whole app while it loads on the processor. A note left behind says so at the next start.
        val loading = "loading:${model.id}"
        if (model == AiModels.MAX && prefs(ctx).getString(loading, null) == build) {
            prefs(ctx).edit().remove(loading).putString("broken:${model.id}", build).commit()
            state.value = State.Failed(CANNOT_START)
            return null
        }
        val order = if (model.legacy || AiLab.enabled) listOf(BackendMemory.CPU) else memory.order(model, build)
        for (backend in order) {
            memory.trying(model, build, backend)
            if (model == AiModels.MAX && backend == BackendMemory.CPU) prefs(ctx).edit().putString(loading, build).commit()
            var context = AiTier.context(model, phone(ctx).ramMb)
            var started: LlmEngine? = null
            while (started == null) {
                started = try {
                    if (model.legacy) LegacyEngine(ctx, file.path) else LiteRtEngine.start(model, file.path, backend, workDir(ctx).path, context = context)
                } catch (t: Throwable) {
                    CrashReporter.recordCaught("LocalLlm.start.$backend", t)
                    null
                }
                // The long conversation did not fit: the usual length may.
                if (started == null) { if (context > model.context) context = model.context else break }
            }
            if (started == null) { memory.failed(model, build, backend); prefs(ctx).edit().remove(loading).commit(); continue }
            val good = model.legacy || tested(ctx, memory, model, started)
            prefs(ctx).edit().remove(loading).commit()
            if (!good) { runCatching { started.close() }; memory.failed(model, build, backend); continue }
            openContext = context
            memory.works(model, build, backend)
            val used = if (backend == BackendMemory.GPU) MarkedEngine(started) { memory.writing(model, build, it) } else started
            engine = used
            running.value = Running(model, backend)
            watchMemory(ctx)
            if (!model.legacy) dropOld(ctx, model)
            return used
        }
        // Not started on any chip: this model is left alone until the app or Android changes, and another one is used if there is one.
        // Said on the screen only for the model that chats; the old one failing as a judge on a Fast phone is not news there.
        val chatting = model == wanted(ctx) || model == active(ctx)
        prefs(ctx).edit().putString("broken:${model.id}", build).apply()
        if (chatting) state.value = State.Failed(CANNOT_START)
        return null
    }

    /** One short question with a known answer, once per app version and chip. A driver can write nonsense without reporting an error. */
    private fun tested(ctx: Context, memory: BackendMemory, model: AiModel, engine: LlmEngine): Boolean {
        val key = "tested:${model.id}:${engine.backend}"
        if (prefs(ctx).getString(key, null) == build) return true
        val reply = runCatching { engine.open(ChatSetup("Answer briefly.", maxOutput = 16)).use { it.send(BackendMemory.TEST_QUESTION).text } }
            .onFailure { CrashReporter.recordCaught("LocalLlm.test", it) }.getOrNull() ?: return false
        if (!BackendMemory.sensible(reply)) return false
        prefs(ctx).edit().putString(key, build).apply()
        return true
    }

    /**
     * Reading the whole file at every start would keep people waiting. It lives in Vigil's own folder, where no other app can
     * write, so one full check per copy is enough; a changed size or date means it is checked again.
     */
    private fun verifyOnce(ctx: Context, model: AiModel, file: File) {
        val mark = "${model.sha256}:${file.length()}:${file.lastModified()}"
        if (prefs(ctx).getString("checked:${model.id}", null) == mark) return
        if (ModelDownload.sha256(file) != model.sha256) { file.delete(); throw IllegalStateException("model file changed") }
        prefs(ctx).edit().putString("checked:${model.id}", mark).apply()
    }

    private fun closeChats() {
        runCatching { chat?.close() }
        chat = null
        open = null
        primed.values.forEach { runCatching { it.close() } }
        primed.clear()
    }

    /** A user-confirmed release never preempts a conversation, scan or live look. */
    internal fun releaseIdle():String = queue.run(TurnQueue.Who.WARM,0) {
        if (engine==null) "No idle model was loaded."
        else if (looking!=null || writing!=null || queue.wanted) "ShieldLark is busy. Nothing changed."
        else {
            unload()
            "Released the idle model. Your next answer may take longer."
        }
    } ?: "ShieldLark is busy. Nothing changed."

    private fun unload() {
        closeChats()
        runCatching { engine?.close() }
        engine = null
        usedAt = 0L
        running.value = null
    }

    @Volatile private var hidden = false
    private fun unloadSoon(ctx: Context) {
        synchronized(clock) {
            sleep?.cancel(false)
            sleep = clock.schedule({ queue.run(TurnQueue.Who.WARM, 0) { unload() } }, if (hidden) IDLE_HIDDEN_MS else if (app.vigil.security.baseline.PhoneCare.efficient(ctx)) 60_000L else IDLE_MS, TimeUnit.MILLISECONDS)
        }
    }

    private fun watchMemory(ctx: Context) {
        if (watching) return
        watching = true
        val app = ctx.applicationContext
        app.registerComponentCallbacks(object : ComponentCallbacks2 {
            override fun onTrimMemory(level: Int) {
                hidden = level >= ComponentCallbacks2.TRIM_MEMORY_UI_HIDDEN
                // Another app needs the memory now: let go at once unless an answer is being written.
                val urgent = level == ComponentCallbacks2.TRIM_MEMORY_RUNNING_CRITICAL || level >= ComponentCallbacks2.TRIM_MEMORY_BACKGROUND
                if (urgent) shed() else if (engine != null) unloadSoon(app)
            }
            override fun onConfigurationChanged(newConfig: Configuration) {}
            @Deprecated("Deprecated in Java") override fun onLowMemory() = shed()
        })
    }

    /** Another app needs the memory. An answer being written is finished; a live look is not, and looks rest for a while. */
    private fun shed() {
        looksRestUntil = now() + LOOKS_REST_MS
        val look = looking != null
        endLook()
        clock.execute { queue.run(TurnQueue.Who.WARM, if (look) 5_000 else 0) { unload() } }
    }

    private fun now() = SystemClock.elapsedRealtime()

    private fun holdText(hold: AiTier.Hold) = when (hold) {
        AiTier.Hold.HEAT -> "The phone is hot. Let it cool, then ask again."
        AiTier.Hold.BATTERY -> "The battery is low. Charge the phone, then ask again."
        else -> "Not enough free memory right now. Close some apps, then ask again."
    }

    // ---- Using it ----

    /** Loads the model and reads the instructions while the person is still typing. Never downloads. */
    fun warm(ctx: Context, aloud: Boolean = false) {
        if (app.vigil.security.baseline.PhoneCare.efficient(ctx)) return
        ownPrompt = OwnPrompt.text(ctx)
        hidden = false
        val model = fitting(ctx, background = true) ?: return
        if (model.legacy && AiTier.hold(model, now(ctx), true) != AiTier.Hold.NONE) return
        queue.run(TurnQueue.Who.WARM, 0) {
            makeRoom()
            if (engine == null && AiTier.hold(model, now(ctx), background = true) != AiTier.Hold.NONE) return@run
            val e = load(ctx, model) ?: return@run
            if (!model.legacy) runCatching { prime(e, chatSetup(model, tools = model.tools, aloud = if (aloud) spokenSystem(ctx) else null, think = !aloud && model in AiModels.STRONG && Thoughts.on(ctx))) }.onFailure { CrashReporter.recordCaught("LocalLlm.warm", it) }
            unloadSoon(ctx)
        }
    }

    @Volatile private var ownPrompt = ""
    /** The owner's own prompt, as much of it as [model] has room for. */
    private fun own(model: AiModel) = OwnPrompt.wrap(ownPrompt, if (model in AiModels.STRONG) OwnPrompt.MAX else 600)

    private fun spokenSystem(ctx: Context) = SpokenPrompt.system(app.vigil.security.voice.VoicePrefs.name(ctx), Creator.ownerBuild(),
        app.vigil.security.i18n.I18n.locale().getDisplayLanguage(java.util.Locale.ENGLISH).ifBlank { "English" })

    /** [aloud]: the instructions for a spoken conversation, or null for a written one. */
    private fun chatSetup(model: AiModel, tools: Boolean, oldSystem: String = "", aloud: String? = null, exact: Boolean = false, think: Boolean = false) = if (model.legacy) ChatSetup(oldSystem) else if (aloud != null)
        ChatSetup(aloud + SpokenPrompt.own(ownPrompt, if (model in AiModels.STRONG) OwnPrompt.MAX else 600) + if (tools) SpokenPrompt.TOOLS else "",
            tools = if (tools) ToolBox.ALL else emptyList(), maxOutput = 200, lively = !exact) else
        ChatSetup(AssistantPrompt.system(model) + own(model) + (if (tools) AssistantPrompt.TOOLS else "") + if (think) AssistantPrompt.THINK else "", tools = if (tools) ToolBox.ALL else emptyList(),
            maxOutput = if (model in AiModels.STRONG) WRITTEN_TOKENS else 220, think = if (think) Thoughts.BUDGET else 0)

    /** A letter or a full explanation fits in this. */
    private const val WRITTEN_TOKENS = 900

    /** A conversation that has just read [setup]'s instructions, copied from one kept for that, or opened when copying is not possible. */
    private fun prime(engine: LlmEngine, setup: ChatSetup): LlmChat {
        val key = setup.system + setup.json + setup.lively + setup.think
        val base = primed[key] ?: engine.open(setup).also { primed[key] = it }
        return base.fork() ?: run { primed.remove(key); base }
    }

    /** What a question to the model comes back with. [problem] is set when there is no answer, in words for the person. */
    data class Talk(val text: String, val used: List<String> = emptyList(), val stopped: Boolean = false, val problem: String? = null, val tooLong: Boolean = false)

    /**
     * One turn of the conversation on the screen. [turns] is what the screen shows, oldest first. [prompts] are the forms
     * of this question to try, longest first; the next one is used when the one before does not fit. [runTool] is null when
     * no tool may run. [onText] gets the reply so far. [oldSystem] are the instructions for the retired model only.
     */
    fun talk(ctx: Context, asked: String, turns: List<Pair<Boolean, String>>, prompts: List<String>, oldSystem: String,
             runTool: ((ToolRequest, Int) -> String)? = null, aloud: Boolean = false, onThought: ((String) -> Unit)? = null, onText: ((String) -> Unit)? = null): Talk =
        try { converse(ctx, asked, turns, prompts, oldSystem, runTool, if (aloud) spokenSystem(ctx) else null, onThought, onText) } finally { stopAsked = false }

    /** A new question: a Stop pressed for an earlier one no longer applies. One pressed from now on does, even before the model starts. */
    fun newQuestion() { stopAsked = false }

    private fun converse(ctx: Context, asked: String, turns: List<Pair<Boolean, String>>, prompts: List<String>, oldSystem: String,
                         runTool: ((ToolRequest, Int) -> String)?, aloud: String?, onThought: ((String) -> Unit)?, onText: ((String) -> Unit)?): Talk {
        ownPrompt = OwnPrompt.text(ctx)
        repeat(3) {
            val model = fitting(ctx, background = false) ?: return Talk("", problem = problem(ctx))
            var retry = false
            val result = queue.run(TurnQueue.Who.CHAT, WAIT_CHAT_MS) {
                makeRoom()
                // An engine that only live looks used is let go first, so its memory counts as free for the person's question.
                if (engine != null && running.value?.model != model && usedAt == 0L) unload()
                if (engine == null || running.value?.model != model) {
                    val hold = AiTier.hold(model, now(ctx), background = false)
                    if (hold != AiTier.Hold.NONE) return@run Talk("", problem = holdText(hold))
                }
                val e = try { load(ctx, model) } catch (t: Throwable) { CrashReporter.recordCaught("LocalLlm.load", t); null }
                if (e == null) { retry = active(ctx).let { it != null && it != model }; return@run Talk("", problem = problem(ctx)) }
                try {
                    val said = answer(e, model, asked, turns, prompts, oldSystem, runTool, aloud, onThought, onText)
                    if (!said.stopped && LlmText.garbled(said.text)) {
                        setAside(ctx, model)
                        retry = active(ctx).let { it != null && it != model }
                        Talk("", problem = "The on-device AI stopped before it finished. Ask again.")
                    } else said
                }
                catch (t: Throwable) {
                    CrashReporter.recordCaught("LocalLlm.talk", t)
                    unload()   // whatever state it was in, the next question starts clean
                    faulted(ctx, model)
                    Talk("", problem = "The on-device AI stopped before it finished. Ask again.")
                } finally { writing = null; usedAt = now(); unloadSoon(ctx) }
            } ?: return Talk("", problem = "The on-device AI is busy. Ask again in a moment.")
            if (!retry) return result
        }
        return Talk("", problem = problem(ctx))
    }

    private fun answer(e: LlmEngine, model: AiModel, asked: String, turns: List<Pair<Boolean, String>>, prompts: List<String>, oldSystem: String,
                       runTool: ((ToolRequest, Int) -> String)?, aloud: String?, onThought: ((String) -> Unit)?, onText: ((String) -> Unit)?): Talk {
        val setup = chatSetup(model, tools = runTool != null, oldSystem = oldSystem, aloud = aloud, exact = SpokenPrompt.factual(asked), think = onThought != null && aloud == null && model in AiModels.STRONG)
        // A conversation keeps the way of choosing words it was opened with.
        val kind = setup.system + (if (setup.lively) "lively" else "") + setup.think
        // A 12 GB phone starts the strong models for longer conversations.
        val room = maxOf(openContext, model.context)
        for (prompt in prompts) {
            if (stopAsked) return Talk("", stopped = true)
            val plan = if (model.legacy) ChatMemory.Plan.Start(turns) else ChatMemory.plan(open, kind, turns, prompt, room, setup.system, setup.maxOutput + setup.think + 60)
            try {
                if (plan is ChatMemory.Plan.Start || chat == null) {
                    val earlier = (plan as? ChatMemory.Plan.Start)?.turns.orEmpty()
                    if (!model.legacy && ChatMemory.roughTokens(prompt) + ChatMemory.roughTokens(setup.system) + setup.maxOutput + setup.think > room) continue
                    runCatching { chat?.close() }
                    chat = null
                    open = null
                    chat = if (earlier.isEmpty()) prime(e, setup) else e.open(setup.copy(turns = earlier))
                    open = ChatMemory.Open(kind, earlier.filter { it.first }.map { it.second }, 0)
                }
                val talk = chat!!
                writing = talk
                val thought = StringBuilder()
                talk.thoughts(if (setup.think > 0 && onThought != null) { piece -> thought.append(piece); if (!stopAsked) onThought(thought.toString()) } else null)
                val soFar = StringBuilder()
                fun show(piece: String) { soFar.append(piece); if (!stopAsked) onText?.invoke(ChatPrompt.partial(soFar.toString())) }
                var reply = talk.send(prompt, onText = ::show)
                val used = ArrayList<String>()
                var rounds = 0
                while (reply.calls.isNotEmpty() && runTool != null && !reply.stopped && rounds++ < ToolGate.MAX_ROUNDS) {
                    soFar.setLength(0)
                    val results = reply.calls.take(ToolGate.MAX_CALLS).map { call -> call.name to runTool(call, used.size).also { used += call.name } }
                    reply = talk.results(results, ::show)
                }
                val stopped = reply.stopped || stopAsked
                if (stopped || reply.full) { runCatching { talk.close() }; chat = null; open = null }
                else open = open?.let { it.copy(asked = it.asked + asked, tokens = talk.tokens) }
                val text = ChatPrompt.clean(reply.text)
                return Talk(text, used, stopped, if (text.isEmpty() && !stopped) "The on-device AI gave no answer. Ask it another way." else null)
            } catch (_: PromptTooLong) {
                runCatching { chat?.close() }
                chat = null
                open = null
            }
        }
        return Talk("", tooLong = true)
    }

    /** Ends the answer being written, or the one about to start. Safe from any thread; returns at once. */
    fun stop() {
        stopAsked = true
        endLook()
        writing?.let { w -> clock.execute { runCatching { w.stop() } } }
    }

    /** The chat was cleared: the model forgets it too. */
    fun forget() {
        clock.execute { queue.run(TurnQueue.Who.CHAT, WAIT_CHAT_MS) { runCatching { chat?.close() }; chat = null; open = null } }
    }

    /**
     * The model that judges messages. The small Fast model called 22 of 30 ordinary messages a scam in testing, so it chats
     * and never judges; where it is the one in use, the old model does the judging if it is still on the phone. Checking
     * messages with Max would load the largest model in the background, and it has not been measured for that, so Smart
     * does it where it is on the phone.
     */
    private fun judgeModel(ctx: Context): AiModel? {
        val model = fitting(ctx, background = true) ?: return null
        if (model == AiModels.MAX && running.value?.model != model && has(ctx, AiModels.SMART) && AiModels.SMART.id !in broken(ctx)) return AiModels.SMART
        if (model != AiModels.FAST) return model
        return AiModels.OLD.takeIf { has(ctx, it) && it.id !in broken(ctx) }
    }
    /** True when a model on this phone can judge messages, which is not the same as being able to chat. */
    fun canJudge(ctx: Context): Boolean = judgeModel(ctx) != null

    /**
     * One message judged on its own, never as part of a conversation. It goes ahead of the next chat question. [prompts] are
     * the message at smaller and smaller sizes. Null when there is no model, no memory, or no answer; the rules still decide then.
     * [took] is told which of the sizes was used.
     */
    fun judge(ctx: Context, system: (AiModel) -> String, schema: String, prompts: List<String>, took: (Int) -> Unit = {}): String? {
        val model = judgeModel(ctx) ?: return null
        return single(ctx, model, system(model), schema, prompts, maxOutput = 160, background = true, took = took)
    }

    /** The model that plans screen tasks: a task the person asked for, so the one they chose, or the next that fits. */
    private fun planModel(ctx: Context): AiModel? {
        val model = fitting(ctx, background = false) ?: return null
        if (model != AiModels.FAST) return model
        return AiModels.OLD.takeIf { has(ctx, it) && it.id !in broken(ctx) }
    }
    fun canPlan(ctx: Context): Boolean = planModel(ctx) != null
    /** True when Smart or Max is on the phone and working: longer tasks are worth trying. */
    fun strongPlanner(ctx: Context): Boolean = planModel(ctx)?.let { it in AiModels.STRONG } == true
    /** This phone could run a strong model, and none has been downloaded. */
    fun strongMissing(ctx: Context): Boolean = AiTier.runs(AiModels.SMART, phone(ctx)) && AiModels.STRONG.none { has(ctx, it) }

    /**
     * The next step of a screen task. [prompts] is given the length of conversation the model holds and returns the request
     * at smaller and smaller sizes. Falls back to a smaller model when one fails; never to anything off the phone.
     */
    fun plan(ctx: Context, system: String, schema: String, prompts: (context: Int) -> List<String>): String? {
        repeat(3) {
            val model = planModel(ctx) ?: return null
            val context = AiTier.context(model, phone(ctx).ramMb)
            val reply = single(ctx, model, system, schema, prompts(context), maxOutput = 512, background = false)
            if (reply != null && !LlmText.garbled(reply)) return reply
            if (reply != null) queue.run(TurnQueue.Who.CHECK, WAIT_CHECK_MS) { setAside(ctx, model) }
            if (planModel(ctx).let { it == null || it == model }) return null
        }
        return null
    }

    private fun single(ctx: Context, model: AiModel, system: String, schema: String, prompts: List<String>, maxOutput: Int, background: Boolean, took: (Int) -> Unit = {}): String? {
        return queue.run(TurnQueue.Who.CHECK, WAIT_CHECK_MS) {
            makeRoom()
            if (engine == null && AiTier.hold(model, now(ctx), background) != AiTier.Hold.NONE) return@run null
            val e = try { load(ctx, model) } catch (t: Throwable) { CrashReporter.recordCaught("LocalLlm.load", t); null } ?: return@run null
            try {
                for ((size, prompt) in prompts.withIndex()) {
                    try {
                        return@run prime(e, ChatSetup(system, json = !model.legacy, maxOutput = maxOutput)).use { chat ->
                            // So that Stop ends a reply that is being written.
                            if (!background) writing = chat
                            try { chat.send(prompt, schema.takeIf { !model.legacy }).text.also { took(size) } } finally { writing = null }
                        }
                    } catch (_: PromptTooLong) { /* the next, shorter size */ }
                }
                null
            } catch (t: Throwable) {
                CrashReporter.recordCaught("LocalLlm.judge", t)
                unload()
                faulted(ctx, model)
                null
            } finally { unloadSoon(ctx) }
        }
    }

    /**
     * One question in a conversation of its own, with no tools and none of the chat before it: for the locked screen.
     * Null when there is no model, no memory, or no answer.
     */
    fun aside(ctx: Context, system: String, question: String): String? {
        val model = active(ctx) ?: return null
        return queue.run(TurnQueue.Who.CHAT, WAIT_CHAT_MS) {
            makeRoom()
            if (engine == null && AiTier.hold(model, now(ctx), background = false) != AiTier.Hold.NONE) return@run null
            val e = try { load(ctx, model) } catch (t: Throwable) { CrashReporter.recordCaught("LocalLlm.load", t); null } ?: return@run null
            try {
                val prompt = if (model.legacy) "$system\n\n$question" else question
                prime(e, ChatSetup(if (model.legacy) "" else system, maxOutput = 200)).use { ChatPrompt.clean(it.send(prompt).text) }.ifEmpty { null }
            } catch (t: Throwable) {
                CrashReporter.recordCaught("LocalLlm.aside", t)
                unload()
                null
            } finally { unloadSoon(ctx) }
        }
    }

    /** Runs [block] with the loaded engine, for the speed test in AI settings. */
    internal fun <T> measured(ctx: Context, fresh: Boolean, block: (LlmEngine, AiModel, Long) -> T): T? {
        val model = active(ctx) ?: return null
        return queue.run(TurnQueue.Who.CHAT, WAIT_CHAT_MS) {
            makeRoom()
            if (AiTier.hold(model, now(ctx), background = false) != AiTier.Hold.NONE && engine == null) return@run null
            if (fresh) unload()
            val t = System.nanoTime()
            val e = load(ctx, model) ?: return@run null
            try { block(e, model, (System.nanoTime() - t) / 1_000_000) } finally { unloadSoon(ctx) }
        }
    }

    // ---- Live looks (ai/live) ----

    /** Below a warning the phone still only gets warm; a picture every few seconds would take it further. */
    private const val WARM_LIMIT = 2
    /** What reading pictures needs on top of the words. Measured: 640 MB more on a computer. */
    private const val VISION_MB = 700
    private const val KEEP_FOR_CHAT_MS = 90_000L
    private const val LOOKS_REST_MS = 60_000L
    private const val LOOK_LIMIT_S = 45L
    private const val LEAVE_MS = 3_000L
    @Volatile private var looksRestUntil = 0L
    /** Looks at a picture that took longer than [LOOK_LIMIT_S], since the app started. Two, and only the readings are used. */
    @Volatile private var slowLooks = 0
    @Volatile private var settled = false

    @Volatile private var eyes: VisionMemory? = null
    /** One for the whole run of the app: it tells its own notes from those of a run that ended badly. */
    private fun sight(ctx: Context): VisionMemory = eyes ?: synchronized(watch) {
        eyes ?: prefs(ctx).let { p -> VisionMemory({ p.getString(it, null) }, { k, v -> p.edit().putString(k, v).commit() }) }.also { eyes = it }
    }

    /**
     * A note left by the last run says that the app ended while the model was writing or loading. When Android says the person
     * closed the app, that was no fault of the chip or the model, and the note is taken back.
     */
    private fun settleNotes(ctx: Context) = synchronized(watch) {
        if (settled) return@synchronized
        settled = true
        if (Build.VERSION.SDK_INT < 30) return@synchronized
        try {
            val last = ctx.getSystemService(ActivityManager::class.java).getHistoricalProcessExitReasons(ctx.packageName, 0, 8).firstOrNull { it.processName == ctx.packageName } ?: return@synchronized
            val closed = last.reason == ApplicationExitInfo.REASON_USER_REQUESTED || last.reason == ApplicationExitInfo.REASON_USER_STOPPED
            // Too little memory is no fault of the graphics chip, but it is a reason to leave the picture part out.
            val short = last.reason == ApplicationExitInfo.REASON_LOW_MEMORY
            for (m in AiModels.ALL) {
                if ((closed || short) && chips(ctx).interrupted(m, build)) chips(ctx).writing(m, build, false)
                if (closed) sight(ctx).notCrashed(m, build)
            }
        } catch (t: Exception) { CrashReporter.recordCaught("LocalLlm.settleNotes", t) }
    }

    /** Smart for live looks, because it answers sooner, or Max when only that is here. Never for a person who chose Fast or Off. */
    private fun lookModel(ctx: Context): AiModel? {
        if (!supported() || choice(ctx) !in setOf(AiChoice.SMART, AiChoice.MAX)) return null
        val phone = phone(ctx)
        val bad = broken(ctx)
        return listOf(AiModels.SMART, AiModels.MAX).firstOrNull { has(ctx, it) && it.id !in bad && AiTier.runs(it, phone) }
    }

    private fun lookHold(ctx: Context, model: AiModel): AiTier.Hold {
        val n = now(ctx)
        // The model that is loaded now has its memory already, or gives it back before the next one starts.
        return AiTier.hold(model, n.copy(freeMb = n.freeMb + (running.value?.model?.needsFreeMb ?: 0)), background = true)
    }

    fun canLook(ctx: Context): Boolean = now() >= looksRestUntil && lookModel(ctx)?.let { lookHold(ctx, it) == AiTier.Hold.NONE } == true

    fun canSee(ctx: Context): Boolean {
        val model = lookModel(ctx) ?: return false
        settleNotes(ctx)
        return now() >= looksRestUntil && slowLooks < 2 && sight(ctx).order(model, build, gpu = true).isNotEmpty() && roomToSee(ctx, model)
    }

    private fun roomToSee(ctx: Context, model: AiModel): Boolean {
        val n = now(ctx)
        if (n.thermal >= WARM_LIMIT || n.lowMemory) return false
        if (engine?.sees == true && running.value?.model == model) return true
        return n.freeMb + (running.value?.model?.needsFreeMb ?: 0) >= model.needsFreeMb + VISION_MB
    }

    /** What a look is asked, with and without a picture. */
    internal class LookAsk(val system: String, val schema: String, val prompt: String)
    internal class Look(val text: String, val saw: Boolean)

    /**
     * One look for a live screen, seconds. It waits for nobody, and ends at once when a person's question or a check wants the
     * model. [withPicture] is used when the model can look at [jpeg] now, [plain] otherwise. Null when there is no answer.
     */
    internal fun look(ctx: Context, jpeg: ByteArray?, withPicture: LookAsk?, plain: LookAsk): Look? {
        val model = lookModel(ctx) ?: return null
        if (!canLook(ctx)) return null
        looks++
        lookEnds = false
        return queue.run(TurnQueue.Who.LIVE, 0) {
            val had = usedAt
            // A person was just using the model: their conversation stays in memory, and the look makes do with that engine.
            val lent = engine != null && had != 0L && now() - had < KEEP_FOR_CHAT_MS
            try {
                if (jpeg != null && withPicture != null && canSee(ctx) && (!lent || engine?.sees == true)) {
                    val e = if (lent) engine else loadSeeing(ctx, model)
                    if (e != null && !ended()) {
                        val eye = if (e.sees) running.value else null
                        if (eye != null) {
                            val memory = sight(ctx)
                            memory.looking(eye.model, build, true)
                            val said = try { ask(e, withPicture, jpeg) } catch (t: Throwable) {
                                CrashReporter.recordCaught("LocalLlm.look", t)
                                // The picture part failed on this phone: from now on only the readings are used.
                                if (t !is PromptTooLong) memory.off(eye.model, build)
                                unload()
                                null
                            } finally { memory.looking(eye.model, build, false) }
                            if (said != null || ended()) return@run said?.let { Look(it, true) }
                        }
                    }
                }
                if (ended()) return@run null
                val e = (if (lent) engine else try { load(ctx, model) } catch (t: Throwable) { CrashReporter.recordCaught("LocalLlm.load", t); null }) ?: return@run null
                if (running.value?.model?.legacy == true || running.value?.model == AiModels.FAST || ended()) return@run null
                try { ask(e, plain, null)?.let { Look(it, false) } } catch (t: Throwable) {
                    CrashReporter.recordCaught("LocalLlm.look", t)
                    val broke = running.value?.model
                    unload()
                    broke?.let { faulted(ctx, it) }
                    null
                }
            } finally {
                looking = null
                usedAt = if (lent && engine != null) had else 0L   // a look is not a use by the person
                unloadSoon(ctx)
            }
        }
    }

    private fun ended() = lookEnds || queue.wanted

    private fun ask(e: LlmEngine, a: LookAsk, jpeg: ByteArray?): String? = prime(e, ChatSetup(a.system, json = true, maxOutput = 90)).use { chat ->
        looking = chat
        var late = false
        // Off [clock], which may be busy waiting for this very look to end.
        val limit = watch.schedule({ late = true; runCatching { chat.stop() } }, LOOK_LIMIT_S, TimeUnit.SECONDS)
        try {
            if (ended()) return@use null
            val reply = if (jpeg != null) chat.look(jpeg, a.prompt, a.schema) else chat.send(a.prompt, a.schema)
            if (late && jpeg != null) slowLooks++
            reply.text.takeIf { !reply.stopped && !LlmText.garbled(it) }
        } finally { limit.cancel(false); looking = null }
    }
    private val watch = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "vigil-ai-look").apply { isDaemon = true } }

    /** Ends a live look, and nothing else. Safe from any thread; returns at once. */
    private fun endLook() {
        lookEnds = true
        looking?.let { l -> watch.execute { runCatching { l.stop() } } }
    }

    /**
     * The engine with the part that reads pictures, graphics chip first. The words part must have proven itself before. A
     * note on disk marks each try: a driver can end the whole app, and then pictures stay off for this version.
     */
    private fun loadSeeing(ctx: Context, model: AiModel): LlmEngine? {
        engine?.let { if (it.sees && running.value?.model == model) return it }
        val words = chips(ctx)
        fun proven(backend: String) = prefs(ctx).getString("tested:${model.id}:$backend", null) == build
        if (!proven(words.order(model, build).first())) {
            load(ctx, model) ?: return null
            if (ended()) return null
        }
        val backend = running.value?.takeIf { it.model == model }?.backend ?: words.order(model, build).first()
        if (!proven(backend)) return null
        unload()
        makeRoom()
        val memory = sight(ctx)
        for (eye in memory.order(model, build, gpu = backend == BackendMemory.GPU)) {
            memory.trying(model, build, eye)
            var started: LlmEngine? = null
            val good = try {
                started = LiteRtEngine.start(model, files(ctx).target(model).path, backend, workDir(ctx).path, context = model.context, vision = eye)
                // A chip can also read a picture without any error and see nothing in it.
                memory.proven(model, build, eye) || VisionMemory.sensible(started.open(ChatSetup("Answer briefly.", maxOutput = 16)).use { it.look(testPicture(), VisionMemory.TEST_QUESTION).text })
            } catch (t: Throwable) { CrashReporter.recordCaught("LocalLlm.see.$eye", t); false }
            if (!good) { runCatching { started?.close() }; memory.failed(model, build, eye); continue }
            memory.works(model, build, eye)
            memory.tested(model, build, eye)
            openContext = model.context
            engine = if (backend == BackendMemory.GPU) MarkedEngine(started!!) { words.writing(model, build, it) } else started
            running.value = Running(model, backend)
            watchMemory(ctx)
            return engine
        }
        return null
    }

    private fun testPicture(): ByteArray {
        val b = Bitmap.createBitmap(256, 256, Bitmap.Config.ARGB_8888)
        b.eraseColor(Color.RED)
        return java.io.ByteArrayOutputStream().also { b.compress(Bitmap.CompressFormat.JPEG, 90, it); b.recycle() }.toByteArray()
    }

    /** The live screen was left. What was loaded only for it is let go after a moment, unless another live screen has opened. */
    internal fun leaveLook() {
        endLook()
        val mine = looks
        clock.schedule({
            if (looks == mine) queue.run(TurnQueue.Who.WARM, 2_000) {
                val mineOnly = usedAt == 0L || now() - usedAt >= KEEP_FOR_CHAT_MS
                if (looks == mine && engine != null && mineOnly) unload()
            }
        }, LEAVE_MS, TimeUnit.MILLISECONDS)
    }

    fun heat(ctx: Context): Int = now(ctx).thermal
    /** The graphics chip did not work with this model here, so the processor is used. */
    fun onlyProcessor(ctx: Context): Boolean = active(ctx)?.let { !it.legacy && chips(ctx).gaveUpOnGpu(it, build) } ?: false
    fun tryGraphicsAgain(ctx: Context) {
        active(ctx)?.let { chips(ctx).forget(it, build); prefs(ctx).edit().remove("tested:${it.id}:${BackendMemory.GPU}").apply() }
        clock.execute { queue.run(TurnQueue.Who.CHAT, WAIT_CHAT_MS) { unload() } }
    }

    private fun problem(ctx: Context): String = when (val s = state.value) {
        is State.Failed -> s.why
        State.Unsupported -> if (!supported()) "Offline chat needs a 64-bit ARM phone. ShieldLark tools remain available." else "This phone does not have enough memory for the on-device AI. ShieldLark's guides and tools still work."
        State.Off -> "The on-device AI is off. Turn it on in AI settings to chat."
        is State.Downloading, is State.Waiting -> "The on-device AI is still downloading. ShieldLark's guides and tools work in the meantime."
        else -> "Download the on-device AI in AI settings to chat."
    }
    fun whyNot(ctx: Context): String { refresh(ctx); return problem(ctx) }
}
