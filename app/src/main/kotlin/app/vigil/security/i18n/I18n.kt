package app.vigil.security.i18n

import android.app.LocaleManager
import android.content.ComponentCallbacks
import android.content.Context
import android.content.res.Configuration
import android.content.res.Resources
import android.icu.text.PluralRules
import android.os.Build
import android.os.LocaleList
import android.os.Looper
import androidx.compose.runtime.mutableIntStateOf
import app.vigil.security.core.CrashReporter
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Vigil's English in the chosen language. For text that is about to be shown, spoken or put in a notification. */
fun tr(text: String): String = I18n.tr(text)

/** The same for text that Android accepts as a CharSequence. Styled text is left as it is. */
fun tr(text: CharSequence): CharSequence = if (text is String) I18n.tr(text) else text

/** Marks a person's own words (a message, a name, a vault entry) so they are shown exactly as they are. */
fun raw(text: String): String = Raw.mark(text)
@JvmName("rawOrNull") fun raw(text: String?): String? = text?.let { Raw.mark(it) }

/** A language the person can pick. English is always there and needs no file. */
data class Language(val code: String, val name: String, val locale: String)

/**
 * The app's language. Inside Vigil everything is English; [tr] translates at the edge. The catalog is read once on a
 * background thread. Until it is ready, and for anything it does not hold, the English text is shown: a warning is
 * never withheld because of its language.
 */
object I18n {
    private const val SETTINGS = "vigil_language"
    private const val KEY = "tag"
    private const val FOLLOW_PHONE = ""
    /** Longest a caller waits for the catalog right after the app starts: a notification in the wrong language is worse than a short wait. */
    private const val WAIT_BACKGROUND_MS = 1_500L
    private const val WAIT_MAIN_MS = 300L

    /** Goes up when the language changes, so that open screens draw again. */
    val version = mutableIntStateOf(0)

    @Volatile private var app: Context? = null
    @Volatile private var translator: Translator? = null
    @Volatile private var firstLoad: CountDownLatch? = null
    @Volatile private var listed: List<Language> = emptyList()
    @Volatile private var mainWaited = false
    @Volatile private var ask: AskLanguage? = null
    private var changed: () -> Unit = {}
    private val loader = Executors.newSingleThreadExecutor { r -> Thread(r, "vigil-language").apply { isDaemon = true } }

    /** Call first in the app's start-up. Returns at once. [onChange] runs on a background thread after a language is loaded. */
    fun init(ctx: Context, onChange: () -> Unit = {}) {
        if (app != null) return
        app = ctx.applicationContext
        changed = onChange
        firstLoad = CountDownLatch(1)
        reload()
        ctx.applicationContext.registerComponentCallbacks(object : ComponentCallbacks {
            override fun onConfigurationChanged(newConfig: Configuration) = reload()
            @Deprecated("Deprecated in Java") override fun onLowMemory() {}
        })
    }

    /** English plus every language in `assets/i18n/languages.json`. */
    fun languages(): List<Language> = listOf(Language("en", "English", "en-US")) + listed

    /** The person's choice: "" to follow the phone, or a language code. */
    fun choice(ctx: Context): String {
        if (Build.VERSION.SDK_INT >= 33) {
            val set = runCatching { ctx.getSystemService(LocaleManager::class.java)?.applicationLocales }.getOrNull()
            return if (set == null || set.isEmpty) FOLLOW_PHONE else set[0].language
        }
        return ctx.getSharedPreferences(SETTINGS, Context.MODE_PRIVATE).getString(KEY, FOLLOW_PHONE).orEmpty()
    }

    /** Android 13 and newer keeps the choice itself, so it is the same one as in the phone's own settings. */
    fun choose(ctx: Context, code: String) {
        val tag = languages().firstOrNull { it.code == code }?.locale.orEmpty()
        if (Build.VERSION.SDK_INT >= 33) runCatching {
            ctx.getSystemService(LocaleManager::class.java)?.applicationLocales = if (tag.isEmpty()) LocaleList.getEmptyLocaleList() else LocaleList.forLanguageTags(tag)
        }.onFailure { CrashReporter.recordCaught("I18n.choose", it) }
        else ctx.getSharedPreferences(SETTINGS, Context.MODE_PRIVATE).edit().putString(KEY, code).apply()
        reload()
    }

    /** The code of the language in use ("en" when nothing is translated). */
    fun code(): String = translator?.catalog?.code ?: "en"

    /** The locale for speech, dictation, dates and numbers. */
    fun locale(): Locale = Locale.getDefault()

    fun tr(text: String): String {
        val t = translator ?: awaitFirst() ?: return Raw.strip(text)
        return try { t.tr(text) } catch (e: Exception) { CrashReporter.recordCaught("I18n.tr", e); Raw.strip(text) }
    }

    /** Translates only a text that is, as a whole, one of Vigil's own phrases. */
    fun trWhole(text: String): String = (translator ?: awaitFirst())?.trWhole(text) ?: text

    /** A question typed in the app's language, in the English the on-phone assistant understands. See [AskLanguage]. */
    fun question(text: String): String = try { ask?.toEnglish(text) ?: text } catch (e: Exception) { CrashReporter.recordCaught("I18n.question", e); text }

    /** The words the person really typed, for the model and the screen. */
    fun originalQuestion(english: String): String = ask?.original(english) ?: english

    private fun awaitFirst(): Translator? {
        val latch = firstLoad ?: return null
        if (latch.count == 0L) return translator
        val main = Looper.myLooper() == Looper.getMainLooper()
        if (main && mainWaited) return null
        runCatching { latch.await(if (main) WAIT_MAIN_MS else WAIT_BACKGROUND_MS, TimeUnit.MILLISECONDS) }
        if (main) mainWaited = true
        return translator
    }

    private fun reload() {
        val ctx = app ?: return
        loader.execute {
            try { load(ctx) } catch (t: Throwable) { CrashReporter.recordCaught("I18n.load", t) } finally { firstLoad?.countDown() }
        }
    }

    private fun load(ctx: Context) {
        if (listed.isEmpty()) listed = read(ctx, "languages")?.let { list ->
            (Json.parseToJsonElement(list) as JsonArray).map { it.jsonObject }.mapNotNull { o ->
                fun s(k: String) = o[k]?.jsonPrimitive?.contentOrNull
                Language(s("code") ?: return@mapNotNull null, s("name") ?: return@mapNotNull null, s("locale") ?: s("code")!!)
            }
        }.orEmpty()
        val picked = choice(ctx)
        val phone = Resources.getSystem().configuration.locales
        val code = picked.ifEmpty { firstKnown(phone) }
        // Before Android 13 there is no system setting for one app's language, so dates and numbers follow it from here.
        if (Build.VERSION.SDK_INT < 33) Locale.setDefault(if (picked.isEmpty()) phone[0] else Locale.forLanguageTag(languages().firstOrNull { it.code == code }?.locale ?: code))
        if (code == this.code()) return
        val catalog = if (code == "en") null else read(ctx, code)?.let { Catalog.parse(it) }
        val rules = runCatching { PluralRules.forLocale(Locale(code)) }.getOrNull()
        ask = if (catalog == null) null else read(ctx, "ask-$code")?.let { AskLanguage.parse(it) }
        translator = catalog?.let { c -> Translator(c, Locale.getDefault().takeIf { it.language == code } ?: Locale(code)) { n -> rules?.select(n) ?: if (n == 1.0) "one" else "other" } }
        firstLoad?.countDown()
        version.intValue++
        changed()
    }

    /** The first of the phone's languages that Vigil has, as Android itself would choose. English when there is none. */
    private fun firstKnown(list: LocaleList): String {
        for (i in 0 until list.size()) { val l = list[i].language; if (l == "en" || listed.any { it.code == l }) return l }
        return "en"
    }

    private fun read(ctx: Context, name: String): String? =
        runCatching { ctx.assets.open("i18n/$name.json").bufferedReader().use { it.readText() } }.getOrNull()
}
