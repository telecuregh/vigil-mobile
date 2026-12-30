package app.vigil.security.files

import app.vigil.security.malware.AppCheckText
import app.vigil.security.malware.AppLevel
import app.vigil.security.malware.AppVerdict
import app.vigil.security.radar.SpyAdvice
import app.vigil.security.radar.SpyList

/** The certificates an app proves it is signed with, as upper-case SHA-1. [history] ends with the current one. */
data class Signers(val current: Set<String>, val history: List<String>, val multiple: Boolean)

enum class SameMaker { YES, OLDER_KEY, NO, UNKNOWN }

/** What an APK file says about itself, read by Android's own parser. */
data class ApkFacts(
    val packageName: String,
    val permissions: Set<String>,
    val accessibility: Boolean,
    val deviceAdmin: Boolean,
    val signers: Signers,
    val spy: SpyList.Match? = null,
    val spyListDate: String = "",
    /** The name of the app already on this phone with the same app ID, or null. */
    val installedAs: String? = null,
    val sameMaker: SameMaker = SameMaker.UNKNOWN,
    /** What taking the file apart showed, or null when that was not possible. */
    val check: AppVerdict? = null,
)

/**
 * What in an APK's manifest and signature is worth saying. Almost every app asks for something sensitive, so one
 * permission is never mentioned. Only a listed app, a wrong signer, or a full set of powers that theft apps depend on is.
 * Pure Kotlin.
 */
object ApkRules {
    /** [proof]: a named source lists it. [quiet]: worth reading, never a reason to warn. Otherwise it is a caution. */
    data class Note(val text: String, val proof: Boolean, val quiet: Boolean = false)

    private const val P = "android.permission."
    private val READS_TEXTS = setOf(P + "RECEIVE_SMS", P + "READ_SMS")
    private const val DRAWS_OVER = P + "SYSTEM_ALERT_WINDOW"

    fun sameMaker(file: Signers, installed: Signers): SameMaker = when {
        file.current.isEmpty() || installed.current.isEmpty() -> SameMaker.UNKNOWN
        // Several signers count only as the full set; Android does not let such apps change keys.
        file.multiple || installed.multiple -> if (file.current == installed.current) SameMaker.YES else SameMaker.NO
        // The file proves it was handed on from the key the installed app uses.
        installed.current.all { it in file.history || it in file.current } -> SameMaker.YES
        // Signed with a key the maker has since replaced. Not a stranger, but not a normal update either.
        file.current.all { it in installed.history } -> SameMaker.OLDER_KEY
        else -> SameMaker.NO
    }

    fun notes(f: ApkFacts): List<Note> {
        val out = ArrayList<Note>()
        f.spy?.takeIf { !it.visible }?.let {
            out += Note("This installs ${it.family}, which is on ${SpyList.SOURCE} (${f.spyListDate}). Apps on that list are used to watch someone's phone in secret.", proof = true)
        }
        // Checked before the maker is trusted: a harmful app can bring its own update.
        when (f.check?.level) {
            AppLevel.KNOWN_HARMFUL -> out += Note("Known harmful. ${f.check.proof}", proof = true)
            AppLevel.BEHAVES_LIKE_HARMFUL -> out += Note("${AppCheckText.BEHAVES} " + f.check.reasons.joinToString(" ") { it.text }, proof = false)
            else -> {}
        }
        // An update from the same maker asks for what the installed app already has.
        if (f.sameMaker == SameMaker.YES) return out
        if (f.installedAs != null && f.sameMaker == SameMaker.NO) {
            out += Note("It has the same app ID as ${f.installedAs}, which is already on this phone, but someone else signed it, so it is not an update from that app's maker. " +
                "Don't remove the app you have to make room for it.", proof = false)
        }
        val texts = f.permissions.any { it in READS_TEXTS }
        val overlay = DRAWS_OVER in f.permissions
        // Tools that connect a phone to a computer openly ask for these same powers (KDE Connect is one), so when the file
        // could be taken apart its own verdict above counts, and powers alone are only listed.
        if (f.check != null) {
            if (f.check.level == AppLevel.NOTHING) f.check.reasons.forEach { out += Note(it.text, proof = false, quiet = true) }
            if (!f.check.finished) out += Note("Not fully checked: part of this app could not be read.", proof = false, quiet = true)
        } else when {
            f.accessibility && texts && overlay -> out += Note("It asks for three powers together: reading your texts, controlling your screen and drawing over other apps. " +
                "Apps that steal bank logins need this set. Only install it if you know who made it and why it needs all three.", proof = false)
            f.accessibility && texts && f.deviceAdmin -> out += Note("It asks for three powers together: reading your texts, controlling your screen and blocking its own removal. " +
                "Apps that take over phones need this set. Only install it if you know who made it and why it needs all three.", proof = false)
        }
        if (f.signers.current.any { it in SpyList.PUBLIC_TEST_KEYS } && (f.accessibility || f.deviceAdmin)) {
            out += Note("It is signed with a public example key that anyone can use, so nobody can tell who made it, and it asks to control your screen or manage your phone.", proof = false)
        }
        return out
    }
}
