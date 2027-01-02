package app.vigil.security.ai.phone

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.view.autofill.AutofillManager
import androidx.core.app.NotificationManagerCompat
import app.vigil.security.ai.Answer
import app.vigil.security.autofill.AutofillContext
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Prefs
import app.vigil.security.i18n.tr
import app.vigil.security.license.Licensing
import app.vigil.security.overlay.ScreenCheck
import app.vigil.security.overlay.ScreenRules
import app.vigil.security.overlay.ScreenWatch
import app.vigil.security.overlay.VigilAccessibilityService
import app.vigil.security.vault.ItemType
import app.vigil.security.vault.VaultStore

/**
 * Answers [ScreenCommand]s. For signing in it only opens a page or an app: Vigil's assistant never types or reads a
 * password or code and never presses the sign-in button. The saved login is filled by Vigil's autofill after the person
 * unlocks and picks it.
 */
internal object ScreenAssist {
    private const val SCREEN = "Screen check"
    private const val SIGN = "Sign in"
    private const val RECENT_MS = 10 * 60_000L

    fun handle(ctx: Context, command: ScreenCommand, tainted: Boolean): Answer = try {
        when (command) {
            ScreenCommand.Access -> access(ctx)
            ScreenCommand.CheckScreen -> checkScreen(ctx)
            is ScreenCommand.SignIn -> signIn(ctx, command, tainted)
        }
    } catch (e: Exception) {
        CrashReporter.recordCaught("ScreenAssist", e)
        Answer(SCREEN, tr("ShieldLark could not do that on this phone."), verbatim = true)
    }

    private fun say(source: String, text: String, action: PhoneAction? = null, spoken: String = text, quoted: Boolean = false, route: String? = null) =
        Answer(source, text, route = route, quoted = quoted, action = action, verbatim = true, spoken = spoken)

    // ── Check this screen ────────────────────────────────────────────────────────

    private fun report(c: ScreenCheck, lead: String, more: String): Answer {
        val reasons = c.reasons.map { tr(it) }
        val text = listOf(lead, c.verdict()).filter { it.isNotBlank() }.joinToString(" ") +
            reasons.joinToString("") { "\n• $it" } + if (more.isBlank()) "" else "\n\n$more"
        val spoken = listOf(lead, c.verdict(), reasons.firstOrNull().orEmpty(), more).filter { it.isNotBlank() }.joinToString(" ")
        return say(SCREEN, text, spoken = spoken, quoted = reasons.isNotEmpty())
    }

    private fun disconnected(ctx: Context): Answer {
        val enabled = runCatching {
            app.vigil.security.core.A11y.isEnabled(ctx, VigilAccessibilityService::class.java)
        }.getOrNull()
        val message = when (enabled) {
            true -> "Android has screen access enabled, but ShieldLark isn't connected yet. Check ShieldLark in Accessibility and try again."
            false -> "Screen access is off. To let me check visible text, open Accessibility, then Installed apps, and choose ShieldLark."
            null -> "Screen access isn't connected. Check ShieldLark in Android Accessibility settings."
        }
        return say(SCREEN, tr(message), PhoneAction(ActionKind.A11Y_SETTINGS, tr("Open accessibility settings")))
    }

    private fun access(ctx: Context): Answer {
        val service = VigilAccessibilityService.current() ?: return disconnected(ctx)
        // Status does not arm the next check, pull text or report stale results.
        val message = when (service.rootInActiveWindow?.packageName?.toString()) {
            null -> "Screen access is connected, but Android isn't providing a window right now. Open the app you want to check and try again."
            service.packageName -> "Screen access is connected. ShieldLark is in front. Say ‘check my screen’, then switch to the other app within two minutes."
            else -> if (ScreenWatch.otherAppInFront(service))
                "Screen access is connected. Say ‘check my screen’ to check the current app for scams. I can check accessible text and links, not every image or protected screen."
            else "Screen access is connected. Open the app you want checked, then say ‘check my screen’."
        }
        val monitoring = when {
            ScreenWatch.expanded() -> "Watch other apps is on. I check available text as screens change."
            !Prefs.watchOtherApps -> "Watch other apps is off. You can enable it in Settings under Screen watching."
            else -> "Watch other apps needs the on-screen link scanning feature in your plan."
        }
        return say(SCREEN,tr(message) + " " + tr(monitoring))
    }

    private fun checkScreen(ctx: Context): Answer {
        val service = VigilAccessibilityService.current() ?: return disconnected(ctx)
        // Asked while another app is in front, for example by voice: read that one now.
        if (ScreenWatch.otherAppInFront(service)) ScreenWatch.check(service, asked = true)?.let { return report(it, it.app + ".", "") }
        ScreenWatch.arm()
        val next = tr("To check a screen, open it now. ShieldLark will check it once, within 2 minutes, and tell you in a notification.") +
            if (NotificationManagerCompat.from(ctx).areNotificationsEnabled()) "" else " " + tr("Notifications are off for ShieldLark, so turn them on or ask again afterwards.")
        val last = ScreenWatch.last.value?.takeIf { System.currentTimeMillis() - it.at < RECENT_MS }
            ?: return say(SCREEN, tr("ShieldLark cannot see another app while ShieldLark is in front.") + " " + next)
        val minutes = ((System.currentTimeMillis() - last.at) / 60_000).toInt()
        val lead = tr("The last screen checked was in") + " " + last.app + ", " +
            (if (minutes < 1) tr("less than a minute ago.") else tr("minutes ago:") + " " + minutes + ".")
        return report(last, lead, next)
    }

    // ── Signing in ───────────────────────────────────────────────────────────────

    private fun saved(): List<SignInSites.Saved>? = if (!VaultStore.unlocked.value) null
        else VaultStore.items.value.filter { it.type == ItemType.LOGIN && !it.decoy }.map { SignInSites.Saved(it.title, it.fields["url"]) }

    private fun signIn(ctx: Context, c: ScreenCommand.SignIn, tainted: Boolean): Answer {
        val pm = ctx.packageManager
        fun installed(pkg: String) = pm.getLaunchIntentForPackage(pkg) != null
        val vaultThere = AutofillContext.vaultReady(ctx)
        val logins = saved()
        val suffixes = AutofillContext.suffixes(ctx)
        val site = SignInSites.find(c.what, logins, suffixes, ::installed)
            ?: return say(SIGN, tr("ShieldLark does not know the address of that sign-in page. Say the web address, for example: sign in to example.com. Or save the login in the vault with its address.") +
                if (vaultThere && logins == null) " " + tr("Unlock the vault first if you already saved it.") else "",
                PhoneAction(ActionKind.OPEN_SCREEN, tr("Open the vault"), app = "vault"))

        // "Open my email" with its app on the phone: the app keeps the person signed in itself.
        val mailApp = if (c.app) site.apps.firstOrNull(::installed) else null
        if (mailApp != null) return act(PhoneAction(ActionKind.OPEN_APP, tr("Open") + " " + site.name, app = mailApp), tr("Opening") + " " + site.name + ".", tainted)

        // The page opens whatever is set up. What is missing for filling the login is said, not used as a reason to stop.
        val autofill = ctx.getSystemService(AutofillManager::class.java)
        val missing = when {
            !Licensing.has(Licensing.Feature.AUTOFILL) -> "This phone's plan does not include password autofill, so type your login yourself."
            !Prefs.autofillEnabled -> "Type your login yourself this time. To have it filled, turn on autofill in ShieldLark under More."
            autofill?.hasEnabledAutofillServices() != true -> "Type your login yourself this time. To have it filled, choose ShieldLark as your phone's autofill service in Android settings."
            !AutofillContext.allowed() -> "ShieldLark does not open the vault for the person holding the phone right now."
            !vaultThere -> "Type your login yourself this time. To have it filled, set up the vault in ShieldLark and save your login."
            logins != null && !SignInSites.hasLogin(logins, site, suffixes) -> "No login is saved for this site. Type it yourself, and save it in ShieldLark's vault to have it filled next time."
            else -> null
        }
        if (missing != null) return act(PhoneAction(ActionKind.SIGN_IN_PAGE, tr("Open the sign-in page"), details = site.url, target = site.url),
            tr("Opening the sign-in page for") + " " + site.name + ". " + tr(missing), tainted)

        val words = StringBuilder(tr("Opening the sign-in page for") + " " + site.name + ". " +
            tr("Tap the user name or password box, choose your login from ShieldLark and unlock with your fingerprint or screen lock if asked. Check it, then tap Sign in yourself."))
        val browser = pm.resolveActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://example.org/")), 0)?.activityInfo?.packageName
        if (browser != null && browser != "android") {
            if (!AutofillContext.browsers(ctx).trusts(browser, AutofillContext.certs(ctx, browser)))
                words.append(' ').append(tr("ShieldLark does not fill in your default browser. Use Chrome or another well-known browser."))
            else if ("chrome" in browser)
                words.append(' ').append(tr("If Chrome offers nothing, open Chrome settings, Autofill services, and choose Autofill using another service."))
        }
        return act(PhoneAction(ActionKind.SIGN_IN_PAGE, tr("Open the sign-in page"), details = site.url, target = site.url), words.toString(), tainted)
    }

    /** Opens at once, unless an email or message has been part of the chat: then it waits for the person's tap. */
    private fun act(action: PhoneAction, words: String, tainted: Boolean): Answer {
        val now = ActionGate.runsAtOnce(action.kind, tainted, app.vigil.security.agent.Asks.now)
        return say(SIGN, if (now) words else tr("Check this, then tap the button.") + "\n\n" + action.details.ifBlank { action.label } + "\n\n" + words, action,
            spoken = if (now) words else tr("Check it on your screen, then tap the button.")).copy(runNow = now)
    }
}
