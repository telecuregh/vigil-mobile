package app.vigil.security.autofill

import android.content.Context
import android.os.Handler
import android.os.Looper
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import app.vigil.security.vault.ItemType
import app.vigil.security.vault.VaultItem
import app.vigil.security.vault.VaultStore
import java.util.UUID

/**
 * Logins waiting for the vault to be unlocked or for a yes. They stay in this process's memory and are dropped after a
 * few minutes; the intent that opens the question carries only a random number, because intents pass through Android and the other app.
 */
object PendingSaves {
    private const val KEEP_MS = 5 * 60_000L
    private val waiting = LinkedHashMap<String, TypedLogin>()
    private val handler = Handler(Looper.getMainLooper())

    @Synchronized fun put(login: TypedLogin): String {
        val token = UUID.randomUUID().toString()
        while (waiting.size >= 4) waiting.remove(waiting.keys.first())
        waiting[token] = login
        handler.postDelayed({ drop(token) }, KEEP_MS)
        return token
    }
    @Synchronized fun get(token: String?): TypedLogin? = waiting[token]
    @Synchronized fun drop(token: String?) { waiting.remove(token) }
}

/** Writes a typed login to the vault. Each function returns false when the vault could not be written; [VaultStore.lastError] says why. */
object AutofillSaver {
    fun plan(ctx: Context, login: TypedLogin, target: AutofillPolicy.Target) =
        AutofillPolicy.savePlan(target, login.username, login.password, AutofillContext.logins(VaultStore.items.value), AutofillContext.suffixes(ctx))

    fun saveNew(ctx: Context, login: TypedLogin, target: AutofillPolicy.Target): Boolean {
        val place = AutofillContext.placeName(ctx, target)
        val base = buildMap {
            if (login.username.isNotBlank()) put("username", login.username)
            put("password", login.password)
            // Only an address a trusted browser reported is stored. What another app claims to show is not.
            if (target is AutofillPolicy.Target.Site) put("url", scheme(login, target) + target.host)
        }
        return store(VaultItem(type = ItemType.LOGIN, title = place, fields = linked(base, target)), "Login saved", place)
    }

    /** An address the browser gave without saying http or https is saved without either. */
    private fun scheme(login: TypedLogin, target: AutofillPolicy.Target.Site) = when {
        target.encrypted -> "https://"
        login.screen.webScheme.equals("http", ignoreCase = true) -> "http://"
        else -> ""
    }

    fun updatePassword(ctx: Context, id: String, login: TypedLogin, target: AutofillPolicy.Target): Boolean {
        val place = AutofillContext.placeName(ctx, target)
        return noted(VaultStore.change(id) { it.copy(fields = linked(it.fields + ("password" to login.password), target)) }, "Saved password updated", place)
    }

    fun link(ctx: Context, id: String, target: AutofillPolicy.Target): Boolean =
        noted(VaultStore.change(id) { it.copy(fields = linked(it.fields, target)) }, "Login allowed in an app", AutofillContext.placeName(ctx, target))

    private fun linked(fields: Map<String, String>, target: AutofillPolicy.Target) =
        if (target is AutofillPolicy.Target.App) AppLinks.add(fields, target.packageName, target.certs) else fields

    private fun store(item: VaultItem, event: String, place: String): Boolean = noted(VaultStore.upsert(item), event, place)

    private fun noted(saved: Boolean, event: String, place: String): Boolean {
        if (!saved) return false
        EventLog.add(EventKind.VAULT, Severity.INFO, event, place)
        return true
    }
}
