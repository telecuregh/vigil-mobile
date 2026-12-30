package app.vigil.security.breachlist

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import app.vigil.security.R
import app.vigil.security.VigilApp
import app.vigil.security.autofill.AutofillContext
import app.vigil.security.behavioral.TrustManager
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.NoticeIds
import app.vigil.security.core.Notifier
import app.vigil.security.core.Quiet.hush
import app.vigil.security.i18n.tr
import app.vigil.security.license.Licensing
import app.vigil.security.ui.MainActivity
import app.vigil.security.vault.VaultHints
import app.vigil.security.vault.VaultItem
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.json.JsonElement

/**
 * Hacked-company alerts. Vigil's server sends every phone the same signed list inside the knowledge pack; this compares it
 * with the vault, on the phone. No match is ever sent, logged or put in the activity log.
 *
 * It compares when a list arrives (or at app start) and when the vault changes, both through [VaultHints], so it also works
 * while the vault is locked. The screen itself compares the open vault.
 */
internal object BreachWatch : VaultHints.Part {
    const val ROUTE = "hacked_sites"
    override val name = "hackedsites"

    /** [present] false: the knowledge on this phone carries no list, which is not the same as an empty one. */
    data class ListState(val companies: List<HackedCompany> = emptyList(), val issuedAt: Long = 0, val present: Boolean = false)
    private val _list = MutableStateFlow(ListState())
    val list: StateFlow<ListState> get() = _list
    /** Goes up when the person hides an entry or shows the hidden ones again, so that open screens compare anew. */
    private val _changes = MutableStateFlow(0)
    val changes: StateFlow<Int> get() = _changes
    private val lock = Any()

    /** The list of the knowledge pack in use, or null when there is none or the plan has no updates. Not on the main thread. */
    fun applyPack(ctx: Context, field: JsonElement?, issuedAt: Long) {
        _list.value = if (field == null) ListState() else ListState(BreachList.parse(field, issuedAt), issuedAt, present = true)
        try { synchronized(lock) { load(ctx)?.let { old -> val now = old.takenOver(_list.value.companies); if (now != old) save(ctx, now); tell(ctx, now) } } } catch (_: StorageAway) { /* compared again at the next start, list or vault change */ } catch (e: Exception) { CrashReporter.recordCaught("BreachWatch.applyPack", e) }
    }

    override fun update(ctx: Context, items: List<VaultItem>): Unit = synchronized(lock) {
        val old = try { load(ctx) } catch (_: StorageAway) { return }
        val now = (old ?: BreachHints()).takenOver(_list.value.companies).withVault(items, AutofillContext.suffixes(ctx))
        if (now != old) save(ctx, now)
        val companies = _list.value.companies
        // The last password was changed: the notice about it has done its work.
        if (old != null && companies.isNotEmpty() && old.affectedBy(companies).any { it.verdict == Verdict.CHANGE } && now.affectedBy(companies).none { it.verdict == Verdict.CHANGE })
            NotificationManagerCompat.from(ctx).cancel(NoticeIds.HACKED_COMPANY)
        tell(ctx, now)
    }

    /** @throws StorageAway when nothing can be said about what is saved. Callers then change nothing. */
    private fun load(ctx: Context): BreachHints? = BreachStore.load(VaultHints.look(ctx, name))
    private fun save(ctx: Context, hints: BreachHints) = VaultHints.write(ctx, name, hints.encode())

    private fun tell(ctx: Context, hints: BreachHints) {
        val companies = _list.value.companies
        if (companies.isEmpty() || hints.sites.isEmpty() || !Licensing.has(Licensing.Feature.VAULT)) return
        // Someone else is using the phone, or notices are off: nothing counts as told, so it is said at the next chance.
        if (TrustManager.restrictions.value?.canAccessVault == false || !Notifier.canNotify(ctx)) return
        val notice = BreachNotices.next(hints, companies) ?: run { if (!hints.compared) save(ctx, hints.copy(compared = true)); return }
        // Remembered first: if that fails, one notice is missed now and tried again later, instead of the same one every day.
        if (!save(ctx, notice.hints)) return
        show(ctx, notice)
    }

    private fun show(ctx: Context, notice: Notice) {
        val open = Intent(ctx, MainActivity::class.java).setFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP).putExtra("route", ROUTE)
        val tap = PendingIntent.getActivity(ctx, NoticeIds.HACKED_COMPANY, open, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        fun base(title: String, text: String) = NotificationCompat.Builder(ctx, VigilApp.CH_IDENTITY).setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(tr(title)).setContentText(tr(text)).setStyle(NotificationCompat.BigTextStyle().bigText(tr(text))).setContentIntent(tap).setAutoCancel(true)
        val n = base(notice.title, notice.text).setPriority(if (notice.urgent) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
            // Kept off other screens (a watch or a paired computer), where it would be readable to others.
            .setLocalOnly(true).setVisibility(NotificationCompat.VISIBILITY_PRIVATE).setPublicVersion(base(BreachNotices.PUBLIC_TITLE, BreachNotices.PUBLIC_TEXT).build())
            .hush(ctx, "Hacked company notice").build()
        try { NotificationManagerCompat.from(ctx).notify(NoticeIds.HACKED_COMPANY, n) } catch (_: SecurityException) { }
    }

    // ---- The screen, with the vault open ----------------------------------------------------------------------------------------

    /** Null when the list of website endings could not be read, so nothing can be compared. Throws [StorageAway] when it is not known what the person hid. Blocking. */
    fun check(ctx: Context, items: List<VaultItem>): MatchResult? {
        val suffixes = AutofillContext.suffixes(ctx) ?: return null
        val hints = synchronized(lock) { load(ctx) }?.takenOver(_list.value.companies)
        return BreachMatch.match(items, _list.value.companies, suffixes) { c, i, v -> hints?.isDone(c, i, v) == true }
    }
    fun hiddenCount(ctx: Context): Int = try { synchronized(lock) { load(ctx)?.done?.size ?: 0 } } catch (_: StorageAway) { 0 }

    /** The person dealt with every company listed for this login. Returns false when that could not be saved. */
    fun settle(ctx: Context, a: Affected): Boolean = edit(ctx) { it.withDone(a) }
    fun showHidden(ctx: Context): Boolean = edit(ctx) { it.copy(done = emptySet()) }

    private fun edit(ctx: Context, change: (BreachHints) -> BreachHints): Boolean = try {
        synchronized(lock) { val next = change((load(ctx) ?: BreachHints()).takenOver(_list.value.companies)); save(ctx, next); load(ctx) == next }.also { _changes.value++ }
    } catch (_: StorageAway) { false } catch (e: Exception) { CrashReporter.recordCaught("BreachWatch.edit", e); false }
}
