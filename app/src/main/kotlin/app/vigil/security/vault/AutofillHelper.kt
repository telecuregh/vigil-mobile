@file:Suppress("DEPRECATION") // The RemoteViews forms work on every version ShieldLark supports; their replacements need Android 13.
package app.vigil.security.vault

import app.vigil.security.i18n.tr
import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.IntentSender
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.service.autofill.FillContext
import android.service.autofill.FillResponse
import android.service.autofill.SaveInfo
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import app.vigil.security.autofill.AutofillAuthActivity
import app.vigil.security.autofill.AutofillContext
import app.vigil.security.autofill.AutofillContext.username
import app.vigil.security.autofill.AutofillPolicy
import app.vigil.security.autofill.AutofillScreen
import app.vigil.security.autofill.CardExpiry
import app.vigil.security.autofill.FieldClassifier
import app.vigil.security.autofill.FieldSignals
import app.vigil.security.autofill.FieldType
import app.vigil.security.autofill.ScreenField
import app.vigil.security.autofill.TypedLogin
import java.util.concurrent.atomic.AtomicInteger

/**
 * Reads another app's screen and builds what Android shows on it. Which logins may be offered is decided in
 * [AutofillPolicy]; this file never adds a match of its own.
 */
object AutofillHelper {
    private const val MAX_SUGGESTIONS = 8

    // ── Reading the screen ─────────────────────────────────────────────────────

    /** Every box on the screen that a person could type in, in screen order. Boxes the app has hidden are left out on purpose. */
    fun extractFields(structure: AssistStructure): List<ScreenField> {
        val out = ArrayList<ScreenField>()
        for (i in 0 until structure.windowNodeCount) structure.getWindowNodeAt(i).rootViewNode?.let { walk(it, null, null, out) }
        return out
    }

    private fun walk(node: AssistStructure.ViewNode, parentDomain: String?, parentScheme: String?, out: MutableList<ScreenField>) {
        // A hidden card or password box next to a visible one is how a page would collect more than the person meant to give.
        if (node.visibility != View.VISIBLE) return
        // Some browsers name the site only on the form around the boxes, others on each box; a frame from another site names its own.
        val own = node.webDomain?.takeIf { it.isNotBlank() }
        val domain = own ?: parentDomain
        val scheme = if (own != null) node.webScheme else parentScheme
        val id = node.autofillId
        if (id != null) {
            val html = node.htmlInfo
            val tag = html?.tag?.lowercase()
            fun attr(name: String) = html?.attributes?.firstOrNull { it.first.equals(name, ignoreCase = true) }?.second.orEmpty()
            val typeable = html == null || tag == "input" || tag == "select"
            if (typeable) {
                val type = FieldClassifier.classify(FieldSignals(
                    hints = node.autofillHints?.toList().orEmpty(), idEntry = node.idEntry.orEmpty(),
                    htmlType = if (html == null) null else attr("type").ifEmpty { if (tag == "select") "select-one" else "" },
                    htmlName = attr("name"), htmlId = attr("id"), inputType = node.inputType))
                if (type != FieldType.UNKNOWN) out += ScreenField(id, type, domain, scheme, node.isFocused, node.autofillType,
                    if (node.autofillType == View.AUTOFILL_TYPE_LIST) node.autofillOptions?.map { it.toString() }.orEmpty() else emptyList(),
                    node.autofillValue?.takeIf { it.isText }?.textValue?.toString() ?: node.text?.toString().orEmpty())
            }
        }
        for (i in 0 until node.childCount) walk(node.getChildAt(i), domain, scheme, out)
    }

    /**
     * The boxes that belong with the one the person tapped: same website, and either the login boxes or the card boxes.
     * Never both, and never boxes of another site shown in a frame on the same page.
     */
    fun screen(packageName: String, fields: List<ScreenField>): AutofillScreen? {
        val lead = fields.firstOrNull { it.focused } ?: fields.firstOrNull { it.type.isPassword } ?: fields.firstOrNull { it.type.isCard } ?: return null
        val group = fields.filter { it.webDomain == lead.webDomain }.filter { it.type.isCard == lead.type.isCard }
        return AutofillScreen(packageName, lead.webDomain, lead.webScheme, group)
    }

    // ── What Android shows ─────────────────────────────────────────────────────

    private fun row(ctx: Context, title: String, detail: String) = RemoteViews(ctx.packageName, android.R.layout.simple_list_item_2).apply {
        setTextViewText(android.R.id.text1, tr(title))
        setTextViewText(android.R.id.text2, tr(detail))
    }

    private val requestCodes = AtomicInteger(java.security.SecureRandom().nextInt())

    /**
     * Android starts this through the app being filled, and lets that app add to the intent. What Vigil puts in here
     * itself cannot be replaced that way, so the activity reads the screen only from [AutofillScreen], never from the
     * copy that arrives with the intent.
     */
    private fun ask(ctx: Context, screen: AutofillScreen, mode: String, itemId: String? = null, clientState: Bundle? = null): IntentSender {
        val intent = AutofillAuthActivity.intent(ctx, mode).putExtra(AutofillAuthActivity.EXTRA_SCREEN, screen.toBundle())
            .putExtra(AutofillAuthActivity.EXTRA_ITEM, itemId.orEmpty()).putExtra(AutofillAuthActivity.EXTRA_STATE, clientState ?: Bundle())
        // Android adds the screen to this intent, so it has to stay changeable; it names its target, so it can only open Vigil.
        val flags = PendingIntent.FLAG_CANCEL_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
        return PendingIntent.getActivity(ctx, requestCodes.incrementAndGet(), intent, flags).intentSender
    }

    /** Null when there is nothing to offer and nothing worth saving. */
    fun buildFillResponse(ctx: Context, screen: AutofillScreen, target: AutofillPolicy.Target, unlocked: Boolean, items: List<VaultItem>, clientState: Bundle?): FillResponse? {
        if (target is AutofillPolicy.Target.Unknown) return null
        val place = AutofillContext.placeName(ctx, target)
        return if (screen.fields.any { it.type.isCard }) cardResponse(ctx, screen, place, unlocked, items) else loginResponse(ctx, screen, target, place, unlocked, items, clientState)
    }

    private fun cardResponse(ctx: Context, screen: AutofillScreen, place: String, unlocked: Boolean, items: List<VaultItem>): FillResponse? {
        if (screen.fields.none { it.type == FieldType.CARD_NUMBER || it.type == FieldType.CARD_CVV }) return null
        if (unlocked && items.none { it.type == ItemType.CARD && !it.decoy }) return null
        val ds = Dataset.Builder(row(ctx, "Use a card from ShieldLark", "You choose the card for $place"))
        screen.fields.forEach { ds.setValue(it.id, null) }
        ds.setAuthentication(ask(ctx, screen, AutofillAuthActivity.MODE_CARD))
        return FillResponse.Builder().addDataset(ds.build()).build()
    }

    private fun loginResponse(ctx: Context, screen: AutofillScreen, target: AutofillPolicy.Target, place: String, unlocked: Boolean, items: List<VaultItem>, clientState: Bundle?): FillResponse? {
        val user = screen.usernameField()
        val password = screen.fields.firstOrNull { it.type == FieldType.PASSWORD }
        val anyPassword = screen.fields.any { it.type.isPassword }
        // A lone email box is a newsletter more often than a login; a first step that says "user name" is one.
        if (!anyPassword && user?.type != FieldType.USERNAME) return null
        val state = Bundle(clientState ?: Bundle.EMPTY)
        val builder = FillResponse.Builder()
        val save = saveInfo(screen, place, user, state)
        save?.let { builder.setSaveInfo(it) }
        if (!anyPassword && user != null) { state.putParcelable(STATE_USER, user.id); state.putString(STATE_PACKAGE, screen.packageName) }
        builder.setClientState(state)

        val fillable = listOfNotNull(user, password)
        if (fillable.isEmpty()) return if (save != null) builder.build() else null
        if (!unlocked) {
            builder.setAuthentication(fillable.map { it.id }.toTypedArray(), ask(ctx, screen, AutofillAuthActivity.MODE_UNLOCK, clientState = clientState), row(ctx, "Unlock ShieldLark", "To fill a login for $place"))
            return builder.build()
        }
        var added = 0
        for (m in AutofillPolicy.matches(target, AutofillContext.logins(items), AutofillContext.suffixes(ctx))) {
            if (added == MAX_SUGGESTIONS) break
            val item = items.firstOrNull { it.id == m.id } ?: continue
            val ds = if (m.ask == AutofillPolicy.Ask.NOTHING) loginDataset(ctx, screen, item, place) else askFirst(ctx, screen, item, place)
            if (ds != null) { builder.addDataset(ds); added++ }
        }
        return if (added > 0 || save != null) builder.build() else null
    }

    private fun loginLabel(item: VaultItem, place: String) = item.username().let { if (it.isBlank()) place else "$it · $place" }

    /** The real values. Only the user name and password boxes of this screen are ever named here. */
    fun loginDataset(ctx: Context, screen: AutofillScreen, item: VaultItem, place: String): Dataset? {
        val ds = Dataset.Builder(row(ctx, item.title, loginLabel(item, place)))
        var any = false
        screen.usernameField()?.let { f -> item.username().takeIf { it.isNotBlank() }?.let { ds.setValue(f.id, AutofillValue.forText(it)); any = true } }
        // No text filter on the password: a filter would let the list narrow as someone types guesses.
        screen.fields.firstOrNull { it.type == FieldType.PASSWORD }?.let { f -> item.fields["password"]?.takeIf { it.isNotEmpty() }?.let { ds.setValue(f.id, AutofillValue.forText(it), null as java.util.regex.Pattern?); any = true } }
        return if (any) ds.build() else null
    }

    /** Carries no values: the login is released only after the question in [AutofillAuthActivity] is answered. */
    private fun askFirst(ctx: Context, screen: AutofillScreen, item: VaultItem, place: String): Dataset? {
        val fields = listOfNotNull(screen.usernameField(), screen.fields.firstOrNull { it.type == FieldType.PASSWORD })
        if (fields.isEmpty()) return null
        val ds = Dataset.Builder(row(ctx, item.title, "Check first · $place"))
        fields.forEach { ds.setValue(it.id, null) }
        return ds.setAuthentication(ask(ctx, screen, AutofillAuthActivity.MODE_LOGIN, item.id)).build()
    }

    private fun cardValue(f: ScreenField, item: VaultItem): AutofillValue? {
        val text = when (f.type) {
            FieldType.CARD_NUMBER -> item.fields["number"]?.filter { it.isDigit() }
            FieldType.CARD_CVV -> item.fields["cvv"]
            FieldType.CARD_NAME -> item.fields["cardholder"]
            else -> CardExpiry.forField(f.type, item.fields["expiry"].orEmpty())
        }?.takeIf { it.isNotBlank() } ?: return null
        return when (f.autofillType) {
            View.AUTOFILL_TYPE_LIST -> CardExpiry.optionIndex(f.type, text, f.options).takeIf { it >= 0 }?.let { AutofillValue.forList(it) }
            View.AUTOFILL_TYPE_TEXT -> AutofillValue.forText(text)
            else -> null
        }
    }

    /** What the person would hand over with this card on this screen, in words. */
    fun cardParts(screen: AutofillScreen, item: VaultItem): List<String> = screen.fields.filter { cardValue(it, item) != null }.map {
        when (it.type) { FieldType.CARD_NUMBER -> "card number"; FieldType.CARD_CVV -> "security code"; FieldType.CARD_NAME -> "name on card"; else -> "expiry date" }
    }.distinct()

    fun cardDataset(ctx: Context, screen: AutofillScreen, item: VaultItem, place: String): Dataset? {
        val ds = Dataset.Builder(row(ctx, item.title, place))
        var any = false
        screen.fields.forEach { f -> cardValue(f, item)?.let { ds.setValue(f.id, it); any = true } }
        return if (any) ds.build() else null
    }

    // ── Saving ─────────────────────────────────────────────────────────────────

    private const val STATE_USER = "user_id"
    private const val STATE_PACKAGE = "package"

    /** Asks Android to offer "Save to Vigil?" once a password was typed. Android shows the question; nothing is read before the person says yes. */
    private fun saveInfo(screen: AutofillScreen, place: String, user: ScreenField?, state: Bundle): SaveInfo? {
        val passwords = screen.fields.filter { it.type.isPassword }
        if (passwords.isEmpty()) {
            // First step of a two-step sign-in: remember the user name box, but do not ask to save a name on its own.
            return user?.let { SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_USERNAME, arrayOf(it.id)).setFlags(SaveInfo.FLAG_DELAY_SAVE).build() }
        }
        val main = passwords.firstOrNull { it.type == FieldType.NEW_PASSWORD } ?: passwords.first()
        val earlier = if (user == null && state.getString(STATE_PACKAGE) == screen.packageName) state.getParcelable<AutofillId>(STATE_USER) else null
        val optional = (passwords.map { it.id } + listOfNotNull(user?.id, earlier)).filter { it != main.id }.distinct()
        return SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD, arrayOf(main.id))
            .apply { if (optional.isNotEmpty()) setOptionalIds(optional.toTypedArray()) }
            .setDescription(tr("ShieldLark keeps this login for $place in your encrypted vault."))
            .setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE).build()
    }

    /** The login the person typed, from the last screen and, for the user name, the steps before it. Null when no usable password was typed. */
    fun typedLogin(contexts: List<FillContext>): TypedLogin? {
        val last = contexts.lastOrNull()?.structure ?: return null
        val pkg = last.activityComponent?.packageName ?: return null
        val fields = extractFields(last)
        val lead = fields.firstOrNull { it.type.isPassword && it.value.isNotEmpty() } ?: return null
        val group = fields.filter { it.webDomain == lead.webDomain && !it.type.isCard }
        val screen = AutofillScreen(pkg, lead.webDomain, lead.webScheme, group)
        val password = FieldClassifier.passwordToSave(group.map { it.type to it.value }) ?: return null
        val user = screen.usernameField()?.value?.trim().orEmpty().ifEmpty {
            contexts.dropLast(1).asReversed().firstNotNullOfOrNull { c ->
                if (c.structure.activityComponent?.packageName != pkg) return@firstNotNullOfOrNull null
                val before = extractFields(c.structure).filter { it.webDomain == lead.webDomain && !it.type.isCard }
                AutofillScreen(pkg, lead.webDomain, lead.webScheme, before).usernameField()?.value?.trim()?.takeIf { it.isNotEmpty() }
            }.orEmpty()
        }
        return TypedLogin(screen.withoutValues(), user, password)
    }
}
