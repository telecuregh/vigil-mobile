package app.vigil.security.ai.phone

import android.Manifest
import app.vigil.security.email.memory.MailPresentation
import app.vigil.security.email.memory.MailRow
import android.content.Context
import android.content.Intent
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraManager
import android.net.Uri
import android.provider.AlarmClock
import android.provider.CalendarContract
import android.provider.Settings
import app.vigil.security.agent.Outbox
import app.vigil.security.agent.SendState
import app.vigil.security.agent.Sending
import app.vigil.security.ai.Answer
import app.vigil.security.ai.FeatureGuide
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Prefs
import app.vigil.security.guardian.FixActivity
import app.vigil.security.guardian.Protection
import app.vigil.security.vault.VaultStore
import app.vigil.security.edition.Edition
import app.vigil.security.i18n.tr
import app.vigil.security.license.Licensing
import app.vigil.security.ui.EventNav

/**
 * Carries out a [PhoneCommand]. It reads mail and messages onto the screen, and it opens apps. It never sends, deletes,
 * buys, pays or changes anything, and never taps inside another app.
 *
 * Every answer here is built by app code. One that holds other people's words is marked [Answer.quoted]: it is kept out of
 * the model's memory, switches the model's tools off, and is not read aloud.
 */
internal object PhoneAssist {
    private const val SHOWN = 8
    private const val MAIL = "Your email"
    private const val TEXTS = "Your messages"
    private const val PHONE = "Your phone"
    /** In [PhoneAction.number] of a text: the person was told that it repeats an earlier one. */
    private const val AGAIN = 1
    /** What became of the last text handed to the outbox. Null when it was held back as a repeat. */
    @Volatile private var sent: Sending? = null

    /** Null when this turns out not to be a phone command after all, so the assistant answers as it did before. */
    fun handle(ctx: Context, command: PhoneCommand, tainted: Boolean): Answer? = try {
        when (command) {
            is PhoneCommand.ReadMail -> mail(ctx, command)
            is PhoneCommand.ReadMessages -> messages(ctx, command)
            is PhoneCommand.Open -> open(ctx, command, tainted)
            is PhoneCommand.Draft -> draft(ctx, command, tainted)
            is PhoneCommand.Dial -> dial(ctx, command, tainted)
            is PhoneCommand.Maps -> act(PhoneAction(ActionKind.MAPS, tr("Open the map"), line("Place", command.place), target = command.place), tr("Opening the map."), tainted)
            is PhoneCommand.WebSearch -> act(PhoneAction(ActionKind.WEB, tr("Search the web"), line("Search", command.query), target = command.query), tr("Searching the web."), tainted)
            is PhoneCommand.Alarm -> time(command.hour, command.minute).let { at ->
                act(PhoneAction(ActionKind.ALARM, tr("Set the alarm"), line("Alarm", at), number = command.hour * 60 + command.minute), tr("Opening your clock with the alarm."), tainted)
            }
            is PhoneCommand.Timer -> act(PhoneAction(ActionKind.TIMER, tr("Start the timer"), line("Timer", length(command.seconds)), number = command.seconds), tr("Opening your clock with the timer."), tainted)
            PhoneCommand.ShowAlarms -> act(PhoneAction(ActionKind.ALARMS, tr("Open alarms")), tr("Opening your alarms."), tainted)
            PhoneCommand.ShowCalendar -> act(PhoneAction(ActionKind.CALENDAR, tr("Open calendar")), tr("Opening your calendar."), tainted)
            is PhoneCommand.Flashlight -> act(PhoneAction(ActionKind.FLASHLIGHT, tr(if (command.on) "Turn the flashlight on" else "Turn the flashlight off"), number = if (command.on) 1 else 0),
                tr(if (command.on) "Flashlight on." else "Flashlight off."), tainted)
            PhoneCommand.LockVault -> act(PhoneAction(ActionKind.LOCK_VAULT, tr("Lock the vault")), tr("The vault is locked."), tainted)
            is PhoneCommand.Protect -> protect(command, tainted)
            is PhoneCommand.Scan -> null
            is PhoneCommand.Yours -> say(PHONE, tr(if (command.paying) "To do that for you I need phone control. Turn it on in Settings."
                else "To do that for you I need phone control. Turn it on in Settings."))
            is PhoneCommand.NewEvent -> act(PhoneAction(ActionKind.EVENT, tr("Open the new event"), line("Event", command.title), text = command.title), tr("Opening a new calendar event. Check it and tap Save."), tainted)
        }
    } catch (e: Exception) {
        CrashReporter.recordCaught("PhoneAssist", e)
        say(PHONE, tr("ShieldLark could not do that on this phone."))
    }

    private fun line(name: String, value: String) = tr(name) + ": " + value
    private fun time(h: Int, m: Int) = String.format(java.util.Locale.US, "%d:%02d %s", if (h % 12 == 0) 12 else h % 12, m, if (h < 12) "AM" else "PM")
    private fun length(s: Int) = listOf(s / 3600 to "h", s % 3600 / 60 to "min", s % 60 to "s").filter { it.first > 0 }.joinToString(" ") { "${it.first} ${it.second}" }

    private fun say(source: String, text: String, action: PhoneAction? = null, quoted: Boolean = false, spoken: String = text) =
        Answer(source, text, quoted = quoted, action = action, verbatim = true, spoken = spoken)

    private fun act(action: PhoneAction, words: String, tainted: Boolean): Answer {
        val now = ActionGate.runsAtOnce(action.kind, tainted, app.vigil.security.agent.Asks.now)
        val text = if (now) words else tr("Check this, then tap the button.") + "\n\n" + action.details
        return say(PHONE, text.trim(), action, spoken = if (now) words else tr("Check it on your screen, then tap the button."))
            .copy(runNow = now)
    }

    private fun protect(c: PhoneCommand.Protect, tainted: Boolean): Answer {
        val p = Protection.of(c.key) ?: return say(PHONE, tr("ShieldLark has no protection called that."))
        val name = tr(p.label)
        if (!c.on) return say(PHONE, tr("Turning protection off takes your own tap. Nothing was changed."),
            PhoneAction(ActionKind.OWN_TAP, tr("Open protection settings"), app = "guardian"), spoken = tr("Turning protection off takes your own tap on the screen. Nothing was changed."))
        // After a crash this tells other people where the person is, so it is switched on by their own tap on its screen.
        if (p == Protection.DRIVES) return say(PHONE, tr("Drive safety can tell the people you choose where you are after a crash, so turning it on takes your own tap."),
            PhoneAction(ActionKind.OWN_TAP, tr("Open") + " " + name, app = "driving"))
        return act(PhoneAction(ActionKind.TURN_ON, tr("Turn on") + " " + name, line("Protection", name), app = p.key),
            tr("Turning on:") + " " + name + ". " + tr("Android may ask you for permission."), tainted)
    }

    // ── Reading ──────────────────────────────────────────────────────────────────────────────────────────────────

    private fun startOfToday() = java.time.LocalDate.now().atStartOfDay(java.time.ZoneId.systemDefault()).toInstant().toEpochMilli()

    private fun list(items: List<Found>) = items.take(SHOWN).joinToString("\n\n") { m ->
        val hidden = tr("(Holds a code or password. Open the app to read it.)")
        val day = java.text.SimpleDateFormat("MMM d, h:mm a", app.vigil.security.i18n.I18n.locale()).format(java.util.Date(m.at))
        // A code is often in the body while the word "code" is in the subject, so the two are judged together.
        val secret = Privately.holdsSecret(m.subject + "\n" + m.body)
        buildString {
            append("• ").append(Privately.snippet(m.from, 60, hidden)).append(" · ").append(day).append(" · ").append(m.where)
            if (m.subject.isNotBlank()) append('\n').append(Privately.snippet(m.subject, 100, hidden))
            val body = if (secret) hidden else Privately.snippet(m.body, 140, hidden)
            if (body.isNotBlank()) append('\n').append(body)
            if (m.where == "SMS" && m.history.isNotBlank()) append('\n').append(m.history)
        }
    }

    private fun mail(ctx: Context, c: PhoneCommand.ReadMail): Answer {
        if (!Licensing.has(Licensing.Feature.EMAIL)) return say(MAIL, tr("Reading email needs a plan that includes the email scanner.")).copy(route = "license")
        val remembered = app.vigil.security.email.memory.MailAsk.newest(ctx)
        val got = if (remembered != null) PhoneSources.Mail(remembered.second.size + 1, remembered.second, remembered.first) else PhoneSources.mail(ctx)
        if (got.accounts == 0) return say(MAIL, tr("No mailbox is connected. Connect one under Email protection.")).copy(route = "email")
        val found = Matching.filter(got.items, c.from, c.about, c.unread, if (c.today) startOfToday() else 0L)
        val failed = if (got.failed.isEmpty()) "" else "\n\n" + tr("Could not read:") + " " + got.failed.joinToString()
        if (got.failed.size == got.accounts) return say(MAIL, tr("Could not reach your mailbox. Check your connection and the account under Email protection.") + failed).copy(route = "email")
        val scope = if (remembered != null) app.vigil.security.email.memory.MailAsk.scope(ctx) else tr("Only the newest 40 emails in each inbox were checked.")
        if (found.isEmpty()) return say(MAIL, tr("No matching email found.") + " " + scope + failed)
        val count = tr("Emails found:") + " " + found.size + (if (found.size > SHOWN) ". " + tr("Showing the newest 8 by category.") else "")
        val hidden = tr("(Holds a code or password. Open the app to read it.)")
        val dates = java.text.SimpleDateFormat("MMM d, h:mm a", app.vigil.security.i18n.I18n.locale())
        val rows = found.take(SHOWN).map { m ->
            val secret = Privately.holdsSecret(m.subject + "\n" + m.body)
            MailRow.create(Privately.snippet(m.subject,100,hidden), Privately.snippet(m.from,60,hidden),
                m.address, m.where, dates.format(java.util.Date(m.at)), m.unread,
                risk = m.risk, bulk = m.bulk, preview = if (secret) hidden else Privately.snippet(m.body,140,hidden), content = m.body, comparison = if (secret) "" else m.history)
        }
        val view = MailPresentation(count, rows, scope + failed)
        return say(MAIL, view.text(), quoted = true,
            spoken = app.vigil.security.email.memory.MailAsk.spoken(view, count + " " + tr("The senders and receiving accounts are on your screen."))).copy(mailView = view)
    }

    private fun unseen(ctx: Context) = buildString {
        append(tr("ShieldLark cannot see:")).append(' ')
        append(tr("messages that never showed a notification, muted or already open chats, what you sent, and apps that are not texting or chat apps."))
        if (!ShownMessages.allowed(ctx)) append(' ').append(tr("Notification access is off, so it sees no chat apps at all."))
        else append(' ').append(tr("Chat messages are kept only until Android closes ShieldLark."))
    }

    private fun messages(ctx: Context, c: PhoneCommand.ReadMessages): Answer {
        val chat = Licensing.has(Licensing.Feature.NOTIFICATION_GUARD)
        val texting = app.vigil.security.screening.VigilNotificationListener.SMS_APPS
        val stored = Edition.FULL && PhoneSources.has(ctx, Manifest.permission.READ_SMS)
        val shown = ShownMessages.all(ctx).filter { (pkg, item) -> if (pkg in texting) !stored && item.at >= app.vigil.security.core.NewMessages.since() else chat }.map { it.second }
        val inbox = if (stored) PhoneSources.texts(ctx) else emptyList()
        val all = inbox + shown
        val note = StringBuilder()
        if (!Edition.FULL) note.append(tr("This edition from Google Play cannot read stored texts.")).append(' ')
        else if (!stored) note.append(tr("ShieldLark has no permission to read stored texts. Allow SMS in Android settings.")).append(' ')
        if (!chat) note.append(tr("Chat apps need a plan with chat app alerts.")).append(' ')
        note.append(unseen(ctx))
        val button = if (Edition.FULL && !stored) PhoneAction(ActionKind.APP_SETTINGS, tr("Open Android settings for ShieldLark")) else null
        val found = Matching.filter(all, c.from, c.about, false, if (c.today) startOfToday() else 0L)
        if (found.isEmpty()) return say(TEXTS, tr("No matching message found.") + "\n\n" + note, button)
        val count = tr("Messages found:") + " " + found.size + (if (found.size > SHOWN) ". " + tr("Showing the newest 8 by category.") else "")
        val display = found.take(SHOWN).map { m ->
            if (!stored || m.where != "SMS") m else m.copy(history = SmsHistory.describe(m, inbox, m.savedContact))
        }
        return say(TEXTS, count + "\n\n" + list(display) + "\n\n" + note, button, quoted = true, spoken = count + " " + tr("They are on your screen."))
    }

    // ── Opening ──────────────────────────────────────────────────────────────────────────────────────────────────

    private fun installed(ctx: Context): List<Matching.App> {
        val pm = ctx.packageManager
        return pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
            .map { Matching.App(it.loadLabel(pm).toString(), it.activityInfo.packageName) }
    }

    private fun open(ctx: Context, c: PhoneCommand.Open, tainted: Boolean): Answer? {
        val vigil = Regex("(?i)^vigil(?:'s)? |(?: in| on)? vigil$")
        val asked = vigil.replace(c.name, "").trim()
        if (asked.equals("vigil", true)) return null
        val screen = FeatureGuide.tools.firstOrNull { t -> t.aliases.any { it.equals(asked, true) } || t.name.equals(asked, true) }
        val apps = Matching.apps(asked, installed(ctx))
        // "open vigil settings" means Vigil's. Otherwise an app with exactly that name comes before Vigil's screen.
        val exact = apps.firstOrNull { it.label.equals(asked, true) }
        if (screen != null && (asked != c.name || exact == null))
            return act(PhoneAction(ActionKind.OPEN_SCREEN, tr("Open") + " " + tr(screen.name), line("Screen", tr(screen.name)), app = screen.route), tr("Opening") + " " + tr(screen.name) + ".", tainted)
        val app = exact ?: apps.singleOrNull()
        if (app != null) return act(PhoneAction(ActionKind.OPEN_APP, tr("Open") + " " + app.label, line("App", app.label), app = app.pkg), tr("Opening") + " " + app.label + ".", tainted)
        if (apps.size > 1) return say(PHONE, tr("More than one app matches. Say the full name:") + " " + apps.take(6).joinToString { it.label })
        return if (c.strict) say(PHONE, tr("No app with that name is installed:") + " " + asked) else null
    }

    private sealed interface Who {
        data class One(val name: String, val value: String) : Who
        data class Stop(val answer: Answer) : Who
        data object Unknown : Who
    }

    private fun who(ctx: Context, name: String, email: Boolean): Who {
        val typed = if (email) Matching.address(name) else Matching.number(name)
        if (typed != null) return Who.One(typed, typed)
        val found = PhoneSources.contacts(ctx, name, email)
        return when {
            found.size == 1 -> Who.One(found[0].name, found[0].value)
            found.size > 1 -> Who.Stop(say(PHONE, tr("More than one match. Say the full name, or the number or address:") + "\n" +
                found.take(6).joinToString("\n") { "• ${it.name} · ${it.value}" },
                spoken = tr("Which one? Say it again with the full name or number.") + " " + found.take(4).map { it.name }.distinct().joinToString(", ")))
            else -> Who.Unknown
        }
    }

    private fun noContact(ctx: Context, name: String) = say(PHONE,
        if (PhoneSources.has(ctx, Manifest.permission.READ_CONTACTS)) tr("No contact found for:") + " " + name
        else tr("ShieldLark has no permission to read contacts. Say the number or email address, or allow Contacts in Android settings."))

    private fun dial(ctx: Context, c: PhoneCommand.Dial, tainted: Boolean): Answer = when (val w = who(ctx, c.who, false)) {
        is Who.Stop -> w.answer
        Who.Unknown -> noContact(ctx, c.who)
        is Who.One -> {
            // Emergency, short, premium and code numbers go to the dialer (Matching.direct).
            val place = PhoneSources.has(ctx, Manifest.permission.CALL_PHONE) && Matching.direct(w.value)
            val to = if (w.name == w.value) w.value else "${w.name} · ${w.value}"
            val action = PhoneAction(if (place) ActionKind.CALL else ActionKind.DIAL, tr(if (place) "Call" else "Open the dialer"), line("To", to), target = w.value)
            goNow(action, tr(if (place) "Calling" else "Opening the dialer for") + " " + to + ".") ?: readBack(action, tr(if (place) "Call" else "Open the dialer for") + " " + to + ".")
        }
    }

    /** For a call or a text the owner does not want to be asked about. One exact person only; anything unclear was asked before. */
    private fun goNow(action: PhoneAction, spoken: String): Answer? =
        if ((action.kind == ActionKind.CALL || action.kind == ActionKind.SMS_SEND) && ActionGate.runsAtOnce(action.kind, false, app.vigil.security.agent.Asks.now))
            say(PHONE, spoken, action, spoken = spoken).copy(runNow = true) else null

    /** Says who and what before anything happens, then waits for the button or a yes. */
    private fun readBack(action: PhoneAction, spoken: String): Answer = say(PHONE,
        tr("Check this, then tap the button or say yes within 30 seconds.") + "\n\n" + action.details, action,
        spoken = spoken + " " + tr("Say yes, or tap the button."))

    private fun draft(ctx: Context, c: PhoneCommand.Draft, tainted: Boolean): Answer? {
        var channel = c.channel
        // "reply to Sam" with no app named goes back the way Sam's last message came.
        if (c.reply && channel == Channel.SMS) {
            val last = ShownMessages.all(ctx).lastOrNull { it.second.from.contains(c.to, true) }?.first
            channel = Channel.entries.firstOrNull { it.pkg != null && it.pkg == last } ?: channel
        }
        val email = channel == Channel.EMAIL
        var fromMail = false
        var w = who(ctx, c.to, email)
        if (w == Who.Unknown && email && c.reply && Licensing.has(Licensing.Feature.EMAIL)) {
            // The person named the sender; the address is the one their mail came from, shown before anything opens.
            PhoneSources.mail(ctx).items.sortedByDescending { it.at }.firstOrNull { Matching.isSender(c.to, it) && Matching.address(it.address) != null }
                // The sender chose this name: it is cleaned so it cannot add lines or hide the address.
                ?.let { w = Who.One(Privately.snippet(it.from, 60, it.address), it.address); fromMail = true }
        }
        val pkg = channel.pkg
        val appName = when (channel) { Channel.SMS -> tr("Messages"); Channel.EMAIL -> tr("Email"); Channel.WHATSAPP -> "WhatsApp"; Channel.TELEGRAM -> "Telegram"; Channel.SIGNAL -> "Signal" }
        if (pkg != null && ctx.packageManager.getLaunchIntentForPackage(pkg) == null) return say(PHONE, tr("That app is not installed:") + " " + appName)
        val found = w
        if (found is Who.Stop) return found.answer
        // WhatsApp can open one chat from a number with its country code. The other apps ask the person to pick the chat.
        val direct = found is Who.One && (pkg == null || channel == Channel.WHATSAPP && found.value.trim().startsWith("+"))
        if (pkg == null && found !is Who.One) return if (c.body.isEmpty() && !c.reply) null else noContact(ctx, c.to)
        val name = if (found is Who.One) found.name else c.to
        val value = if (found is Who.One) found.value else ""
        val details = listOfNotNull(
            line("App", appName),
            line("To", if (direct) (if (name == value) value else "$name · $value") else tr("pick the chat in the app") + " ($name)"),
            c.subject.takeIf { it.isNotEmpty() }?.let { line("Subject", it) },
            line("Text", c.body.ifEmpty { tr("(empty)") }),
            tr("Nothing is sent until you tap Send in that app."),
            tr("The address comes from an email you received. Check it.").takeIf { fromMail },
        ).joinToString("\n")
        val kind = when (channel) { Channel.SMS -> ActionKind.SMS_DRAFT; Channel.EMAIL -> ActionKind.EMAIL_DRAFT; else -> ActionKind.CHAT_DRAFT }
        val action = PhoneAction(kind, tr("Open the draft"), details, app = pkg.orEmpty(), target = if (direct) value else "", text = c.body, subject = c.subject)
        // Vigil sends a text itself only where SEND_SMS is already allowed for it, and not in the Google Play edition,
        // whose declaration to Google covers SOS texts only.
        val send = channel == Channel.SMS && direct && c.body.isNotEmpty() && Edition.FULL && PhoneSources.has(ctx, Manifest.permission.SEND_SMS) &&
            Matching.direct(value)
        val earlier = if (send) Outbox.repeat(ctx, value, c.body) else null
        val repeats = earlier?.let { tr(if (it.state == SendState.QUEUED) "The same words are already waiting to go to this number." else "You already sent these words to this number:") +
            if (it.state == SendState.QUEUED) "" else " " + java.text.SimpleDateFormat("MMM d, h:mm a", app.vigil.security.i18n.I18n.locale()).format(java.util.Date(it.approvedAt)) }
        val chosen = if (send) action.copy(kind = ActionKind.SMS_SEND, label = tr(if (repeats == null) "Send text" else "Send it again"), subject = name, number = if (repeats == null) 0 else AGAIN,
            details = listOfNotNull(line("To", if (name == value) value else "$name · $value"), line("Text", c.body), repeats).joinToString("\n")) else action
        val words = if (Privately.holdsSecret(c.body)) tr("The text is on your screen.") else c.body
        val spoken = (if (repeats == null) "" else "$repeats ") + tr(if (send) "Send a text to" else "Open a draft to") + " " + name + (if ((send || fromMail) && name != value) ", $value" else "") + ". " + words
        if (!fromMail && repeats == null) goNow(chosen, tr("Sending a text to") + " " + name + ". " + words)?.let { return it }
        return readBack(chosen, spoken).copy(quoted = fromMail)
    }

    // ── Doing it ─────────────────────────────────────────────────────────────────────────────────────────────────

    /** What to say after a yes. A text is only known to be handed to Android, not delivered. */
    fun done(a: PhoneAction, ok: Boolean): Answer = say(PHONE, when {
        !ok -> tr("That did not work. Nothing was confirmed.")
        a.kind == ActionKind.SMS_SEND -> when (sent?.state) {
            null -> tr("You already sent these words to this number, so I did not send them again. Ask once more if you want to.")
            SendState.QUEUED -> tr("No signal right now, so it is not sent yet. It goes once when the line is back, within two hours. You can cancel it under Texts ShieldLark sent.")
            else -> tr("Handed to Android to send. I will tell you if it fails.")
        }
        a.kind == ActionKind.CALL -> tr("Calling.")
        else -> tr("Done.")
    })

    fun cancelled(): Answer = say(PHONE, tr("Cancelled. Nothing was done."))
    fun expired(): Answer = say(PHONE, tr("That request expired. Nothing was done. Ask again."))

    /** Does the action. Called for a tap on the button or a yes, or at once for what [ActionGate.runsAtOnce] allows. */
    fun perform(ctx: Context, a: PhoneAction): Boolean = runCatching {
        when (a.kind) {
            ActionKind.OPEN_SCREEN, ActionKind.OWN_TAP -> { EventNav.request.value = a.app; return@runCatching }
            ActionKind.LOCK_VAULT -> { VaultStore.lock(); return@runCatching }
            ActionKind.FEATURE_ON -> {
                val o = app.vigil.security.ai.features.FeatureBrain.turnOn(ctx, a.app, a.target)
                if (o is app.vigil.security.ai.features.Outcome.NeedsYou) EventNav.request.value = o.route
                check(o is app.vigil.security.ai.features.Outcome.Done) { "not on" }
                return@runCatching
            }
            ActionKind.A11Y_SETTINGS -> { app.vigil.security.core.A11y.open(ctx); return@runCatching }
            ActionKind.FLASHLIGHT -> {
                val cameras = ctx.getSystemService(CameraManager::class.java)
                val id = cameras.cameraIdList.first { cameras.getCameraCharacteristics(it).get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true }
                cameras.setTorchMode(id, a.number == 1)
                return@runCatching
            }
            ActionKind.SMS_SEND -> {
                // Through the outbox: it waits without a line, never goes twice by accident, and Android's answer is noted.
                sent = Outbox.submit(ctx, a.target, a.subject.ifBlank { a.target }, a.text, again = a.number == AGAIN)
                return@runCatching
            }
            else -> Unit
        }
        val intent = when (a.kind) {
            ActionKind.OPEN_APP -> checkNotNull(ctx.packageManager.getLaunchIntentForPackage(a.app))
            ActionKind.MAPS -> Intent(Intent.ACTION_VIEW, Uri.parse("geo:0,0?q=" + Uri.encode(a.target)))
            ActionKind.WEB -> Intent(Intent.ACTION_WEB_SEARCH).putExtra(android.app.SearchManager.QUERY, a.target)
            ActionKind.DIAL -> Intent(Intent.ACTION_DIAL, Uri.fromParts("tel", a.target, null))
            ActionKind.ALARM -> Intent(AlarmClock.ACTION_SET_ALARM).putExtra(AlarmClock.EXTRA_HOUR, a.number / 60)
                .putExtra(AlarmClock.EXTRA_MINUTES, a.number % 60).putExtra(AlarmClock.EXTRA_SKIP_UI, false)
            ActionKind.TIMER -> Intent(AlarmClock.ACTION_SET_TIMER).putExtra(AlarmClock.EXTRA_LENGTH, a.number).putExtra(AlarmClock.EXTRA_SKIP_UI, false)
            ActionKind.ALARMS -> Intent(AlarmClock.ACTION_SHOW_ALARMS)
            ActionKind.CALENDAR -> Intent(Intent.ACTION_VIEW, Uri.parse("content://com.android.calendar/time/" + System.currentTimeMillis()))
            ActionKind.EVENT -> Intent(Intent.ACTION_INSERT, CalendarContract.Events.CONTENT_URI).putExtra(CalendarContract.Events.TITLE, a.text)
            ActionKind.SMS_DRAFT -> Intent(Intent.ACTION_SENDTO, Uri.fromParts("smsto", a.target, null)).putExtra("sms_body", a.text)
            ActionKind.EMAIL_DRAFT -> Intent(Intent.ACTION_SENDTO, Uri.parse("mailto:" + Uri.encode(a.target, "@") +
                "?subject=" + Uri.encode(a.subject) + "&body=" + Uri.encode(a.text)))
            ActionKind.CHAT_DRAFT ->
                if (a.target.isNotEmpty()) Intent(Intent.ACTION_VIEW, Uri.parse("https://wa.me/" + a.target.filter { it.isDigit() } + "?text=" + Uri.encode(a.text))).setPackage(a.app)
                else if (a.text.isEmpty()) checkNotNull(ctx.packageManager.getLaunchIntentForPackage(a.app))
                else Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, a.text).setPackage(a.app)
            ActionKind.APP_SETTINGS -> Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", ctx.packageName, null))
            ActionKind.SIGN_IN_PAGE -> Intent(Intent.ACTION_VIEW, Uri.parse(a.target)).addCategory(Intent.CATEGORY_BROWSABLE)
            ActionKind.AUTOFILL_SETTINGS -> Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:" + ctx.packageName))
            ActionKind.CALL -> Intent(Intent.ACTION_CALL, Uri.fromParts("tel", a.target, null))
            ActionKind.TURN_ON -> {
                val p = checkNotNull(Protection.of(a.app))
                // The person's own switch first, then Protection watch asks Android for whatever is still missing.
                when (p) {
                    Protection.CALLS -> Prefs.callScreening = true
                    Protection.TEXTS -> Prefs.smsScreening = true
                    Protection.CHATS -> Prefs.notifScreening = true
                    Protection.NETWORK -> Prefs.vpnGuardEnabled = true
                    Protection.DRIVES -> Prefs.driveDetection = true
                    Protection.DOWNLOADS -> Prefs.fileWatch = true
                    else -> Unit
                }
                FixActivity.intent(ctx, p)
            }
            ActionKind.OPEN_SCREEN, ActionKind.OWN_TAP, ActionKind.LOCK_VAULT, ActionKind.FLASHLIGHT, ActionKind.SMS_SEND,
            ActionKind.A11Y_SETTINGS, ActionKind.FEATURE_ON -> return@runCatching
        }
        ctx.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }.onFailure { CrashReporter.recordCaught("PhoneAssist.perform", it) }.isSuccess
}
