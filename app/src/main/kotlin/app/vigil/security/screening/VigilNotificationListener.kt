package app.vigil.security.screening

import android.app.Notification
import android.service.notification.NotificationListenerService
import androidx.core.graphics.drawable.toBitmap
import android.service.notification.StatusBarNotification
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.email.EmailScanner
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Enterprise-grade notification screening service.
 *
 * Design principles:
 * 1. Only scan PERSON-TO-PERSON messages from messaging apps
 * 2. Skip ALL platform/system/social-media notifications
 * 3. For email apps: only scan if sender domain is unknown/suspicious
 * 4. Maintain per-app notification history to detect anomalous patterns
 * 5. Never alert on known-good notification categories
 */
class VigilNotificationListener : NotificationListenerService() {
    private val exec = Executors.newSingleThreadExecutor()
    /** Texting-app notifications wait a moment so the SMS check (which sees the real sender) can claim the same text first. */
    private val later = Executors.newSingleThreadScheduledExecutor()

    private val seen = NoticeWindow()

    override fun onListenerConnected() { live = this; connection.value = true; app.vigil.security.guardian.Guardian.checkRecovery(this); runCatching { app.vigil.security.guardian.CallWatch.start(this) } }
    override fun onNotificationRemoved(sbn: StatusBarNotification) {
        if (sbn.packageName in CHAT_APPS) runCatching { app.vigil.security.guardian.CallStoryWatch.onAppCall(applicationContext, sbn, ended = true) }
    }
    override fun onListenerDisconnected() {
        if (live === this) {
            live = null
            connection.value = false
            app.vigil.security.guardian.Guardian.checkRecovery(this)
        }
    }

    override fun onDestroy() {
        if (live === this) { live = null; connection.value = false }
        exec.shutdown()
        later.shutdown()
        super.onDestroy()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        try {
            handle(sbn)
        } catch (t: Throwable) {
            app.vigil.security.core.CrashReporter.recordCaught("VigilNotificationListener.onNotificationPosted", t)
        }
    }

    /** Signs for call patterns: a payment, a gift card or a code reported by an app or a text, or a call inside a chat app. */
    private fun callSigns(sbn: StatusBarNotification, pkg: String) = runCatching {
        if (pkg in CHAT_APPS) app.vigil.security.guardian.CallStoryWatch.onAppCall(applicationContext, sbn, ended = false)
        if ((pkg in CHAT_APPS && pkg !in SMS_APPS) || pkg in SYSTEM_APPS || pkg in SOCIAL_APPS || pkg in MEDIA_APPS) return@runCatching
        val x = sbn.notification.extras ?: return@runCatching
        val words = "${x.getCharSequence(Notification.EXTRA_TITLE) ?: ""}. ${x.getCharSequence(Notification.EXTRA_BIG_TEXT) ?: x.getCharSequence(Notification.EXTRA_TEXT) ?: ""}"
        // Notifications that were already there when Vigil started are old news.
        if (words.length > 8 && System.currentTimeMillis() - sbn.postTime < 120_000L) app.vigil.security.guardian.CallStoryWatch.onWords(applicationContext, words)
    }

    private fun handle(sbn: StatusBarNotification) {
        val pkg = sbn.packageName
        if (pkg == packageName) return
        val sms = pkg in SMS_APPS
        // Android cannot reliably distinguish SMS and RCS in a texting app preview.
        if (sms && (!Prefs.smsScreening || !Prefs.notifScreening)) return
        val mail = pkg in MAIL_APPS || sbn.notification.category == Notification.CATEGORY_EMAIL
        if (sms || mail || app.vigil.security.incident.ChannelContext.tag(pkg) != null) {
            val now = System.currentTimeMillis()
            val floor = app.vigil.security.core.NewMessages.since(if (sms) null else "", now)
            val received = NoticePreview.arrival(sbn.notification, sbn.postTime)
            if (!app.vigil.security.core.NewMessages.fresh(received, floor, now)) return
        }
        // Approval prompts may be system or service notifications rather than chat messages.
        if (pkg in CodeFlood.APPROVERS) {
            if (!Prefs.notifScreening) return
            val n = sbn.notification
            val extras = n.extras ?: return
            val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
            val body = extras.getCharSequence(Notification.EXTRA_BIG_TEXT) ?: extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
            val L = app.vigil.security.license.Licensing
            if (CodeFlood.eligible(pkg, "$title $body", Prefs.notifScreening,
                    L.has(app.vigil.security.license.Licensing.Feature.NOTIFICATION_GUARD),
                    n.flags and Notification.FLAG_GROUP_SUMMARY != 0, System.currentTimeMillis() - NoticePreview.arrival(n, sbn.postTime))) {
                val key = sbn.key
                exec.execute { app.vigil.security.core.CrashReporter.guard("VigilNotificationListener.approvals") {
                    if (Prefs.notifScreening) CodeFlood.seen(applicationContext, key, appLabel(pkg), pkg)
                } }
            }
            return
        }
        callSigns(sbn, pkg)
        if (!Prefs.notifScreening) return
        app.vigil.security.ai.phone.ShownMessages.offer(applicationContext, sbn)

        // A legitimate receipt can carry a subscription date even when scam screening skips the app.
        if (app.vigil.security.ai.Subscriptions.enabled(applicationContext) &&
            sbn.notification.flags and Notification.FLAG_GROUP_SUMMARY == 0 &&
            (pkg !in CHAT_APPS || pkg in SMS_APPS)) {
            val extras = sbn.notification.extras
            val content = extras?.getCharSequence(Notification.EXTRA_BIG_TEXT)
                ?: extras?.getCharSequence(Notification.EXTRA_TEXT)
            if (content != null) {
                val title = if (pkg in MAIL_APPS || pkg in SMS_APPS) "" else
                    extras?.getCharSequence(Notification.EXTRA_TITLE)?.toString()?.take(140).orEmpty()
                val notice = "$title ${content.take(20000)}"
                val posted = java.time.Instant.ofEpochMilli(sbn.postTime).atZone(java.time.ZoneId.systemDefault()).toLocalDate()
                exec.execute {
                    app.vigil.security.core.CrashReporter.guard("VigilNotificationListener.money") {
                        app.vigil.security.ai.Subscriptions.observe(applicationContext, notice, "Notification", posted)
                        // A mail preview is the sender's words, not a payment app reporting a payment.
                        if (pkg !in MAIL_APPS && pkg !in SMS_APPS) app.vigil.security.money.Money.payment(applicationContext, notice, "Payment notification", posted)
                    }
                }
            }
        }

        // --- LAYER 1: Package-level filtering ---
        // Skip all system and platform apps unconditionally
        if (pkg in SYSTEM_APPS) return
        // Ignore social activity. Only accept incoming structured Instagram messages via NoticePreview.
        if (pkg in SOCIAL_APPS) {
            if (pkg != "com.instagram.android" || sbn.notification.category != Notification.CATEGORY_MESSAGE ||
                sbn.notification.flags and Notification.FLAG_GROUP_SUMMARY != 0) return
            @Suppress("DEPRECATION")
            val messages = sbn.notification.extras?.getParcelableArray(Notification.EXTRA_MESSAGES)
            if (messages.isNullOrEmpty()) return
        }
        // Skip all shopping / finance apps -- their notifications are legitimate alerts
        if (pkg in COMMERCE_FINANCE_APPS) return
        // Skip all productivity / work apps -- calendar reminders, doc shares, etc.
        if (pkg in PRODUCTIVITY_APPS) return
        // Skip all media / entertainment apps
        if (pkg in MEDIA_APPS) return

        // --- LAYER 2: Notification category filtering ---
        val category = sbn.notification.category
        // System-generated notification categories that are never person-to-person messages
        if (category in SAFE_CATEGORIES) return

        // Determine if this is a chat message or email
        val cat = when {
            pkg in CHAT_APPS -> "Message"
            pkg in MAIL_APPS -> "Email"
            category == Notification.CATEGORY_MESSAGE -> "Message"
            category == Notification.CATEGORY_EMAIL -> "Email"
            else -> return  // Not a message or email -- skip entirely
        }
        // Free covers texting apps (SMS and RCS); chat apps and email are paid features.
        val L = app.vigil.security.license.Licensing
        if (cat == "Message" && pkg !in SMS_APPS && !L.has(app.vigil.security.license.Licensing.Feature.NOTIFICATION_GUARD)) return
        if (cat == "Email" && !L.has(app.vigil.security.license.Licensing.Feature.EMAIL)) return

        // --- LAYER 3: Content extraction ---
        val ex = sbn.notification.extras ?: return

        // Receipt screenshots sent over chat arrive as the notification's picture: forensic check (own rate limit + pre-filter)
        if (Prefs.receiptAutoScan && L.has(app.vigil.security.license.Licensing.Feature.RECEIPT)) {
            val picture: android.graphics.Bitmap? = try {
                @Suppress("DEPRECATION")
                (ex.get(Notification.EXTRA_PICTURE) as? android.graphics.Bitmap)
                    ?: if (android.os.Build.VERSION.SDK_INT >= 31) (ex.getParcelable<android.graphics.drawable.Icon>(Notification.EXTRA_PICTURE_ICON))
                        ?.loadDrawable(applicationContext)?.let { d -> d.toBitmap(d.intrinsicWidth.coerceIn(1, 2000), d.intrinsicHeight.coerceIn(1, 2000)) }
                    else null
            } catch (_: Throwable) { null }
            if (picture != null) {
                app.vigil.security.receipt.ReceiptScanner.scanNotificationImage(
                    applicationContext, picture, appLabel(pkg), ex.getCharSequence(Notification.EXTRA_TITLE)?.toString() ?: "unknown sender")
            }
        }
        val preview = NoticePreview.read(sbn.notification) ?: return
        val title = preview.sender.ifBlank { appLabel(pkg) }
        val text = preview.text
        val thread = sbn.notification.shortcutId.orEmpty()
        val group = ex.getBoolean(Notification.EXTRA_IS_GROUP_CONVERSATION, false)
        // Mail apps with several accounts name the mailbox in the small line above the text.
        val account = if (!mail) "" else sequenceOf(Notification.EXTRA_SUB_TEXT, Notification.EXTRA_SUMMARY_TEXT).mapNotNull { sbn.notification.extras?.getCharSequence(it)?.toString() }
            .firstNotNullOfOrNull { Regex("[\\w.+-]+@[\\w-]+(?:\\.[\\w-]+)+").find(it)?.value }.orEmpty()
        val arrived = if (mail) NoticePreview.arrival(sbn.notification, sbn.postTime) else 0L
        val noticeId = if (mail) sbn.key + "\u0000" + arrived else ""
        val scope = if (mail) app.vigil.security.core.AlertDedup.mailbox(account, noticeId)
            else app.vigil.security.core.AlertDedup.conversation(pkg, thread, preview.ids, group)
        if (mail) app.vigil.security.core.NewMessages.rememberPreview(pkg, text, sbn.postTime)


        // Fake receipts / invoices sent as text or email: automatic check (own filters; trusted senders skipped)
        if (!sms && !(cat == "Email" && (isTrustedEmailNotification(title, text) || app.vigil.security.overlay.VigilAccessibilityService.readsOpenEmails())))
            app.vigil.security.receipt.ReceiptScanner.scanMessageText(applicationContext, text, title, appLabel(pkg), cat, scope)

        // --- LAYER 4: Content-level filtering ---
        // Short messages can contain a link, a code request or one step of a longer conversation.
        if (text.length < 8 && !NoticeNoise.actionable(text)) return

        // Skip app status lines (likes, views, follows, order updates...). Texting and chat apps carry messages from people,
        // so only their own status lines are skipped there; the words of a message decide nothing at this stage.
        val textLow = text.lowercase(Locale.ROOT)
        val titleLow = title.lowercase(Locale.ROOT)
        // An email is always read: "your invoice is ready" and "payment sent" are how real mail and scams both begin.
        if (if (pkg in CHAT_APPS) NoticeNoise.chatStatus(text) else cat != "Email" && isStandardNotification(titleLow, textLow) && !NoticeNoise.actionable(text)) return

        // --- LAYER 5: no sender is trusted from its name alone ---
        // A notification only shows a display name ("PayPal", "LinkedIn"), which anyone can set, so the email check reads every
        // email's content; trusted company mail is recognized there from the real address when the full email is available.

        // Reposts are common. A later delivery or another sender needs its own review.
        val elapsed = android.os.SystemClock.elapsedRealtime()
        val reviewThread = if (mail) "$thread\u0000$scope" else thread
        if (seen.duplicate(pkg, title, text, preview.ids, elapsed, reviewThread, group)) return

        val appCtx = applicationContext
        try {
            exec.execute {
                // An exception escaping an executor thread would kill the whole app process, so nothing may escape here.
                try {
                    if (!Prefs.notifScreening || (sms && !Prefs.smsScreening)) return@execute
                    if (cat == "Email") {
                        // A new preview may be the only copy, even when screen access is enabled.
                        if (app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.EMAIL)) {
                            EmailScanner.scanNotification(appCtx, appLabel(pkg), title, text, account, noticeId, arrived)
                        }
                    } else {
                        // Require HIGH severity for ALL notification-sourced messages.
                        // Notifications are inherently noisy — only surface clearly dangerous content.
                        val channel = "${appLabel(pkg)} message"
                        val smsCheckSeesIt = pkg in SMS_APPS && Prefs.smsScreening && androidx.core.content.ContextCompat.checkSelfPermission(
                            appCtx, android.Manifest.permission.RECEIVE_SMS) == android.content.pm.PackageManager.PERMISSION_GRANTED
                        fun review() {
                            if (!Prefs.notifScreening || (sms && !Prefs.smsScreening)) return
                            if (sms && app.vigil.security.core.ScreenDedup.claimSms(title, text, preview.ids, group)) return
                            if (sms) app.vigil.security.receipt.ReceiptScanner.scanMessageText(appCtx, text, title, appLabel(pkg), cat, scope)
                            MessageScreener.screen(appCtx, channel, title, text, minAlertSeverity = Severity.HIGH, ids = preview.ids,
                                originPackage = pkg, thread = thread, group = group, elapsed = elapsed)
                        }
                        if (smsCheckSeesIt) {
                            // An SMS is screened by the SMS check; an RCS chat message never reaches it, so screen those here.
                            later.schedule({
                                try {
                                    review()
                                } catch (t: Throwable) {
                                    app.vigil.security.core.CrashReporter.recordCaught("VigilNotificationListener.scanLater", t)
                                }
                            }, 4, TimeUnit.SECONDS)
                        } else review()
                    }
                } catch (t: Throwable) {
                    app.vigil.security.core.CrashReporter.recordCaught("VigilNotificationListener.scan", t)
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) { /* service is shutting down */ }
    }

    /** Detects standard app notifications that are NOT messages from other people. */
    private fun isStandardNotification(title: String, text: String): Boolean {
        val combined = "$title $text"
        return NOTIFICATION_PATTERNS.any { it.containsMatchIn(combined) }
    }

    /** Checks if an email notification is from a known trusted sender (LinkedIn, Google, etc.) */
    private fun isTrustedEmailNotification(title: String, text: String): Boolean {
        val combined = "$title $text".lowercase(Locale.ROOT)
        return TRUSTED_EMAIL_SENDERS.any { it in combined }
    }

    private fun appLabel(pkg: String) = runCatching {
        packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
    }.getOrDefault(pkg)

    companion object {
        @Volatile private var live: VigilNotificationListener? = null
        private val connection = kotlinx.coroutines.flow.MutableStateFlow(false)
        internal val connectionState: kotlinx.coroutines.flow.StateFlow<Boolean> get() = connection
        internal val connected: Boolean get() = live != null
        /** The notifications on the phone now, or null when the listener is not running. Read only when the person asks. */
        fun shownNow(): List<StatusBarNotification>? = runCatching { live?.activeNotifications?.toList() }.getOrNull()

        val CHAT_APPS = setOf(
            "com.whatsapp", "com.whatsapp.w4b", "org.telegram.messenger", "org.thoughtcrime.securesms",
            "com.facebook.orca", "com.viber.voip", "com.tencent.mm", "jp.naver.line.android",
            "com.kakao.talk", "com.google.android.apps.messaging", "com.samsung.android.messaging",
            "com.snapchat.android", "com.discord", "com.skype.raider", "com.microsoft.teams",
            "com.imo.android.imoim", "com.truecaller", "com.textra", "com.android.mms"
        )
        /** Texting apps: the SMS and RCS inbox. Scam checks here are part of the free plan. */
        val SMS_APPS = setOf("com.google.android.apps.messaging", "com.samsung.android.messaging", "com.android.mms", "com.textra")
        val MAIL_APPS = setOf(
            "com.google.android.gm", "com.microsoft.office.outlook", "com.yahoo.mobile.client.android.mail",
            "ch.protonmail.android", "com.fsck.k9", "net.thunderbird.android",
            "com.samsung.android.email.provider", "com.my.mail", "ru.yandex.mail",
            "com.apple.android.email", "me.bluemail.mail", "com.easilydo.mail",
            "com.aol.mobile.aolapp", "de.gmx.mobile.android.mail", "de.web.mobile.android.mail"
        )

        /** System apps -- NEVER scan. */
        private val SYSTEM_APPS = setOf(
            "com.android.vending", "com.android.systemui", "com.android.settings",
            "com.android.providers.downloads", "com.android.providers.media",
            "com.android.phone", "com.android.server.telecom",
            "com.android.bluetooth", "com.android.nfc",
            "com.google.android.gms", "com.google.android.gsf",
            "com.google.android.packageinstaller", "com.google.android.permissioncontroller",
            "com.samsung.android.incallui", "com.samsung.android.dialer",
            "com.oneplus.setupwizard", "com.xiaomi.discover",
        )

        /** Social / professional networking -- platform notifications, NOT person-to-person messages. */
        private val SOCIAL_APPS = setOf(
            "com.linkedin.android", "com.linkedin.android.jobs.jobseeker",
            "com.linkedin.android.learning", "com.linkedin.android.salesnavigator",
            "com.twitter.android", "com.twitter.android.lite",
            "com.instagram.android", "com.instagram.lite",
            "com.zhiliaoapp.musically", // TikTok
            "com.reddit.frontpage", "com.reddit.chat",
            "com.pinterest", "com.tumblr", "com.nextdoor",
            "com.vkontakte.android",
            "com.facebook.katana", "com.facebook.lite", // Facebook app
            "com.threads.android", // Threads
            "com.bereal.ft", // BeReal
            "com.clubhouse.app", // Clubhouse
            "com.mastodon.android", // Mastodon
        )

        /** Shopping / finance / banking apps -- their notifications are legitimate service alerts. */
        private val COMMERCE_FINANCE_APPS = setOf(
            // Payment
            "com.paypal.android.p2pmobile", "com.venmo", "com.squareup.cash",
            "com.google.android.apps.walletnfcrel",
            // Banking (US majors)
            "com.chase.sig.android", "com.wf.wellsfargomobile", "com.bankofamerica.cashpro",
            "com.citi.citimobile", "com.usaa.mobile.android.usaa",
            "com.capitalone.mobilbanking", "com.americanexpress.android.acctsvcs.us",
            // Shopping
            "com.amazon.mShop.android.shopping", "com.ebay.mobile",
            "com.walmart.android", "com.target.ui",
            // Delivery / food
            "com.ubercab.eats", "com.dd.doordash", "com.grubhub.android",
            "com.instacart.client",
        )

        /** Productivity / work apps -- calendar, docs, task managers. */
        private val PRODUCTIVITY_APPS = setOf(
            "com.google.android.calendar", "com.google.android.apps.docs",
            "com.google.android.apps.photos", "com.google.android.keep",
            "com.google.android.youtube",
            "com.microsoft.office.officehubrow", "com.microsoft.todos",
            "com.microsoft.office.onenote",
            "com.todoist", "com.asana.app", "com.monday.monday",
            "com.notion.id", "com.clickup.android",
            "com.atlassian.android.jira.core",
        )

        /** Media / entertainment apps. */
        private val MEDIA_APPS = setOf(
            "com.spotify.music", "com.netflix.mediaclient",
            "com.google.android.apps.youtube.music",
            "com.amazon.avod.thirdpartyclient",
            "tv.twitch.android.app",
            "com.soundcloud.android",
        )

        /** Notification categories that are always safe (system-generated, not person-to-person). */
        private val SAFE_CATEGORIES = setOf(
            Notification.CATEGORY_TRANSPORT,       // Media transport controls
            Notification.CATEGORY_SYSTEM,           // System status
            Notification.CATEGORY_SERVICE,           // Background service
            Notification.CATEGORY_PROGRESS,          // Download/upload progress
            Notification.CATEGORY_EVENT,             // Calendar events
            Notification.CATEGORY_ALARM,             // Alarms
            Notification.CATEGORY_REMINDER,          // Reminders
            Notification.CATEGORY_PROMO,             // Promotional
            Notification.CATEGORY_RECOMMENDATION,    // Recommendations
            Notification.CATEGORY_STATUS,            // Status updates
            Notification.CATEGORY_NAVIGATION,        // Navigation
            Notification.CATEGORY_WORKOUT,           // Workout tracking
            Notification.CATEGORY_LOCATION_SHARING,  // Location sharing
            Notification.CATEGORY_STOPWATCH,         // Stopwatch
        )

        /** Patterns that indicate a standard app notification, NOT a message from a person. */
        val NOTIFICATION_PATTERNS = listOf(
            Regex("(viewed|visited|checked out) your (profile|page|story|post)", RegexOption.IGNORE_CASE),
            Regex("(liked|loved|reacted to|commented on|shared|retweeted|reposted) your", RegexOption.IGNORE_CASE),
            Regex("(started|is now) following you", RegexOption.IGNORE_CASE),
            Regex("(sent you|you received) a (connection|friend|follow) request", RegexOption.IGNORE_CASE),
            Regex("(endorsed you|recommended you|mentioned you)", RegexOption.IGNORE_CASE),
            Regex("your (post|story|reel|video|photo) (got|received|has)\\s+\\d+", RegexOption.IGNORE_CASE),
            Regex("you have \\d+ (new )?(notification|message|update|connection|invitation)", RegexOption.IGNORE_CASE),
            Regex("(sign-?in|login|logged in) (from|on|at|detected)", RegexOption.IGNORE_CASE),
            Regex("(new sign-?in|security alert) (on|from|for) your", RegexOption.IGNORE_CASE),
            Regex("(backup|sync|download|upload) (complete|finished|ready|failed)", RegexOption.IGNORE_CASE),
            Regex("(order|delivery|package|shipment) (confirmed|shipped|delivered|arriving)", RegexOption.IGNORE_CASE),
            Regex("(reminder|upcoming|scheduled|starts? in \\d+)", RegexOption.IGNORE_CASE),
            Regex("(birthday|anniversary|work anniversary)", RegexOption.IGNORE_CASE),
            Regex("(weekly|daily|monthly) (digest|summary|report|recap|update)", RegexOption.IGNORE_CASE),
            Regex("(is typing|sent a photo|sent a sticker|sent a voice|missed call)", RegexOption.IGNORE_CASE),
            Regex("(trending|popular|recommended for you|based on your)", RegexOption.IGNORE_CASE),
            // Additional enterprise patterns
            Regex("(new feature|what's new|app update|version \\d)", RegexOption.IGNORE_CASE),
            Regex("(sale|% off|discount|coupon|deal of|flash sale|clearance)", RegexOption.IGNORE_CASE),
            Regex("(subscription|trial|plan) (renew|expir|cancel|confirm)", RegexOption.IGNORE_CASE),
            Regex("(payment|transaction|transfer|deposit) (received|sent|complete|confirmed|processed)", RegexOption.IGNORE_CASE),
            Regex("(statement|receipt|invoice) (is |has been )?(ready|available|generated)", RegexOption.IGNORE_CASE),
            Regex("(welcome to|thanks for (signing|joining|registering|subscribing))", RegexOption.IGNORE_CASE),
            Regex("your (code|otp|verification|one.time) (is|:)\\s*\\d", RegexOption.IGNORE_CASE),
        )

        /** Email sender identifiers that indicate the email is from a legitimate service, not phishing. */
        val TRUSTED_EMAIL_SENDERS = listOf(
            // LinkedIn
            "linkedin.com", "linkedin", "@linkedin",
            // Google
            "no-reply@accounts.google.com", "noreply@google.com", "@google.com", "@youtube.com",
            // Microsoft
            "@microsoft.com", "@outlook.com", "@live.com", "@hotmail.com",
            // Apple
            "@apple.com", "@icloud.com",
            // Social
            "@facebookmail.com", "@twitter.com", "@x.com", "@instagram.com",
            // Shopping
            "@amazon.com", "@ebay.com", "@paypal.com",
            // Services
            "@github.com", "@gitlab.com", "@slack.com", "@zoom.us", "@dropbox.com",
            "@notion.so", "@figma.com", "@canva.com", "@stripe.com", "@spotify.com",
            "@netflix.com", "@uber.com", "@lyft.com", "@airbnb.com",
            // Banking
            "@chase.com", "@bankofamerica.com", "@wellsfargo.com", "@citi.com",
            "@capitalone.com", "@americanexpress.com", "@discover.com", "@usaa.com",
            // Delivery
            "@fedex.com", "@ups.com", "@usps.com", "@dhl.com",
            // Transactional email services
            "@sendgrid.net", "@mandrillapp.com", "@mailgun.org",
            "@amazonses.com", "@postmarkapp.com",
        )
    }
}
