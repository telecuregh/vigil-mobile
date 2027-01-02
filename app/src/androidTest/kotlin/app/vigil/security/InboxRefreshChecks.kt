package app.vigil.security

import android.app.Instrumentation
import android.content.Intent
import android.net.ConnectivityManager
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.onSizeChanged
import app.vigil.security.core.Prefs
import app.vigil.security.email.EmailOAuthManager
import app.vigil.security.email.ImapMail
import app.vigil.security.email.memory.EverydayMail
import app.vigil.security.email.memory.MailItem
import app.vigil.security.email.memory.MailStore
import app.vigil.security.email.memory.MailSync
import app.vigil.security.i18n.tr
import app.vigil.security.license.Licensing
import app.vigil.security.ui.MainActivity
import app.vigil.security.ui.screens.LocalInbox
import app.vigil.security.ui.theme.VigilTheme
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** Exercise the Inbox tab's real local reader and Compose tree without a login or a sync job. */
internal fun Instrumentation.checkInboxRefresh(log: Bundle) {
    val ctx = targetContext
    check(ctx.packageName.endsWith(".debug") && Build.HARDWARE.startsWith("ranchu"))
    check(Settings.Global.getInt(ctx.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 0) == 1)
    check(ctx.getSystemService(ConnectivityManager::class.java)?.activeNetwork == null && !Licensing.paid)
    check(EmailOAuthManager.screeningAccounts(ctx).isEmpty() && ImapMail.screeningAccounts(ctx).isEmpty())
    val store = MailStore.get(ctx)
    check(store.count() == 0 && !MailSync.reading.value)
    val onboarding = Prefs.onboarded
    val memory = Prefs.mailMemory
    val address = "inbox@example.invalid"
    val sender = "digest@example.invalid"
    val first = MailItem("qa-inbox-0", address, "Weekly news", sender, address,
        "Weekly digest", "Here is the weekly news.", System.currentTimeMillis(), unread = true)
    val history = (1..3).map { first.copy(id = "qa-inbox-$it", at = first.at - it * 8 * EverydayMail.DAY) }
    val second = first.copy(id = "qa-inbox-next", unread = false)
    val connected = AtomicBoolean(true)
    val pause = AtomicBoolean(false)
    val started = CountDownLatch(1)
    val release = CountDownLatch(1)
    val height = AtomicInteger()
    val monitor = AtomicBoolean(false)
    val resized = AtomicBoolean(false)
    var activity: MainActivity? = null
    try {
        Prefs.mailMemory = true
        Prefs.onboarded = true
        store.put("qa-inbox", history + first)
        val screen = startActivitySync(Intent(ctx, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        activity = screen
        val robot = PhoneRobot(this, screen, hostComponents = false)
        runOnMainSync {
            screen.setContent {
                VigilTheme {
                    Surface(Modifier.fillMaxSize()) {
                        Column(Modifier.safeDrawingPadding().verticalScroll(rememberScrollState())) {
                            // Measure the whole card, including the part below the viewport.
                            // A one-frame collapse can be shorter than an accessibility poll.
                            Box(Modifier.fillMaxWidth().onSizeChanged {
                                val previous = height.getAndSet(it.height)
                                if (monitor.get() && previous != it.height) resized.set(true)
                            }) {
                                LocalInbox(listOf(address)) {
                                    if (pause.compareAndSet(true, false)) {
                                        started.countDown()
                                        check(release.await(20, TimeUnit.SECONDS))
                                    }
                                    if (connected.get()) listOf(address) else emptyList()
                                }
                            }
                        }
                    }
                }
            }
        }
        fun counts(n: Int, unread: Int) = "$n " + tr("emails") + " · $unread " + tr("unread")
        val hide = tr("Hide frequent senders")
        robot.waitFor(counts(1, 1))
        check(robot.nodes().none { robot.label(it) == sender })
        robot.tap(tr("Frequent senders"))
        robot.waitFor(sender)
        waitForIdleSync()
        check(height.get() > 0)
        monitor.set(true)

        fun verifyVisible(): Set<String> {
            val labels = robot.nodes().filter { it.isVisibleToUser }.map(robot::label).toSet()
            check(address in labels && sender in labels && hide in labels) { "Inbox collapsed during refresh" }
            check(tr("Loading inbox…") !in labels && !resized.get()) { "Inbox layout changed during refresh" }
            return labels
        }
        fun waitForCounts(n: Int, unread: Int) {
            val deadline = SystemClock.elapsedRealtime() + 7_500
            while (counts(n, unread) !in verifyVisible()) {
                check(SystemClock.elapsedRealtime() < deadline) { "Inbox counts did not refresh" }
                Thread.sleep(50)
            }
        }

        // Hold the next local read in flight and force a burst of invalidations.
        pause.set(true)
        MailSync.changed.value++
        check(started.await(8, TimeUnit.SECONDS)) { "No active Inbox observer" }
        store.put("qa-inbox", listOf(second.copy(at = System.currentTimeMillis())))
        repeat(12) {
            MailSync.changed.value++
            Thread.sleep(45)
            check(counts(1, 1) in verifyVisible()) { "Previous counts disappeared while reading" }
        }
        release.countDown()
        waitForCounts(2, 1)
        store.mark(second.id, true)
        repeat(8) {
            MailSync.changed.value++
            Thread.sleep(80)
            verifyVisible()
        }
        waitForCounts(2, 2)
        monitor.set(false)

        // Retention while reading must never pin private data after disconnect.
        connected.set(false)
        MailSync.changed.value++
        val until = SystemClock.elapsedRealtime() + 7_500
        while (true) {
            val labels = robot.nodes().map(robot::label)
            if (tr("New mail · Last 24 hours") in labels && address !in labels && sender !in labels &&
                tr("Loading inbox…") !in labels && hide !in labels) break
            check(SystemClock.elapsedRealtime() < until) { "Disconnected account remained visible" }
            Thread.sleep(75)
        }
        log.putString("inboxRefresh", "Expanded sender and card height stable, counts updated, disconnect cleared")
    } finally {
        release.countDown()
        activity?.let { runOnMainSync { it.finish() } }
        Prefs.onboarded = onboarding
        Prefs.mailMemory = memory
        store.delete((history + first + second).map { it.id })
    }
}
