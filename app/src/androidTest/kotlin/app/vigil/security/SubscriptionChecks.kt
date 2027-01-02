package app.vigil.security

import android.app.Activity
import android.app.Instrumentation
import android.content.ActivityNotFoundException
import android.content.Intent
import android.os.Bundle
import app.vigil.security.ai.Milestone
import app.vigil.security.ai.Subscription
import app.vigil.security.ai.Subscriptions
import app.vigil.security.money.*
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean

/** Invoked only under checkOfflinePhone's disposable, free-plan device guard.
 * Intercept every browser and mail intent. No actual account, POST, email or billing operation. */
internal fun Instrumentation.checkSubscriptionFlows(r: PhoneRobot, log: Bundle) {
    val ctx = targetContext
    val saved = Money.load(ctx)
    check(saved.lists.isEmpty() && saved.charges.isEmpty() && saved.marks.isEmpty() && Subscriptions.load(ctx).isEmpty())
    val bill = Subscription("Netflix", "", Milestone.END, "Manual", price = 995, currency = "USD")
    val list = MailList("Test list", "news@example.org", url = "https://example.org/unsubscribe",
        mailto = "mailto:remove@example.org?subject=unsubscribe", via = "qa@example.org")
    val blocked = AtomicBoolean(true)
    val outgoing = ConcurrentLinkedQueue<Intent>()
    val monitor = object : Instrumentation.ActivityMonitor() {
        override fun onStartActivity(intent: Intent): Instrumentation.ActivityResult? {
            if (intent.action !in setOf(Intent.ACTION_VIEW, Intent.ACTION_SENDTO)) return null
            if (blocked.get()) throw ActivityNotFoundException()
            outgoing.add(Intent(intent))
            return Instrumentation.ActivityResult(Activity.RESULT_CANCELED, null)
        }
    }
    fun stage(s: String) = sendStatus(1, Bundle().apply { putString("subscriptions", s) })
    fun persisted(condition: () -> Boolean) {
        repeat(40) { if (condition()) return; Thread.sleep(125) }
        error("Subscription state did not settle")
    }
    addMonitor(monitor)
    try {
        Subscriptions.confirm(ctx, bill)
        Money.update(ctx) { saved.copy(lists = listOf(list)) }
        r.show("subscriptions")
        r.waitFor("Manage cancellation", 20000)
        r.tap("Manage cancellation")
        r.tap("Manage Netflix membership")
        r.waitFor("No browser opened. Use the provider’s app or choose another option.")
        check(Money.load(ctx).marks.isEmpty() && outgoing.isEmpty())
        blocked.set(false)
        r.tap("Manage Netflix membership")
        check(outgoing.remove().dataString == "https://www.netflix.com/cancelplan")
        persisted { Money.load(ctx).marks.singleOrNull()?.cancelAsked?.isNotBlank() == true }
        check(Money.items(ctx).single().status == Status.NOT_CONFIRMED)
        r.tap("Close")
        stage("failed open leaves billing unchanged, provider handoff stays pending")
        r.select("Mailing lists")
        blocked.set(true)
        r.tap("Unsubscribe")
        r.waitFor("No browser opened. Try the email option or your inbox.")
        check(Money.load(ctx).lists.single() == list && outgoing.isEmpty())
        blocked.set(false)
        r.tap("Open email draft")
        val draft = outgoing.remove()
        check(draft.action == Intent.ACTION_SENDTO && draft.dataString == "mailto:remove@example.org?subject=unsubscribe&body=unsubscribe")
        persisted { Money.load(ctx).lists.single().asked.isNotBlank() }
        check(Money.load(ctx).lists.single().done.isBlank())
        r.tap("Open unsubscribe page")
        check(outgoing.remove().dataString == list.url)
        r.tap("I finished with the sender")
        persisted { Money.load(ctx).lists.single().userFinished.isNotBlank() }
        check(Money.load(ctx).lists.single().done.isBlank())
        stage("failed unsubscribe, correct email draft, web fallback, manual completion")
        r.show("subscriptions")
        r.select("Mailing lists")
        r.waitFor("Test list")
        check(r.nodes().any { r.label(it).startsWith("You reported completion") })
        check(outgoing.isEmpty())
        log.putString("subscriptionFlows", "completed")
    } finally {
        removeMonitor(monitor)
        Money.update(ctx) { saved }
        Subscriptions.remove(ctx, bill.id)
    }
}
