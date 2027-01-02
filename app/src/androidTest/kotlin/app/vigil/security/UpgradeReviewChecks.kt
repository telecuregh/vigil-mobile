package app.vigil.security

import android.app.Instrumentation
import android.net.ConnectivityManager
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import app.vigil.security.core.*
import app.vigil.security.proof.CaseFile
import app.vigil.security.proof.ProofStore
import app.vigil.security.proof.Sure

/** Exercise the actual background worker, log and encrypted evidence on a disposable offline install. */
internal fun Instrumentation.checkUpgradeReview(log: Bundle) {
    val ctx = targetContext
    check(ctx.packageName.endsWith(".debug") && Build.HARDWARE.startsWith("ranchu"))
    check(Settings.Global.getInt(ctx.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 0) == 1)
    check(ctx.getSystemService(ConnectivityManager::class.java)?.activeNetwork == null)
    fun waitUntil(test: () -> Boolean) {
        val end = SystemClock.elapsedRealtime() + 60_000
        while (!test() && SystemClock.elapsedRealtime() < end) Thread.sleep(150)
        check(test()) { "Local review did not complete" }
    }
    waitUntil { UpdateReview.report.value != null && UpdateReview.status.value.isEmpty() }
    val benign = EventLog.add(EventKind.SMS, Severity.MEDIUM, "SMS flagged: older wording", "Example",
        warningBasis = WarningBasis.MESSAGE)
    val hidden = EventLog.add(EventKind.EMAIL, Severity.INFO, "No original body", "Generated explanation")
    val risk = EventLog.add(EventKind.SMS, Severity.MEDIUM, "SMS flagged: earlier warning", "Example",
        warningBasis = WarningBasis.REQUEST)
    try {
        ProofStore.save(ctx, benign, CaseFile(sure = Sure.POSSIBLE, text = "See you at lunch.", basis = WarningBasis.MESSAGE))
        ProofStore.save(ctx, risk, CaseFile(sure = Sure.STRONG, text = "Send me your mobile money PIN now.", basis = WarningBasis.REQUEST))
        check(ProofStore.read(ctx, risk.id) != null)
        val cutoff = System.currentTimeMillis() + 1
        Thread.sleep(20)
        UpdateReview.schedule(ctx, cutoff)
        waitUntil { UpdateReview.report.value?.resetBefore == cutoff && UpdateReview.status.value.isEmpty() }
        val report = checkNotNull(UpdateReview.report.value)
        check(report.changed(benign)?.severity?.let { it < Severity.MEDIUM } == true)
        check(report.active(benign) == null)
        check(report.prior(hidden)?.change == UpdateReview.Change.MISSING)
        check(checkNotNull(report.active(risk)).severity >= Severity.MEDIUM)
        check(EventLog.events.value.containsAll(listOf(benign, risk, hidden)))
        log.putString("recheck", "Weak warning lowered, sensitive request retained, missing original skipped, history intact")
    } finally {
        for (e in listOf(benign, risk, hidden)) EventLog.dismiss(e.id)
    }
}
