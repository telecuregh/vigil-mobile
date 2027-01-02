package app.vigil.security

import android.app.Instrumentation
import android.os.Bundle
import android.os.SystemClock
import app.vigil.security.vpnguard.BlockReason
import app.vigil.security.core.NoticeIds
import app.vigil.security.traffic.*
import java.net.URL

internal fun Instrumentation.checkTraffic(r: PhoneRobot, log: Bundle, timer: Boolean) {
    check(android.os.Build.HARDWARE.startsWith("ranchu"))
    val ctx = targetContext
    fun await(ms: Long = 7000, condition: () -> Boolean) {
        val end = SystemClock.elapsedRealtime() + ms
        while (!condition() && SystemClock.elapsedRealtime() < end) Thread.sleep(125)
        check(condition()) { "Timed out checking traffic state" }
    }
    r.show("live_traffic")
    r.waitFor("Whole phone")
    // A valid instantaneous rate needs two different Android counter readings.
    await { TrafficWatch.current.value.let { it.phone.perSecond != null && it.app.perSecond != null } }
    if (timer) {
        check(TrafficService.available(ctx))
        // Exercise the policy with reason codes only. No domain supplied or request issued.
        val notices = ctx.getSystemService(android.app.NotificationManager::class.java)
        TrafficWatch.blockedLookup(ctx, BlockReason.ADS)
        check(TrafficWatch.current.value.dnsWarning == null)
        try {
            TrafficWatch.blockedLookup(ctx, BlockReason.PHISHING)
            r.waitFor("Phishing list match")
            check(!TrafficWatch.current.value.domains && TrafficWatch.current.value.recent.isEmpty())
            await { notices.activeNotifications.any { it.id == NoticeIds.DNS_RISK } }
            r.tap("Dismiss")
            await { TrafficWatch.current.value.dnsWarning == null }
            TrafficWatch.blockedLookup(ctx, BlockReason.PHISHING)
            check(TrafficWatch.current.value.dnsWarning == null)
            log.putString("dnsAlert", "Private list warning, dismiss and retry suppression passed")
        } finally { notices.cancel(NoticeIds.DNS_RISK) }
        r.tap("Watch for 2 minutes")
        await { TrafficWatch.current.value.remaining > 0 }
        r.show("")
        val remaining = TrafficWatch.current.value.remaining
        await { TrafficWatch.current.value.remaining in 1 until remaining }
        TrafficService.stop(ctx)
        await { TrafficWatch.current.value == LiveReading() }
        r.show("live_traffic")
        r.tap("Watch for 2 minutes")
        await { TrafficWatch.current.value.remaining > 0 }
        r.show("")
        await(TrafficWatch.WINDOW_MS + 8000) { TrafficWatch.current.value == LiveReading() }
        log.putString("timer", "Continued off-screen, stopped on demand, then expired automatically")
        return
    }
    val measured = kotlinx.coroutines.runBlocking { TrafficWatch.measure() }
    check(measured.first != null && measured.second != null)
    val frame = TrafficWatch.current.value
    check(frame.phone.perSecond != null && frame.app.perSecond != null)
    check(!frame.domains && frame.recent.isEmpty())
    r.tap("ShieldLark")
    r.waitFor("Since phone restart")
    r.select("Domains")
    TrafficWatch.dns("off.example", null)
    r.tap("Show domains")
    check(TrafficWatch.current.value.domains)
    // No connect(), network operation or data submission. Only the URLConnection factory is used.
    URL("https://example.org/a?token=not-recorded").openObservedConnection("Web request")
    TrafficWatch.dns("blocked.example", "Ad or tracker")
    await { TrafficWatch.current.value.recent.size == 2 }
    r.waitFor("blocked.example")
    r.waitFor("example.org")
    check(TrafficWatch.current.value.recent.none { "token" in it.host })
    r.tap("Reset")
    check(TrafficWatch.current.value.recent.isEmpty())
    val blocker = app.vigil.security.vpnguard.DnsBlocker
    val tracker = "ad.doubleclick.net"
    check(blocker.adMatch(tracker))
    check(!blocker.userBlocks(tracker) && tracker !in blocker.getWhitelist())
    try {
        // Inject only observation metadata. No network calls or live DNS requests.
        TrafficWatch.dns(tracker, null)
        r.tap("Ads & trackers")
        r.waitFor("DoubleClick")
        r.tap("Block")
        r.tap("Cancel")
        check(!blocker.userBlocks(tracker))
        r.tap("Block")
        r.tap("Block domain")
        r.waitFor("Block rule saved for future lookups")
        check(blocker.userBlocks(tracker))
        check(blocker.check(tracker, malicious = false, adsAndTrackers = false) == BlockReason.PERSON)
        TrafficWatch.dns(tracker, BlockReason.PERSON.label)
        await { AdServices.totals(TrafficWatch.current.value.recent) == (2 to 1) }
        check(TrafficWatch.current.value.dnsWarning == null)
        log.putString("trackers", "AdAway match, cancel, confirmed block, enforcement and lookup history")
    } finally {
        if (tracker in blocker.getCustomBlocklist()) check(blocker.updateConfirmed(tracker, false))
    }
    TrafficWatch.outgoing("api.example", Outbound.LOCATION, 204)
    r.select("Live")
    r.waitFor("Sensitive data sent")
    r.tap("Why this happened")
    r.waitFor("ShieldLark · Location")
    r.waitFor("api.example")
    r.select("Domains")
    r.tap("Show domains")
    check(!TrafficWatch.current.value.domains)
    check(TrafficWatch.current.value.findings.isEmpty() && TrafficWatch.current.value.transfer == null)
    TrafficWatch.outgoing("hidden.example", Outbound.CHAT, 403)
    check(TrafficWatch.current.value.findings.single().let { !it.accepted && it.host == null })
    r.tap("Reset")
    log.putString("outgoing", "Category, service response, visibility switch and reset passed")
    r.select("Apps")
    if (AppTraffic.allowed(ctx)) {
        r.waitFor("Refresh app totals", 20000)
        log.putString("access","Usage access permitted, app totals view ready")
    } else {
        r.waitFor("Usage access is optional")
        log.putString("access","App totals correctly gated")
    }
    r.select("Live")
    r.show("")
    await { TrafficWatch.current.value == LiveReading() }
    log.putString("traffic", "Live Android counters, scope, DNS, app attempts, reset and teardown passed")
}

// This chart fixture is compiled only into the offline instrumentation APK.
@androidx.compose.runtime.Composable
internal fun TrafficPreview() {
    val sample = androidx.compose.runtime.remember {
        val meter = TrafficMeter()
        val random = kotlin.random.Random(213)
        var total = Bytes(168_503_222, 41_105_270)
        val monitor = RateChange(false)
        var flag: RateFlag? = null
        monitor.read(0, meter.read(0, total).perSecond)
        var value = TrafficSample()
        for (i in 1..60) {
            val down = listOf(65, 150, 98, 40, 90, 220, 134, 62, 44, 115, 175, 122)[(i - 1) / 5]
            val up = listOf(13, 24, 83, 21, 56, 48, 14, 9, 44, 19, 48, 36)[(i - 1) / 5]
            val sent = if (i > 55) random.nextLong(415_000, 550_000) else up * random.nextLong(600, 1400)
            total += Bytes(down * random.nextLong(600, 1400), sent)
            value = meter.read(i * 1000L, total)
            flag = monitor.read(i * 1000L, value.perSecond, value.intervalBytes) ?: flag
        }
        val spike = checkNotNull(flag)
        check(spike.volume != null && spike.average != null && spike.peak != null)
        val history = TrafficEvidence()
        history.rate(spike, 0, emptyList(), "example.offline")
        LiveReading(phone = value, elapsed = 60000L, flag = spike, domains = true, findings = history.snapshot())
    }
    androidx.compose.foundation.layout.Column {
        androidx.compose.material3.Text("   Offline preview · Sample data", style = androidx.compose.material3.MaterialTheme.typography.labelMedium)
        app.vigil.security.ui.screens.LiveTrafficContent(sample, {}, {})
    }
}

internal fun Instrumentation.previewTraffic(r: PhoneRobot, screen: app.vigil.security.ui.MainActivity) {
    fun capture(name: String) {
        r.waitFor("Whole phone")
        waitForIdleSync()
        Thread.sleep(700)
        // Render our isolated demo composable to a bitmap. Keep the window secure.
        lateinit var bitmap: android.graphics.Bitmap
        runOnMainSync {
            val content = screen.findViewById<android.view.View>(android.R.id.content)
            bitmap = android.graphics.Bitmap.createBitmap(content.width, content.height, android.graphics.Bitmap.Config.ARGB_8888)
            val canvas = android.graphics.Canvas(bitmap)
            canvas.drawColor(android.graphics.Color.WHITE)
            content.draw(canvas)
        }
        try {
            java.io.File(targetContext.cacheDir, name).outputStream().use {
                check(bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it))
            }
        } finally { bitmap.recycle() }
    }
    r.show("trafficPreview")
    r.waitFor("Upload spike")
    r.waitFor("Also active on the VPN · example.offline")
    capture("sample.png")
    r.tap("Why this happened")
    r.waitFor("App behind this change")
    r.waitFor("example.offline")
    check(r.nodes().any { r.label(it).startsWith("Average · ") })
    check(r.nodes().any { r.label(it).startsWith("Peak rate · ") })
    check(r.nodes().any { r.label(it).startsWith("Earlier median · ") })
    r.show("live_traffic")
    r.waitFor("Updates every second · Checks for spikes")
    capture("actual.png")
}
