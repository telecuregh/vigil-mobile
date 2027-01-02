package app.vigil.security

import android.app.Instrumentation
import android.app.NotificationChannel
import android.app.NotificationManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import app.vigil.security.core.Notifier
import app.vigil.security.i18n.Catalog
import app.vigil.security.i18n.Translator
import app.vigil.security.i18n.raw
import java.util.Locale

/** Tests packaged strings and real channel state without sending an alert or opening the dialer. */
internal fun Instrumentation.checkOfflineCoverage(log: Bundle) {
    val ctx = targetContext
    check(ctx.packageName.endsWith(".debug") && Build.HARDWARE.startsWith("ranchu"))
    check(Settings.Global.getInt(ctx.contentResolver, Settings.Global.AIRPLANE_MODE_ON) == 1)
    check(ctx.getSystemService(ConnectivityManager::class.java).activeNetwork == null)
    log.putBoolean("aiLab", app.vigil.security.ai.AiLab.enabled)
    val es = Translator(Catalog.parse(ctx.assets.open("i18n/es.json").bufferedReader().use { it.readText() }),
        Locale.forLanguageTag("es-US"))
    check(es.tr("Review protection and coverage") == "Revisar protección y cobertura")
    check(es.tr("Scan incomplete") == "Análisis incompleto")
    check(es.tr("If you are in danger, call your local emergency number.").contains("de su localidad"))
    check(es.tr("Online file reputation was unavailable. Recheck when connected.").contains("No se pudo"))
    check(es.tr(raw("Scan incomplete")) == "Scan incomplete")
    log.putString("language", "Packaged Spanish, local emergency wording and original message text checked")

    val manager = ctx.getSystemService(NotificationManager::class.java)
    val blocked = "coverage-disabled"
    val enabled = "coverage-enabled"
    try {
        check(!Notifier.canAlert(ctx, "coverage-missing"))
        manager.createNotificationChannel(NotificationChannel(blocked, "Disabled test", NotificationManager.IMPORTANCE_NONE))
        manager.createNotificationChannel(NotificationChannel(enabled, "Enabled test", NotificationManager.IMPORTANCE_HIGH))
        check(!Notifier.canAlert(ctx, blocked))
        check(Notifier.canAlert(ctx, enabled))
        log.putString("channels", "Missing, disabled and enabled Android channels distinguished")
    } finally {
        manager.deleteNotificationChannel(blocked)
        manager.deleteNotificationChannel(enabled)
    }
}
