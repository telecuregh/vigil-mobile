package app.vigil.security.callerid

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.provider.CallLog.Calls
import android.telecom.TelecomManager
import androidx.core.content.ContextCompat
import app.vigil.security.screening.NumberIntel
import app.vigil.security.screening.CallerWarnings

internal data class RecentCaller(val number: String?, val time: Long, val info: CallerInfo?, val publicWarning: Boolean, val report: app.vigil.security.screening.CallReport? = null)

/** Android's local log only. Never skip a private call and identify the preceding caller in its place. */
internal object RecentCallers {
    fun read(ctx: Context, limit: Int = 15): List<RecentCaller>? {
        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.READ_CALL_LOG) != PackageManager.PERMISSION_GRANTED) return null
        return runCatching {
            val cols = arrayOf(Calls.NUMBER, Calls.DATE, Calls.NUMBER_PRESENTATION)
            val incoming = listOf(Calls.INCOMING_TYPE, Calls.MISSED_TYPE, Calls.REJECTED_TYPE, Calls.BLOCKED_TYPE)
            val seen = mutableSetOf<String>()
            ctx.contentResolver.query(Calls.CONTENT_URI, cols, "${Calls.TYPE} IN (${incoming.joinToString()})",
                null, "${Calls.DATE} DESC")?.use { cursor ->
                buildList {
                    while (size < limit && cursor.moveToNext() && cursor.position < 80) {
                        val n = cursor.getString(0)?.takeIf {
                            !cursor.isNull(2) && cursor.getInt(2) == TelecomManager.PRESENTATION_ALLOWED &&
                                it.count(Char::isDigit) >= 3
                        }
                        if (seen.add(NumberIntel.normalize(n))) {
                            val info = n?.let { CallerId.known(ctx,it) }
                            val normalized = n?.let { CallerId.canonical(it) }.orEmpty()
                            val warning = n != null && CallerWarnings.match(ctx,normalized) != null
                            val report = if (warning || info?.nameSource == "contacts" || normalized.isBlank()) null
                                else app.vigil.security.screening.CallReports.forNumber(ctx,normalized)
                            add(RecentCaller(n,cursor.getLong(1),info,warning,report))
                        }
                    }
                }
            }
        }.getOrNull()
    }
}
