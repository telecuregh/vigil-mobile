package app.vigil.security.core

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat

/** Runtime permissions the radar / scan features need on the current Android version. */
object RadarPermissions {
    fun required(): Array<String> = buildList {
        add(Manifest.permission.ACCESS_FINE_LOCATION)
        add(Manifest.permission.READ_PHONE_STATE)
        if (Build.VERSION.SDK_INT >= 31) {
            add(Manifest.permission.BLUETOOTH_SCAN)
            add(Manifest.permission.BLUETOOTH_CONNECT)
        }
        if (Build.VERSION.SDK_INT >= 33) {
            add(Manifest.permission.NEARBY_WIFI_DEVICES)
            add(Manifest.permission.POST_NOTIFICATIONS)
        }
    }.toTypedArray()

    /** A smart-device scan does not inspect the cellular modem or require notification access. */
    fun missingForHome(ctx: Context): Array<String> = buildList {
        addAll(missing(ctx).filterNot { it == Manifest.permission.READ_PHONE_STATE || it == Manifest.permission.POST_NOTIFICATIONS })
    }.toTypedArray()

    fun missing(ctx: Context): Array<String> = buildList {
        addAll(required().filter { ContextCompat.checkSelfPermission(ctx, it) != PackageManager.PERMISSION_GRANTED })
        // Android's precise-location dialog needs both permissions in the same request,
        // including an upgrade from approximate location.
        if (Manifest.permission.ACCESS_FINE_LOCATION in this) add(Manifest.permission.ACCESS_COARSE_LOCATION)
    }.toTypedArray()
}
