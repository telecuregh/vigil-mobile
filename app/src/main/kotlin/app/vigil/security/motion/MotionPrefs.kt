package app.vigil.security.motion

import android.content.Context

/** The two switches. Both are off until the person turns them on. */
object MotionPrefs {
    private fun sp(ctx: Context) = ctx.applicationContext.getSharedPreferences("motion_watch", Context.MODE_PRIVATE)
    fun snatch(ctx: Context) = sp(ctx).getBoolean("snatch", false)
    fun setSnatch(ctx: Context, on: Boolean) { sp(ctx).edit().putBoolean("snatch", on).apply() }
    fun fall(ctx: Context) = sp(ctx).getBoolean("fall", false)
    fun setFall(ctx: Context, on: Boolean) { sp(ctx).edit().putBoolean("fall", on).apply() }
    fun counting(ctx: Context) = sp(ctx).getBoolean("counting", false)
    fun setCounting(ctx: Context, on: Boolean) { sp(ctx).edit().putBoolean("counting", on).commit() }   // must survive a killed process
    fun savedVolume(ctx: Context) = sp(ctx).getInt("alarm_volume", -1)
    fun setSavedVolume(ctx: Context, v: Int) { sp(ctx).edit().putInt("alarm_volume", v).apply() }
}
