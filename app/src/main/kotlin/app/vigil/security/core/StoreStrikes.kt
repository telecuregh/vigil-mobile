package app.vigil.security.core

import android.content.Context

/**
 * Where the phone remembers how many starts in a row a sealed store could not be opened (see [StoreRecovery]). One small
 * preferences file of its own, one number per store file name. Nothing else is kept here.
 */
internal class StoreStrikes(ctx: Context, private val fileName: String) : StoreRecovery.Strikes {
    private val prefs = ctx.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    override fun get(): Int = prefs.getInt(fileName, 0)

    // commit(), not apply(): if the process dies right after a failed start, the strike must already be on disk,
    // otherwise the count never reaches two and the store never recovers.
    override fun set(n: Int) {
        if (n == 0) prefs.edit().remove(fileName).commit() else prefs.edit().putInt(fileName, n).commit()
    }

    private companion object { const val PREFS = "vigil_store_health" }
}
