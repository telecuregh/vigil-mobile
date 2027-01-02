package app.vigil.security.baseline

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.StatFs
import java.time.Instant
import java.time.ZoneId
import java.util.Locale
import kotlinx.serialization.Serializable
import kotlin.math.abs

/** One local reading per six-hour period. Missing and externally powered readings are distinct. */
@Serializable
data class CareReading(val day:Long,val slot:Int,val battery:Int?,val plugged:Boolean?,
                            val freeMB:Long?,val totalMB:Long?,val availableMB:Long?,val lowMemory:Boolean?) {
    companion object {
        fun read(ctx:Context,now:Long=System.currentTimeMillis()):CareReading {
            val date=Instant.ofEpochMilli(now).atZone(ZoneId.systemDefault())
            val battery=runCatching { ctx.registerReceiver(null,IntentFilter(Intent.ACTION_BATTERY_CHANGED)) }.getOrNull()
            val level=battery?.getIntExtra(BatteryManager.EXTRA_LEVEL,-1) ?: -1
            val scale=battery?.getIntExtra(BatteryManager.EXTRA_SCALE,-1) ?: -1
            val plugged=battery?.getIntExtra(BatteryManager.EXTRA_PLUGGED,-1)?.takeIf { it>=0 }?.let { it!=0 }
            val disk=runCatching { StatFs(ctx.filesDir.absolutePath) }.getOrNull()
            val memory=runCatching { ActivityManager.MemoryInfo().also { ctx.getSystemService(ActivityManager::class.java).getMemoryInfo(it) } }.getOrNull()
            return CareReading(date.toLocalDate().toEpochDay(),date.hour/6,
                if (scale>0 && level in 0..scale) (100L*level/scale).toInt() else null,plugged,
                disk?.availableBytes?.div(1_000_000L),disk?.totalBytes?.div(1_000_000L),
                memory?.availMem?.div(1_000_000L),memory?.lowMemory)
        }
    }
}

@Serializable
data class CareHistory internal constructor(internal val samples:List<CareReading> = emptyList()) {
    internal fun learn(current:CareReading,pending:Boolean):CareHistory {
        val kept=samples.filter { it.day in current.day-28..current.day }
        if (pending) return CareHistory(kept)
        val previous=kept.find { it.day==current.day && it.slot==current.slot }
        if (previous!=null && previous.plugged==false && current.plugged!=false) return CareHistory(kept)
        return CareHistory((kept- listOfNotNull(previous))+current)
    }
    internal fun comparison(now:CareReading):String {
        val prior=samples.filter { it.day in now.day-28 until now.day && it.slot==now.slot }.distinctBy { it.day }
        fun median(values:List<Long>) = values.sorted()[values.size/2]
        fun compare(title:String,value:Long?,past:List<Long>,floor:Long,unit:String):String {
            if (value==null) return "$title unavailable."
            if (past.size<7) return "$title has ${past.size} of 7 prior days for this time of day."
            val usual=median(past)
            val spread=median(past.map { abs(it-usual) })
            val below=usual-value>maxOf(floor,spread*4)
            return "$title usually measures $usual$unit across ${past.size} prior days." +
                if (below) " It's unusually low today." else ""
        }
        val storage=compare("Free storage",now.freeMB,prior.mapNotNull { it.freeMB },2000," MB")
        val battery=if (now.plugged!=false) "Battery comparisons need an unplugged reading."
            else compare("Unplugged battery",now.battery?.toLong(),prior.filter { it.plugged==false }
                .mapNotNull { it.battery?.toLong() },15,"%")
        val memory=compare("Available memory",now.availableMB,prior.mapNotNull { it.availableMB },1000," MB")
        return "$battery $storage $memory"
    }
}

internal object PhoneCare {
    private val prompts=setOf("optimize my phone","optimise my phone","speed up my phone","help me optimize my phone",
        "check phone performance","how is my phone performing","what is slowing down my phone","why is my phone slow",
        "how is my battery","check my storage","optimize my battery","optimise my battery","learn my phone baseline",
        "learn my phones baseline","check my phone baseline","show me my phone baseline","how is my phone doing")
    fun asked(text:String) = text.length<105 && app.vigil.security.voice.spokenWordsOf(text)
        .removePrefix("hey vigil ").removePrefix("can you ").removePrefix("please ") in prompts

    fun describe(r:CareReading,ui:Baseline.UiState):String {
        fun gb(mb:Long) = String.format(Locale.US,"%.1f GB",mb/1000.0)
        return buildList {
            add(r.battery?.let { "Battery $it%." } ?: "Battery unavailable.")
            add(r.freeMB?.let { "${gb(it)} of storage free." } ?: "Storage unavailable.")
            if (r.availableMB!=null) add("${gb(r.availableMB)} of memory available.")
            if (r.lowMemory==true) add("Android reports low memory. You can release ShieldLark's idle AI model.")
            if (r.freeMB!=null && (r.freeMB<2000 || (r.totalMB ?: 0)>0 && r.freeMB < r.totalMB!!/20))
                add("Storage is running low. Review large files in Settings.")
            if (r.plugged==false && (r.battery ?: 101)<=20) add("Consider Battery Saver.")
            add(when {
                !ui.loaded -> "Change Watch is still loading."
                ui.storeError || ui.saveError -> "Saved comparisons are unavailable."
                ui.data.care==null -> "Phone performance learning is off."
                ui.data.drifts.any { it.live } -> "Learning is paused while changes need review."
                else -> ui.data.care.comparison(r)
            })
        }.joinToString(" ")
    }
    fun efficient(ctx:Context) = ctx.getSharedPreferences("vigil_phone_care",Context.MODE_PRIVATE).getBoolean("economy",false)
    fun setEfficient(ctx:Context,on:Boolean) = ctx.getSharedPreferences("vigil_phone_care",Context.MODE_PRIVATE).edit().putBoolean("economy",on).commit()
}
