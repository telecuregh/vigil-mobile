package app.vigil.security.vision

import kotlin.math.*

internal enum class Band(val title:String) {
    SOURCE("Original"), DARK("Low light"), EDGES("Edges"), CHANGE("Motion"), LIGHT("Bright spots")
}

internal class LightStack(private val side:Int) {
    private val smooth=FloatArray(side*side)
    private var frames=0
    data class Result(val pixels:IntArray,val range:Int,val average:Int,val peak:Int)
    fun render(raw:IntArray,mode:Band,gain:Float):Result{
        require(raw.size==smooth.size && raw.all{it in 0..255})
        val hist=IntArray(256)
        var total=0
        for (n in raw){hist[n]++;total+=n}
        fun percentile(f:Double):Int {
            var left=ceil(f*raw.size).toInt()
            for(i in hist.indices){left-=hist[i];if(left<=0)return i}
            return 255
        }
        val low=percentile(.02)
        val range=percentile(.98)-low
        val scale=min(gain,230f/max(12,range))
        val result=IntArray(raw.size)
        var peak=0
        for(i in raw.indices){
            val l=raw[i]
            val diff=if(frames==0)0f else abs(l-smooth[i])
            smooth[i]=if(frames==0 || diff>22f)l.toFloat() else smooth[i]*.76f+l*.24f
            val interior=i>=side && i<raw.size-side && i%side!=0 && i%side!=side-1
            val patch=if(interior)(l+raw[i-1]+raw[i+1]+raw[i-side]+raw[i+side])/5 else 0
            peak=max(peak,patch)
            val value=when(mode){
                Band.SOURCE->l
                Band.DARK->if(range<5)l else ((smooth[i]-low)*scale+8).roundToInt()
                Band.EDGES->if(interior)((abs(raw[i+1]-raw[i-1])+abs(raw[i+side]-raw[i-side]))*gain).toInt() else 0
                Band.CHANGE->l/3
                Band.LIGHT->l/2
            }.coerceIn(0,255)
            result[i]=when {
                mode==Band.CHANGE && diff>max(8f,36f/gain) -> 0xff55efc4.toInt()
                mode==Band.LIGHT && patch>=max(185,percentileThreshold(gain)) -> 0xffffca43.toInt()
                else -> 0xff000000.toInt() or (value*65793)
            }
        }
        frames++
        return Result(result,range,total/raw.size,peak)
    }
    private fun percentileThreshold(gain:Float)=(251-8*gain).roundToInt()
}

internal object ThermalGrid {
    const val width=32
    const val height=24
    const val count=width*height
    fun parse(text:String):FloatArray {
        require(text.length<=32000)
        val rows=text.trim().lines()
        require(rows.size==height)
        return rows.flatMap{line->
            val cells=line.split(',')
            require(cells.size==width)
            cells.map{it.trim().toFloat().also{v->require(v.isFinite() && v in -40f..300f)}}
        }.toFloatArray()
    }
    fun color(fraction:Float):Int{
        val stops=palette
        val x=fraction.coerceIn(0f,1f)*(stops.size-1)
        val n=x.toInt().coerceAtMost(stops.size-2)
        fun channel(k:Int):Int{
            val a=stops[n] shr k and 255
            val b=stops[n+1] shr k and 255
            return (a+(b-a)*(x-n)).roundToInt() shl k
        }
        return 0xff000000.toInt() or channel(16) or channel(8) or channel(0)
    }
    private val palette=intArrayOf(0x11102b,0x542481,0xbe376f,0xec7136,0xffd65c,0xfffbea)
}

/** Fixed-size packets from the Vigil MLX90640 bridge. Reject corrupt or out-of-range samples. */
internal class ThermalStream {
    private val header="VTH1".toByteArray()
    private val packet=ByteArray(2*ThermalGrid.count+2)
    private var pos=0
    fun accept(byte:Byte):FloatArray? {
        if(pos<header.size){
            pos=if(byte==header[pos])pos+1 else if(byte==header[0])1 else 0
            return null
        }
        packet[pos++-header.size]=byte
        if(pos<header.size+packet.size)return null
        pos=0
        var a=0;var b=0
        for(i in 0 until packet.size-2){
            a=(a+(packet[i].toInt() and 255))%255;b=(b+a)%255
        }
        if(a!=(packet[packet.size-2].toInt() and 255) || b!=(packet.last().toInt() and 255))return null
        val grid=FloatArray(ThermalGrid.count){i->
            ((packet[2*i].toInt() and 255) or (packet[2*i+1].toInt() shl 8))/100f
        }
        return grid.takeIf{it.all{t->t in -40f..300f}}
    }
}

internal fun visibleLuma(rgb:Int):Int =
    (77 * (rgb shr 16 and 255) + 150 * (rgb shr 8 and 255) + 29 * (rgb and 255) + 128) shr 8
