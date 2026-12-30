package app.vigil.security.vision

import org.junit.Assert.*
import org.junit.Test

class FieldSignalsTest {
    @Test fun importedColorsConvertToBrightness(){
        assertEquals(255,visibleLuma(-1))
        assertEquals(0,visibleLuma(0xff000000.toInt()))
        assertEquals(77,visibleLuma(0xff0000))
        assertEquals(149,visibleLuma(0x00ff00))
        assertEquals(29,visibleLuma(0x0000ff))
    }
    @Test fun darknessStaysDarkAndStaticScenesHaveNoMotion(){
        val stack=LightStack(10)
        val black=IntArray(100)
        assertTrue(stack.render(black,Band.DARK,8f).pixels.all{it==0xff000000.toInt()})
        assertTrue(stack.render(black,Band.CHANGE,8f).pixels.all{it==0xff000000.toInt()})
        black[55]=200
        val change=stack.render(black,Band.CHANGE,4f)
        assertEquals(1,change.pixels.count{it==0xff55efc4.toInt()})
    }

    @Test fun lowLightExpandsDimContrastAndEdgesFollowBoundaries(){
        val ramp=IntArray(100){if(it%10<5)16 else 40}
        val stack=LightStack(10)
        val lit=stack.render(ramp,Band.DARK,5f)
        assertTrue((lit.pixels[56] and 255)-(lit.pixels[51] and 255)>24)
        val edges=stack.render(ramp,Band.EDGES,5f)
        assertEquals(0,edges.pixels[52] and 255)
        assertTrue((edges.pixels[54] and 255)>0)
    }

    @Test fun rejectsIncompleteAndNonfiniteThermalData(){
        val file=List(24){List(32){"23.50"}.joinToString(",")}.joinToString("\n")
        assertEquals(768,ThermalGrid.parse(file).size)
        for(bad in listOf(file.substringAfter('\n'),file.replaceFirst("23.50","NaN"),file.replaceFirst("23.50","310.0"),"")){
            assertThrows(IllegalArgumentException::class.java){ThermalGrid.parse(bad)}
        }
        assertNotEquals(ThermalGrid.color(0f),ThermalGrid.color(1f))
    }

    @Test fun usbRecoversAfterCorruptionAndPreservesNegativeTemperatures(){
        val samples=ByteArray(1536)
        samples[0]=0x18; samples[1]=0xfc.toByte()
        samples[2]=0xc4.toByte();samples[3]=0x09
        var a=0;var b=0
        for(x in samples){a=(a+(x.toInt() and 255))%255;b=(b+a)%255}
        assertEquals(226,a)
        assertEquals(175,b)
        val packet="VTH1".toByteArray()+samples+byteArrayOf(a.toByte(),b.toByte())
        val stream=ThermalStream()
        val corrupt=packet.copyOf().apply{this[8]=17}
        val frames=("noise".toByteArray()+corrupt+packet).asList().mapNotNull(stream::accept)
        assertEquals(1,frames.size)
        assertEquals(-10f,frames.single()[0],0f)
        assertEquals(25f,frames.single()[1],0f)
    }
}
