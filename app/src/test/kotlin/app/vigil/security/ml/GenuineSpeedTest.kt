package app.vigil.security.ml

import org.junit.Assert.assertTrue
import org.junit.Test

/** A long message must not hold the phone up: none of the patterns may slow down badly on text made to almost fit them. */
class GenuineSpeedTest {
    @Test
    fun longTextIsReadQuickly() {
        val nearly = listOf("please send the money to pay the fee ", "your account is your bank and we will transfer ", "aaaaaaaaaaaaaaaaaaaaaaaa ", "1234 5678 9012 ", "call me if someone says gift ", "please   ")
        Genuine.proof("Please buy gift cards and send me the codes", 0.99f, emptyList())
        for (n in nearly) {
            val text = n.repeat(20_000 / n.length)
            val t0 = System.nanoTime()
            Genuine.proof(text, 0.99f, emptyList())
            ScamWorld.about(text)
            val ms = (System.nanoTime() - t0) / 1_000_000
            println("SPEED ${n.take(20)} $ms ms")
            assertTrue("$n took $ms ms", ms < 1_500)
        }
    }
}
