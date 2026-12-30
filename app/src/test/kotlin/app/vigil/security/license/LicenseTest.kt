package app.vigil.security.license

import org.junit.Assert.*
import org.junit.Test

/**
 * A license only counts when it was signed by Vigil's own server key (the public half is compiled into the app).
 * The two keys below were signed by the early development key, which was retired when the production key went in:
 * the app must refuse them, exactly as it must refuse anything else not signed by the server.
 */
class LicenseTest {
    private val retired = listOf(
        "0410A-MM8QV-A1RTV-K5F3K-E32KD-NMQ8T-10CSG-PTTBC-F702M-Q2G0V-3Q1G7-3YYFD-T56XM-E7T62-HVXSD-M13J1-ZTA58-85HNF-ZKVAZ-MYWZN-8205T-BHACE-EW2ZT-TKAJ2-Q2AF1-8185D-ZJQDJ-2TK2Q-5F88",
        "041G2-0007Y-BD2KM-97D2W-R2A1C-DPPA8-22C5Q-6Q359-T5WCY-S0DM2-S4GC1-YQZT5-3PSEW-B4JVE-KZD0D-2RXQH-YCWWN-TT9S6-WTB6D-RTDSJ-NZN2Z-B76V9-06J45-R5PVC-YGG3F-CWFWJ-VFGFA-8KR40",
    )
    @Test fun keysSignedByARetiredKeyAreRefused() { retired.forEach { assertNull(Licensing.parse(it)) } }
    @Test fun tamperedAndMadeUpKeysAreRefused() {
        val k = retired[0]
        assertNull(Licensing.parse(k.substring(0, 10) + (if (k[10] == 'A') 'B' else 'A') + k.substring(11)))
        assertNull(Licensing.parse("")); assertNull(Licensing.parse("VIGIL-FREE-FULL-ACCESS")); assertNull(Licensing.parse("A".repeat(140)))
    }
    @Test fun aPublicKeyIsCompiledIn() { assertEquals(64, app.vigil.security.BuildConfig.LICENSE_PUBKEY_HEX.length) }
}
