package app.vigil.security.identity

import org.junit.Assert.*
import org.junit.Test

class SalePermissionTest {
    @Test fun onlyAnExplicitPositiveSalePermissionHasKnownDirection() {
        for (label in listOf("Allow sale of my personal information", "Sell my personal data",
            "Permitir la venta de mis datos personales")) {
            assertEquals(label, PrivacySwitches.known(" $label: "))
            assertEquals(true, PrivacySwitches.saleAllowed(mapOf(label to true)))
            assertEquals(false, PrivacySwitches.saleAllowed(mapOf(label to false)))
            assertEquals(label, PrivacySwitches.target(mapOf(label to true)))
            assertNull(PrivacySwitches.target(mapOf(label to false)))
        }
        for (label in listOf("Do not sell", "Sell or share my personal information", "Data sharing",
                "Opt out of sale of my personal information", "Personalized ads", "No vender mis datos personales")) {
            assertNull(PrivacySwitches.saleAllowed(mapOf(label to true)))
            assertNull(PrivacySwitches.saleAllowed(mapOf(label to false)))
            assertNull(PrivacySwitches.target(mapOf(label to true)))
        }
        val mixed = mapOf("Sell my personal data" to true, "Sell my personal information" to false)
        assertNull(PrivacySwitches.saleAllowed(mixed))
        assertNull(PrivacySwitches.target(mixed))
        assertNull(PrivacySwitches.known("Allow sale of my personal information" + " ".repeat(200) + "only if I agree"))
    }

    @Test fun surfaceNewSaleEvenIfAdDefaultIsUnchanged() {
        val old = NoticeRecord(AdNotice.Risk.DEFAULT_ADS, 20, revision = 1)
        val update = old.copy(sale = AdNotice.Risk.SALE)
        assertTrue(update.shouldAlert(old))
        assertFalse(update.shouldAlert(update))
        assertFalse(update.copy(attempted = 21).shouldAlert(old))
        assertTrue(update.copy(sale = AdNotice.Risk.DEFAULT_SALE).shouldAlert(update))
    }
}
