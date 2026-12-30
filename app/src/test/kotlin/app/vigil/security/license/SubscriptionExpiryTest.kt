package app.vigil.security.license

import org.junit.Assert.*
import org.junit.Test

class SubscriptionExpiryTest {
    @Test fun exactExpiryOverridesCalendarDay() {
        val now = System.currentTimeMillis()
        val grant = License(Tier.FAMILY,5,(now / 86400000L).toInt(),"test","Google Play",now+300000)
        assertFalse(grant.expired)
        assertEquals(now+300000, grant.expiryMillis)
        assertEquals(Tier.FREE, Licensing.effectiveTier(grant,false))
        assertEquals(Tier.FAMILY, Licensing.effectiveTier(grant,true))
        assertEquals(Tier.FREE, Licensing.effectiveTier(grant.copy(until=now-1),true))
    }
    @Test fun existingOfflineKeysKeepTheirOriginalExpiry() {
        val legacy = License(Tier.PREMIUM,1,0,"test","Legacy")
        assertFalse(legacy.expired)
        assertTrue(legacy.copy(expiryDay=1).expired)
    }
}
