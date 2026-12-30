package app.vigil.security.license

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** What each plan unlocks. Plans form a ladder: each includes everything in the cheaper ones. */
class PlanTest {
    private var active = Tier.FREE
    private fun on(t: Tier?) { active = Licensing.effectiveTier(t?.let { License(it, 1, 0, "test", "test") }, true) }
    private fun has(f: Licensing.Feature) = Licensing.permits(active, f)

    @Test fun freeHasOnlyTheOnPhoneFeatures() {
        on(null)
        assertEquals(Tier.FREE, active)
        assertEquals(Tier.FREE, active)
        for (f in Licensing.Feature.entries) assertEquals(f.name, f.plan == Tier.FREE, has(f))
        assertTrue(has(Licensing.Feature.CELL_GUARD))
        assertFalse(has(Licensing.Feature.CELL_GUARD_PRO))
    }

    @Test fun essentialsIsScamProtectionEverywhere() {
        on(Tier.ESSENTIALS)
        assertTrue(has(Licensing.Feature.CALLER_ID))
        assertTrue(has(Licensing.Feature.NOTIFICATION_GUARD))
        assertTrue(has(Licensing.Feature.EMAIL))
        assertFalse(has(Licensing.Feature.VPN_GUARD))
        assertFalse(has(Licensing.Feature.BREACH_MONITOR))
    }

    @Test fun legacyPrivacyIncludesOriginalFeatures() {
        on(Tier.PRIVACY)
        assertTrue(has(Licensing.Feature.CALLER_ID))
        assertTrue(has(Licensing.Feature.CELL_GUARD_PRO))
        assertTrue(has(Licensing.Feature.VPN_GUARD))
        assertTrue(has(Licensing.Feature.THREAT_RADAR))
        assertFalse(has(Licensing.Feature.IDENTITY))
        assertFalse(has(Licensing.Feature.FAMILY_LOCATION))
    }

    @Test fun premiumHasAllFeaturesBelowFamily() {
        on(Tier.PREMIUM)
        for (f in Licensing.Feature.entries) assertEquals(f.name, f.plan != Tier.FAMILY, has(f))
    }

    @Test fun familyAndEnterpriseHaveAllFeatures() {
        for (t in listOf(Tier.FAMILY, Tier.ENTERPRISE)) { on(t); for (f in Licensing.Feature.entries) assertEquals("$t ${f.name}", true, has(f)) }
    }

    @Test fun anExpiredPlanIsFree() {
        active = Licensing.effectiveTier(License(Tier.FAMILY, 5, 1, "old", "old"), true)   // expired in 1970
        assertEquals(Tier.FREE, active)
        assertFalse(has(Licensing.Feature.VAULT))
    }

    @Test fun unvalidatedPaidLicenseIsFree() {
        assertEquals(Tier.FREE, Licensing.effectiveTier(License(Tier.PREMIUM, 1, 0, "test", "test"), false))
    }
    @Test fun tamperingDeniesPaidFeature() {
        assertFalse(Licensing.permits(Tier.FAMILY, Licensing.Feature.EMAIL, true))
    }
    @Test fun personalIncludesAskVigil() {
        assertTrue(Licensing.permits(Tier.ESSENTIALS, Licensing.Feature.AI_ASSISTANT))
    }
    @Test fun plansAreOrderedCheapestFirst() {
        assertEquals(listOf(Tier.FREE, Tier.ESSENTIALS, Tier.PRIVACY, Tier.PREMIUM, Tier.FAMILY, Tier.ENTERPRISE), Tier.entries.sortedBy { it.rank })
        assertTrue(Licensing.Feature.entries.none { it.plan == Tier.ENTERPRISE })   // Enterprise sells seats, not extra features
    }
}
