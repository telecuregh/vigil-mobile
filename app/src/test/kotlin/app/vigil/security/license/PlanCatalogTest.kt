package app.vigil.security.license

import app.vigil.security.license.Licensing.Feature
import app.vigil.security.license.PlanCatalog.Category
import org.junit.Assert.*
import org.junit.Test

class PlanCatalogTest {
    @Test fun categorizeEveryFeatureWithoutGrantingAccess() {
        for (feature in Feature.entries) {
            val category = PlanCatalog.category(feature)
            assertEquals(feature.name, feature.plan == Tier.FREE, category == Category.FREE)
            assertEquals(feature.name, feature.plan == Tier.FAMILY, category == Category.HOUSEHOLD)
            assertEquals(feature.name, feature.plan == Tier.FREE, Licensing.permits(Tier.FREE, feature))
        }
        for (f in listOf(Feature.VAULT, Feature.VPN_GUARD, Feature.AI_CHECK, Feature.EMAIL))
            assertEquals(Category.MIXED, PlanCatalog.category(f))
    }

    @Test fun playAndDirectPlansExplainDifferentSharing() {
        for (tier in listOf(Tier.FREE, Tier.ESSENTIALS, Tier.PREMIUM, Tier.FAMILY))
            assertTrue(PlanCatalog.groups(tier, false).isNotEmpty())
        assertTrue(PlanCatalog.groups(Tier.FAMILY, false).none { "caregiver" in it.examples })
        assertTrue(PlanCatalog.groups(Tier.FAMILY, true).any { "caregiver" in it.examples })
        assertTrue(PlanCatalog.groups(Tier.PRIVACY, false).isEmpty())
    }

    @Test fun timedPurchaseIsNeverShownAsPerpetual() {
        val key = License(Tier.PREMIUM, 1, 0, "sample", "")
        assertTrue(key.perpetual)
        assertFalse(key.copy(until = System.currentTimeMillis() + 10000L).perpetual)
        assertFalse(key.copy(expiryDay = 30000).perpetual)
        assertEquals(Tier.FREE, Licensing.effectiveTier(key, false))
    }

    @Test fun everyShortcutIsIncludedAndEveryTierHasDistinctDefaults() {
        val membership = mapOf("callerid" to Feature.CALLER_ID, "email" to Feature.EMAIL,
            "subscriptions" to Feature.AI_ASSISTANT, "assistant" to Feature.AI_ASSISTANT,
            "vault_manager" to Feature.VAULT, "browser" to Feature.SECURE_BROWSER, "vpn" to Feature.VPN_GUARD,
            "identity" to Feature.IDENTITY, "breach" to Feature.BREACH_MONITOR, "brokers" to Feature.IDENTITY,
            "family_location" to Feature.FAMILY_LOCATION, "family" to Feature.FAMILY_LOCATION,
            "remotehelp" to Feature.REMOTE_HELP, "parental" to Feature.PARENTAL,
            "caregiver" to Feature.CAREGIVER, "receipt" to Feature.RECEIPT,
            "deepfake_shield" to Feature.DEEPFAKE_MEDIA, "filescan" to Feature.FILE_SCAN, "iot" to Feature.IOT_SCANNER)
        val common = setOf("screening", "links", "payment", "live_traffic", "app_notices", "privacy_activity", "sos", "codeword", "incidents", "deepfake")
        for (full in listOf(true, false)) {
            val keys = Tier.entries.map { tier ->
                val group = PlanCatalog.focus(tier, full, null)
                assertEquals(group, PlanCatalog.focus(tier, full, "unknown"))
                assertTrue(PlanCatalog.summary(tier).isNotBlank())
                val everyday = PlanCatalog.everyday(tier, full)
                assertTrue("sos" in everyday && "live_traffic" in everyday)
                val available = PlanCatalog.choices(tier, full)
                assertEquals(available.size, available.map { it.key }.toSet().size)
                for (choice in available) {
                    assertEquals(3, choice.routes.distinct().size)
                    assertFalse("sos" in choice.routes)
                    val visible = PlanCatalog.everyday(tier, full, choice.key)
                    assertTrue(visible.containsAll(choice.routes.flatMap { choice.tools(it) }))
                    assertTrue(choice.routes.containsAll(choice.labels.keys + choice.related.keys))
                    choice.routes.forEach { assertEquals(choice.tools(it).distinct(), choice.tools(it)) }
                    assertEquals(choice, PlanCatalog.focus(tier, full, choice.key))
                }
                for (route in everyday + available.flatMap { choice -> choice.routes.flatMap { choice.tools(it) } }) {
                    if (route in common) continue
                    if (route == "org") assertTrue(full && tier == Tier.ENTERPRISE)
                    else assertTrue(route, Licensing.permits(tier, membership.getValue(route)))
                    assertFalse(!full && route in setOf("family_location","caregiver","org"))
                }
                group.key
            }
            assertEquals(Tier.entries.size, keys.distinct().size)
        }
    }

    @Test fun lowerTierNeverKeepsLockedShortcuts() {
        assertEquals("basics", PlanCatalog.focus(Tier.FREE, true, "identity").key)
        assertEquals("inbox", PlanCatalog.focus(Tier.ESSENTIALS, true, "family").key)
        assertEquals("privacy", PlanCatalog.focus(Tier.PREMIUM, true, "privacy").key)
        assertEquals("family", PlanCatalog.focus(Tier.FAMILY, false, "family").routes.first())
        assertFalse("org" in PlanCatalog.everyday(Tier.ENTERPRISE, false))
    }

    @Test fun trialDoesNotHidePaidStoreChoices() {
        val trial = License(Tier.PREMIUM, 1, 0, "test", "ShieldLark trial", until = System.currentTimeMillis() + 60_000L)
        assertTrue(PlanCatalog.offerDuringTrial(trial, Tier.ESSENTIALS))
        assertTrue(PlanCatalog.offerDuringTrial(trial, Tier.PREMIUM))
        assertFalse(PlanCatalog.offerDuringTrial(trial, Tier.FREE))
        assertFalse(PlanCatalog.offerDuringTrial(trial, Tier.PRIVACY))
        assertFalse(PlanCatalog.offerDuringTrial(trial.copy(until = 1L), Tier.PREMIUM))
        assertFalse(PlanCatalog.offerDuringTrial(trial.copy(name = "Active"), Tier.PREMIUM))
        assertFalse(PlanCatalog.offerDuringTrial(null, Tier.PREMIUM))
    }

    @Test fun plansAndFeatureGatesHaveDifferentChoices() {
        assertEquals(listOf(Tier.FREE, Tier.ESSENTIALS, Tier.FAMILY), PlanCatalog.primary)
        for (tier in Tier.entries) {
            assertEquals(PlanCatalog.primary + Tier.PREMIUM + Tier.ENTERPRISE, PlanCatalog.offers(tier, null))
            for (required in listOf(Tier.ESSENTIALS, Tier.PREMIUM, Tier.FAMILY)) {
                val eligible = PlanCatalog.offers(tier, required)
                assertTrue(eligible.none { it == Tier.PRIVACY || it.rank < required.rank || it.rank <= tier.rank })
                if (tier.rank < required.rank) assertEquals(required, eligible.first())
            }
        }
    }

    @Test fun familyLayoutsAreLocalAndFallBackOnDowngrade() {
        for (full in listOf(true, false)) {
            val roles = PlanCatalog.familySetups(full)
            assertEquals(listOf("teen", "older", "organizer"), roles.map { it.key })
            assertEquals(listOf("callerid", "payment", "remotehelp"), roles[1].routes)
            assertEquals(full, "caregiver" in roles[1].tools("remotehelp"))
            for (setup in roles) {
                val tools = setup.routes.flatMap(setup::tools)
                assertEquals(1, tools.count { it == "codeword" })
                assertEquals(tools.distinct(), tools)
            }
            assertEquals("organizer", PlanCatalog.focus(Tier.FAMILY, full, null).key)
            assertEquals("family", PlanCatalog.focus(Tier.FAMILY, full, "family").key)
            for (role in roles) {
                assertEquals(role, PlanCatalog.focus(Tier.FAMILY, full, role.key))
                for (tier in listOf(Tier.FREE,Tier.ESSENTIALS,Tier.PRIVACY,Tier.PREMIUM)) {
                    assertEquals(PlanCatalog.focus(tier, full, null), PlanCatalog.focus(tier, full, role.key))
                    assertEquals(PlanCatalog.everyday(tier, full), PlanCatalog.everyday(tier, full, role.key))
                }
            }
        }
    }

    @Test fun shortPlanCardsHaveSpanishCopy() {
        val catalog = app.vigil.security.i18n.Catalog.parse(java.io.File("src/main/assets/i18n/es.json").readText())
        for (tier in Tier.entries) for (full in listOf(true, false)) {
            val labels = PlanCatalog.choices(tier, full).flatMap { listOf(it.title) + it.labels.values } + PlanCatalog.summary(tier) +
                PlanCatalog.groups(tier, full).flatMap { listOf(it.title, it.examples) }
            assertEquals(emptyList<String>(), labels.filterNot { it in catalog.exact })
        }
    }
}
