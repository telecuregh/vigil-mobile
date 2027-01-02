package app.vigil.security.license

import app.vigil.security.license.Licensing.Feature

/** Presentation only. Purchase verification and access checks remain in Licensing. */
internal object PlanCatalog {
    data class Group(val title: String, val examples: String)
    /** Each group adds something to the previous consumer plan. A legacy plan is never sold. */
    fun summary(tier: Tier): String = when (tier) {
        Tier.FREE -> "Check calls, texts and links."
        Tier.ESSENTIALS -> "Check callers, emails and bills."
        Tier.PRIVACY -> "Keep passwords and browsing private."
        Tier.PREMIUM -> "Protect accounts, payments and personal data."
        Tier.FAMILY -> "Help your household on up to five phones."
        Tier.ENTERPRISE -> "Manage protection for a team."
    }

    fun groups(tier: Tier, full: Boolean): List<Group> = when (tier) {
        Tier.FREE -> listOf(
            Group("Calls and texts", "Call and SMS screening, link checks and trusted payees."),
            Group("Phone safety", "Live traffic, tracker checks and emergency SOS.")
        )
        Tier.ESSENTIALS -> listOf(
            Group("Calls and messages", "Caller lookup, email and chat alerts, and online link checks."),
            Group("Bills and reminders", "Ask ShieldLark, daily briefings and subscription reminders.")
        )
        Tier.PREMIUM -> listOf(
            Group("Accounts and privacy", "Vault, app lock, breach monitoring and identity protection."),
            Group("Money and devices", "Check receipts, files, media and home Wi-Fi. Filter network traffic.")
        )
        Tier.FAMILY -> listOf(
            Group("Household safety", "Parental controls, crash SOS and remote help."),
            Group("Sharing", if (full) "Family map and caregiver check-ins." else "Screen sharing needs permission each time. No family location tracking.")
        )
        Tier.PRIVACY, Tier.ENTERPRISE -> emptyList()
    }

    // Compare consumer plans without exposing retired tiers or suggesting a purchase
    // that would still leave the requested tool locked.
    val primary = listOf(Tier.FREE, Tier.ESSENTIALS, Tier.FAMILY)
    fun offers(current: Tier, required: Tier?): List<Tier> {
        val plans = primary + Tier.PREMIUM + Tier.ENTERPRISE
        if (required == null) return plans
        return plans.filter { it.rank >= required.rank && it.rank > current.rank }.sortedBy { it.rank }
    }

    // A running trial grants access but must not hide an eligible paid Play offer.
    fun offerDuringTrial(license: License?, plan: Tier): Boolean =
        license != null && !license.expired && license.name == "ShieldLark trial" &&
            plan in listOf(Tier.ESSENTIALS, Tier.PREMIUM, Tier.FAMILY) && plan.rank <= license.tier.rank

    fun title(tier: Tier): String = if (tier == Tier.ENTERPRISE) "Business" else tier.label

    /** The first route opens directly unless it has related tools. Keys stay local to this phone. */
    data class Focus(
        val key: String, val title: String, val routes: List<String>,
        val labels: Map<String, String> = emptyMap(),
        val related: Map<String, List<String>> = emptyMap()
    ) {
        fun tools(route: String) = listOf(route) + related[route].orEmpty()
    }

    fun familySetups(full: Boolean): List<Focus> {
        val alerts = if (full) "caregiver" else "parental"
        return listOf(
            Focus("teen", "Teen", listOf("screening", "browser", "codeword"),
                mapOf("screening" to "Message safety", "browser" to "Safe browsing", "codeword" to "Get help"),
                mapOf("screening" to listOf("links", "email"), "browser" to listOf("parental"),
                    "codeword" to listOf("remotehelp"))),
            Focus("older", "Older parent", listOf("callerid", "payment", "remotehelp"),
                mapOf("callerid" to "Who called?", "payment" to "Before paying", "remotehelp" to "Get help"),
                mapOf("payment" to if (full) listOf("receipt", "codeword") else listOf("receipt"),
                    "remotehelp" to if (full) listOf("caregiver") else listOf("codeword"))),
            Focus("organizer", "Organizer", listOf("family", alerts, "remotehelp"),
                mapOf("family" to "Family setup", alerts to if (full) "Shared alerts" else "Parental controls",
                    "remotehelp" to "Help someone"),
                mapOf("family" to if (full) listOf("parental", "family_location") else emptyList(),
                    "remotehelp" to listOf("codeword")))
        )
    }

    fun choices(tier: Tier, full: Boolean): List<Focus> = buildList {
        add(Focus("basics", "Calls and texts", listOf("screening", "links", "payment"),
            mapOf("screening" to "Calls & voice", "links" to "SMS & links", "payment" to "Before paying"),
            mapOf("screening" to listOf("deepfake", "codeword", "incidents"), "links" to listOf("screening", "incidents"))))
        add(Focus("privacy", "Phone privacy", listOf("live_traffic", "app_notices", "privacy_activity")))
        if (Licensing.permits(tier, Feature.AI_ASSISTANT)) {
            add(Focus("inbox", "Calls and messages", listOf("email", "callerid", "subscriptions"),
                mapOf("email" to "Inbox protection", "subscriptions" to "Payments and bills"),
                mapOf("email" to listOf("screening", "links"), "subscriptions" to listOf("payment"))))
            add(Focus("money", "Payments and bills", listOf("payment", "subscriptions", "links")))
        }
        if (Licensing.permits(tier, Feature.VAULT))
            add(Focus("vault", "Passwords and browsing", listOf("vault_manager", "browser", "live_traffic")))
        if (Licensing.permits(tier, Feature.IDENTITY)) {
            add(Focus("identity", "Accounts and privacy", listOf("vault_manager", "breach", "identity")))
            add(Focus("premium", "Personal protection", listOf("identity", "filescan", "live_traffic"),
                mapOf("identity" to "Identity", "filescan" to "Money and files", "live_traffic" to "Network privacy"),
                mapOf("identity" to listOf("breach", "brokers", "vault_manager"),
                    "filescan" to listOf("payment", "receipt", "deepfake_shield"),
                    "live_traffic" to listOf("vpn", "iot"))))
        }
        if (Licensing.permits(tier, Feature.REMOTE_HELP)) {
            // Keep the original household layout available to people who explicitly selected it.
            add(Focus("family", "Household safety", listOf(if (full) "family_location" else "family", "codeword", "remotehelp")))
            addAll(familySetups(full))
        }
        if (tier == Tier.ENTERPRISE) {
            val team = if (full) "org" else "links"
            add(Focus("team", "Team safety", listOf("email", "payment", team),
                mapOf("email" to "Work inbox", "payment" to "Supplier payments",
                    team to if (full) "Team management" else "Check a link"),
                mapOf("email" to listOf("filescan"), "payment" to listOf("receipt"))))
        }
    }

    fun focus(tier: Tier, full: Boolean, preferred: String?): Focus {
        val fallback = when (tier) {
            Tier.FREE -> "basics"
            Tier.ESSENTIALS -> "inbox"
            Tier.PRIVACY -> "vault"
            Tier.PREMIUM -> "premium"
            Tier.FAMILY -> "organizer"
            Tier.ENTERPRISE -> "team"
        }
        val options = choices(tier, full)
        return options.firstOrNull { it.key == preferred } ?: options.first { it.key == fallback }
    }

    /** Daily tools follow the selected layout. Search and All tools remain complete. */
    fun everyday(tier: Tier, full: Boolean, preferred: String? = null): Set<String> = buildSet {
        addAll(listOf("screening", "links", "payment", "live_traffic", "privacy_activity", "sos"))
        val chosen = focus(tier, full, preferred)
        chosen.routes.forEach { addAll(chosen.tools(it)) }
        if (Licensing.permits(tier, Feature.AI_ASSISTANT)) add("assistant")
    }

    // Planning only. Mixed features need separate local and hosted checks before sale.
    enum class Category { FREE, LOCAL_PRIVACY, LOCAL_CHECKS, MIXED, SERVICE, HOUSEHOLD }
    fun category(feature: Feature): Category = when (feature) {
        Feature.CELL_GUARD, Feature.DEEPFAKE -> Category.FREE
        Feature.AUTOFILL, Feature.APP_LOCK, Feature.PRIVACY, Feature.BASELINE,
        Feature.BEHAVIORAL, Feature.HONEYPOT -> Category.LOCAL_PRIVACY
        Feature.RECEIPT, Feature.DEEPFAKE_MEDIA, Feature.CELL_GUARD_PRO,
        Feature.THREAT_RADAR, Feature.OVERLAY_GUARD -> Category.LOCAL_CHECKS
        Feature.VAULT, Feature.VPN_GUARD, Feature.SECURE_BROWSER, Feature.EMAIL,
        Feature.AI_CHECK, Feature.AI_ASSISTANT, Feature.FILE_SCAN, Feature.IOT_SCANNER,
        Feature.LINK_SCREEN_SCAN, Feature.NOTIFICATION_GUARD, Feature.RANSOMWARE,
        Feature.WATCH, Feature.IDENTITY -> Category.MIXED
        Feature.CALLER_ID, Feature.LIVE_LINKS, Feature.SCAM_INTEL, Feature.BREACH_MONITOR -> Category.SERVICE
        Feature.FAMILY_LOCATION, Feature.PARENTAL, Feature.DRIVE_SAFETY,
        Feature.CAREGIVER, Feature.REMOTE_HELP -> Category.HOUSEHOLD
    }
}
