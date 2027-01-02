package app.vigil.security.identity

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.ExistingWorkPolicy
import androidx.work.workDataOf
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.VigilApp
import app.vigil.security.core.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

// ── Data broker definition ──────────────────────────────────────────────────

enum class BrokerCategory(val label: String) {
    PEOPLE_SEARCH("People Search"),
    MARKETING("Marketing & Data"),
    PUBLIC_RECORDS("Public Records"),
    BACKGROUND_CHECK("Background Check"),
    SOCIAL_MEDIA("Social Media Aggregator"),
    DATA_AGGREGATOR("Data Aggregator"),
    LOCATION_DATA("Location Data"),
    FINANCIAL("Financial Data")
}

enum class OptOutMethod(val label: String) {
    WEB_FORM("Online"),
    EMAIL("Email request"),
}

data class DataBroker(
    val id: String,
    val name: String,
    val website: String,
    val category: BrokerCategory,
    /** The broker's own privacy or removal page. */
    val optOutUrl: String,
    val description: String,
    val instructions: List<String>,     // step-by-step for manual removal
    /** Where the company itself takes requests by email. Blank when it names none: then Vigil offers no email at all. */
    val removalEmail: String = "",
    /** Where the page and address above come from, and when that was last checked. Shown to the person. */
    val source: String,
) {
    val optOutMethod: OptOutMethod get() = if (removalEmail.isNotBlank()) OptOutMethod.EMAIL else OptOutMethod.WEB_FORM
}

// ── Data broker removal engine ──────────────────────────────────────────────

object DataBrokerRemoval {

    val ALL_BROKERS: List<DataBroker> by lazy { buildBrokerDatabase() }

    val BROKERS_BY_CATEGORY: Map<BrokerCategory, List<DataBroker>> by lazy {
        ALL_BROKERS.groupBy { it.category }
    }

    // ── Progress stats ──────────────────────────────────────────────────

    data class RemovalStats(
        val total: Int,
        val notStarted: Int,
        val requested: Int,
        val pending: Int,
        val confirmed: Int,
        val failed: Int,
        val reappeared: Int,
        val percentComplete: Int
    )

    fun getStats(): RemovalStats {
        val removals = IdentityStore.brokerRemovals.value
        val total = ALL_BROKERS.size
        var notStarted = 0; var requested = 0; var pending = 0
        var confirmed = 0; var failed = 0; var reappeared = 0

        ALL_BROKERS.forEach { broker ->
            when (removals[broker.id]?.status) {
                BrokerRemovalStatus.REQUESTED -> requested++
                BrokerRemovalStatus.PENDING -> pending++
                BrokerRemovalStatus.CONFIRMED -> confirmed++
                BrokerRemovalStatus.FAILED -> failed++
                BrokerRemovalStatus.REAPPEARED -> reappeared++
                else -> notStarted++
            }
        }

        val percentComplete = if (total > 0) (confirmed * 100) / total else 0
        return RemovalStats(total, notStarted, requested, pending, confirmed, failed, reappeared, percentComplete)
    }

    // ── Request removal ─────────────────────────────────────────────────

    /**
     * Builds the Intent that starts the opt-out for [broker]: opens the broker's opt-out page, or composes the
     * removal email. Vigil CANNOT submit opt-outs for you (brokers require their own CAPTCHAs / email
     * confirmation), so this only hands you the right page or a ready-made email. Nothing is marked as done here:
     * after you submit, record it with [IdentityStore.updateBrokerStatus] (REQUESTED, then CONFIRMED once you have
     * verified the listing is gone). An email is only ever addressed to [DataBroker.removalEmail]: a guessed address could
     * hand the person's name and email to a stranger.
     */
    fun requestRemoval(broker: DataBroker, userEmail: String, userName: String): Intent {
        return when (broker.optOutMethod) {
            OptOutMethod.WEB_FORM -> {
                Intent(Intent.ACTION_VIEW, Uri.parse(broker.optOutUrl))
            }
            OptOutMethod.EMAIL -> {
                val body = generateOptOutEmail(broker, userEmail, userName)
                Intent(Intent.ACTION_SENDTO).apply {
                    data = Uri.parse("mailto:")
                    putExtra(Intent.EXTRA_EMAIL, arrayOf(broker.removalEmail))
                    putExtra(Intent.EXTRA_SUBJECT, "Data Removal / Opt-Out Request – $userName")
                    putExtra(Intent.EXTRA_TEXT, body)
                }
            }
        }
    }

    /** Brokers that have not been started (or failed / re-listed) — a to-do list. No state is changed. */
    fun pendingBrokers(): List<DataBroker> {
        val removals = IdentityStore.brokerRemovals.value
        return ALL_BROKERS.filter { broker ->
            val status = removals[broker.id]?.status
            status == null || status == BrokerRemovalStatus.NOT_STARTED || status == BrokerRemovalStatus.FAILED || status == BrokerRemovalStatus.REAPPEARED
        }
    }

    // ── Email generation ────────────────────────────────────────────────

    fun generateOptOutEmail(broker: DataBroker, userEmail: String, userName: String): String {
        return """
Dear ${broker.name} Privacy Team,

I am writing to request the immediate removal of all personal information associated with my identity from your database and website, as well as any associated services or partners.

Full Name: $userName
Email: $userEmail

Please stop selling or sharing my personal data, suppress future publication where possible and forward this request to any providers who maintain my listing.

Please confirm what you removed and tell me which information, if any, you must retain. If verification is needed, please provide a secure method through your official website.

Sincerely,
$userName
        """.trimIndent()
    }

    // ── Schedule broker re-check ────────────────────────────────────────

    fun due(record: BrokerRemovalRecord?, now: Long): Boolean {
        if (record == null) return false
        val (since, days) = when (record.status) {
            BrokerRemovalStatus.REQUESTED -> record.requestedAt to 30L
            BrokerRemovalStatus.CONFIRMED -> record.confirmedAt to 90L
            BrokerRemovalStatus.FAILED, BrokerRemovalStatus.REAPPEARED, BrokerRemovalStatus.PENDING -> return true
            else -> return false
        }
        return since > 0 && now >= since && now - since >= TimeUnit.DAYS.toMillis(days)
    }

    /** No broker, URL or profile data goes into Android's work queue. */
    internal fun scheduleFollowUp(ctx: Context, dueAt: Long) {
        val work = OneTimeWorkRequestBuilder<BrokerRecheckWorker>()
            .setInputData(workDataOf("dueAt" to dueAt))
            .setInitialDelay((dueAt - System.currentTimeMillis()).coerceAtLeast(0L), TimeUnit.MILLISECONDS)
            .build()
        WorkManager.getInstance(ctx).enqueueUniqueWork("vigil_removal_$dueAt", ExistingWorkPolicy.KEEP, work)
    }

    fun scheduleMonthlyRecheck(ctx: Context) {
        val work = PeriodicWorkRequestBuilder<BrokerRecheckWorker>(30, TimeUnit.DAYS)
            .setInitialDelay(30, TimeUnit.DAYS)
            .build()
        WorkManager.getInstance(ctx).enqueueUniquePeriodicWork(
            "vigil_broker_recheck", ExistingPeriodicWorkPolicy.KEEP, work
        )
    }

    // ── Broker database ─────────────────────────────────────────────────

    private const val REGISTRY = "California's data broker registry, checked December 20, 2026"
    private const val OWN_PAGE = "The company's own page, checked December 23, 2026"

    /** California residents can reach every registered broker with one free request. */
    const val CALIFORNIA_DROP = "https://privacy.ca.gov/drop/"

    /**
     * Every page and address here is the one the company gave the California Privacy Protection Agency for its public data
     * broker registry (https://cppa.ca.gov/data_broker_registry/registry.csv), or was read on the company's own page.
     * An entry that can't be confirmed that way is left out: a wrong page or address would send personal data to a stranger.
     * Status records of entries that older versions listed stay stored, they are just not shown.
     */
    private fun buildBrokerDatabase(): List<DataBroker> {
        val brokers = mutableListOf<DataBroker>()

        fun web(id: String, name: String, website: String, category: BrokerCategory, url: String, desc: String,
                source: String = REGISTRY, steps: List<String>? = null) {
            brokers += DataBroker(id, name, website, category, url, desc, steps ?: listOf(
                "Open the page below. It is the privacy page this company gave the State of California",
                "Look for Opt out, Remove my info, Delete, or Do not sell or share",
                "Give only what the form needs to find your record",
                "If you get a confirmation email, open its link"), source = source)
        }
        fun mail(id: String, name: String, website: String, category: BrokerCategory, email: String, url: String, desc: String, source: String = REGISTRY) {
            brokers += DataBroker(id, name, website, category, url, desc, listOf(
                "Compose the email below. It goes to $email",
                "Read it before you send it, and add only what helps them find your record, such as a listing's web address",
                "Send it from the email address you want removed"), removalEmail = email, source = source)
        }

        // ── People search ──
        web("spokeo", "Spokeo", "spokeo.com", BrokerCategory.PEOPLE_SEARCH, "https://www.spokeo.com/optout",
            "People search. The same company runs ThatsThem, AnyWho and PeopleWin", OWN_PAGE,
            listOf("Find your listing on spokeo.com and copy its web address", "Open the page below and enter that address and your email",
                "Open the link in the confirmation email", "Repeat for each listing: you may have more than one"))
        web("thatsthem", "ThatsThem", "thatsthem.com", BrokerCategory.PEOPLE_SEARCH, "https://www.spokeo.com/privacy/control/all-categories", "People search, run by Spokeo")
        web("anywho", "AnyWho", "anywho.com", BrokerCategory.PEOPLE_SEARCH, "https://www.spokeo.com/privacy/control/all-categories", "People search, run by Spokeo")
        web("whitepages", "Whitepages", "whitepages.com", BrokerCategory.PEOPLE_SEARCH, "https://www.whitepages.com/privacy/consumer-rights", "One of the largest people-search directories")
        web("beenverified", "BeenVerified", "beenverified.com", BrokerCategory.PEOPLE_SEARCH, "https://www.beenverified.com/svc/optout/search/comprehensive_optouts",
            "People search and background checks. The same company runs PeopleLooker, NeighborWho, Ownerly, NumberGuru and Bumper")
        web("neighborwho", "NeighborWho", "neighborwho.com", BrokerCategory.PEOPLE_SEARCH, "https://www.beenverified.com/svc/optout/search/comprehensive_optouts", "Address search, run by BeenVerified")
        web("intelius", "Intelius", "intelius.com", BrokerCategory.PEOPLE_SEARCH, "https://www.intelius.com/privacy-center",
            "People search. The same company runs US Search, ZabaSearch, Addresses.com and PeopleFinder")
        web("ussearch", "US Search", "ussearch.com", BrokerCategory.PEOPLE_SEARCH, "https://www.intelius.com/privacy-center", "People search, run by Intelius")
        web("zabasearch", "ZabaSearch", "zabasearch.com", BrokerCategory.PEOPLE_SEARCH, "https://www.intelius.com/privacy-center", "People search, run by Intelius")
        web("addresses", "Addresses.com", "addresses.com", BrokerCategory.PEOPLE_SEARCH, "https://www.intelius.com/privacy-center", "Address search, run by Intelius")
        web("peoplefinder", "PeopleFinder", "peoplefinder.com", BrokerCategory.PEOPLE_SEARCH, "https://www.intelius.com/privacy-center", "People search, run by Intelius")
        web("truepeoplesearch", "TruePeopleSearch", "truepeoplesearch.com", BrokerCategory.PEOPLE_SEARCH, "https://www.truepeoplesearch.com/privacy", "Free people search")
        web("familytreenow", "FamilyTreeNow", "familytreenow.com", BrokerCategory.PEOPLE_SEARCH, "https://www.familytreenow.com/privacy", "Family history and people search")
        web("fastpeoplesearch", "FastPeopleSearch", "fastpeoplesearch.com", BrokerCategory.PEOPLE_SEARCH, "https://www.fastpeoplesearch.com/privacy",
            "Free people search. The same company runs USPhoneBook, SearchPeopleFree and two background check sites")
        web("radaris", "Radaris", "radaris.com", BrokerCategory.PEOPLE_SEARCH, "https://radaris.com/control-privacy", "People search with detailed profiles",
            OWN_PAGE, listOf("Open the page below and search for your record", "Select it and enter your email", "Open the link in the confirmation email. No account or fee is needed"))
        web("nuwber", "Nuwber", "nuwber.com", BrokerCategory.PEOPLE_SEARCH, "https://nuwber.com/policy", "People search")
        web("clustrmaps", "ClustrMaps", "clustrmaps.com", BrokerCategory.PEOPLE_SEARCH, "https://clustrmaps.com/bl/opt-out", "Shows who lives at an address",
            OWN_PAGE, listOf("Find the page that shows your information and copy its web address", "Open the page below and enter that address"))
        mail("mylife", "MyLife", "mylife.com", BrokerCategory.PEOPLE_SEARCH, "membersupport@mylife.com", "https://www.mylife.com", "People search and reputation profiles")
        mail("pipl", "Pipl", "pipl.com", BrokerCategory.PEOPLE_SEARCH, "privacy@pipl.com", "https://pipl.com", "Identity data sold to companies")

        // ── Background checks ──
        web("truthfinder", "TruthFinder", "truthfinder.com", BrokerCategory.BACKGROUND_CHECK, "https://www.truthfinder.com/privacy-center/", "Background checks and people search")
        web("instantcheckmate", "Instant Checkmate", "instantcheckmate.com", BrokerCategory.BACKGROUND_CHECK, "https://www.instantcheckmate.com/privacy-center", "Background checks and public records")
        web("checkpeople", "CheckPeople", "checkpeople.com", BrokerCategory.BACKGROUND_CHECK, "https://checkpeople.com/privacy-rights", "People search and public records")

        // ── Marketing and company data ──
        web("acxiom", "Acxiom", "acxiom.com", BrokerCategory.MARKETING, "https://www.acxiom.com/privacy", "Marketing data on households")
        web("liveramp", "LiveRamp", "liveramp.com", BrokerCategory.MARKETING, "https://www.liveramp.com", "Links online activity to people for advertisers")
        web("epsilon", "Epsilon", "epsilon.com", BrokerCategory.MARKETING, "https://legal.epsilon.com/dsr/", "Marketing data")
        web("experian-marketing", "Experian Marketing", "experian.com", BrokerCategory.MARKETING, "https://consumerprivacy.experian.com", "Marketing data, separate from your Experian credit report")
        web("transunion-marketing", "TransUnion", "transunion.com", BrokerCategory.MARKETING, "https://www.transunion.com/privacy", "Marketing and people data, separate from your credit report")
        web("equifax-marketing", "Equifax", "equifax.com", BrokerCategory.MARKETING, "https://www.equifax.com/personal/my-privacy/", "Marketing and people data, separate from your credit report")
        web("fullcontact", "FullContact", "fullcontact.com", BrokerCategory.MARKETING, "https://platform.fullcontact.com/your-privacy-choices", "Links email addresses, phones and social profiles")
        web("clearbit", "Clearbit (HubSpot)", "clearbit.com", BrokerCategory.MARKETING, "https://legal.hubspot.com/privacy-policy", "Business contact data")
        web("zoominfo", "ZoomInfo", "zoominfo.com", BrokerCategory.MARKETING, "https://www.zoominfo.com/trust-center/your-privacy", "Business contact data")
        web("lusha", "Lusha", "lusha.com", BrokerCategory.MARKETING, "https://www.lusha.com/legal/privacy-notice/", "Business contact data")
        web("tower-data", "AtData (formerly TowerData)", "atdata.com", BrokerCategory.MARKETING, "https://www.atdata.com", "Data tied to email addresses")
        mail("exactdata", "Exact Data", "exactdata.com", BrokerCategory.MARKETING, "privacy@exactdata.com", "https://www.exactdata.com", "Email and mailing lists")

        // ── Large collections and location ──
        web("lexisnexis", "LexisNexis Risk Solutions", "risk.lexisnexis.com", BrokerCategory.DATA_AGGREGATOR, "https://consumer.risk.lexisnexis.com/request", "Public records and identity data",
            steps = listOf("Open the page below and choose the opt-out request", "It asks for your name, address and date of birth to find your record",
                "An opt-out does not need your Social Security or driver's license number. Leave those out"))
        mail("peopledatalabs", "People Data Labs", "peopledatalabs.com", BrokerCategory.DATA_AGGREGATOR, "privacy@peopledatalabs.com", "https://privacy.peopledatalabs.com/policies?name=privacy-policy", "Data on people, sold in bulk")
        web("foursquare", "Foursquare", "foursquare.com", BrokerCategory.LOCATION_DATA, "https://foursquare.com/legal/privacy-center/", "Location data", OWN_PAGE)
        mail("safegraph", "SafeGraph", "safegraph.com", BrokerCategory.LOCATION_DATA, "privacy@safegraph.com", "https://www.safegraph.com/privacy-policy", "Data on places and visits", OWN_PAGE)

        // ── Credit ──
        web("innovis", "Innovis", "innovis.com", BrokerCategory.FINANCIAL, "https://www.innovis.com/personal/securityFreeze", "The fourth credit bureau", OWN_PAGE,
            listOf("This is a credit freeze, not a removal: it stops others from opening credit in your name", "Open the page below and ask for a security freeze", "Innovis checks who you are and sends a PIN by mail. Keep it"))

        return brokers
    }
}

// ── WorkManager Worker for monthly broker re-check ──────────────────────────

class BrokerRecheckWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    /** Local reminders never change a status that the person recorded. */
    override suspend fun doWork(): Result {
        return try {
            val now = System.currentTimeMillis()
            val dueAt = inputData.getLong("dueAt", 0)
            val listings = ListingEvidence.read(ListingEvidence.file(applicationContext))
            if (dueAt != 0L) {
                // Ignore jobs for deleted or resolved listings and superseded follow-ups.
                if (listings.none { it.followUpAt == dueAt }) return Result.success()
                if (now < dueAt) return Result.retry()
                Notifier.alert(applicationContext, "Removal follow-up", "Check for a reply and review your listing.",
                    VigilApp.CH_IDENTITY, route = "broker_tracker")
                return Result.success()
            }
            val removals = IdentityStore.brokerRemovals.value
            val due = DataBrokerRemoval.ALL_BROKERS.count { DataBrokerRemoval.due(removals[it.id],now) } +
                listings.count { it.reviewDue(now) && (it.followUpAt ?: 0L) <= now - Listing.DAY }
            IdentityStore.updateLastBrokerScan()
            if (due > 0) {
                runCatching {
                    Notifier.alert(
                        VigilApp.instance, "Data broker re-check due",
                        "$due requests or listings need a manual check. Review your removal list.",
                        VigilApp.CH_IDENTITY, route = "broker_tracker"
                    )
                }
                EventLog.add(EventKind.IDENTITY, Severity.INFO, "Broker re-check reminder", "$due removal(s) due for manual verification")
            }
            Result.success()
        } catch (e: Exception) {
            EventLog.add(EventKind.IDENTITY, Severity.LOW, "Broker re-check failed", "Could not read local records")
            Result.retry()
        }
    }
}
