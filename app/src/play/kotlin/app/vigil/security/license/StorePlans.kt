package app.vigil.security.license

import android.app.Activity
import android.content.Intent
import android.net.Uri
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.tr
import app.vigil.security.ui.SectionCard
import com.android.billingclient.api.*
import kotlinx.coroutines.*
import org.json.JSONObject
import javax.net.ssl.HttpsURLConnection

/** One client for the process. No activity or purchase token is persisted here. */
internal object StorePlans : PurchasesUpdatedListener, BillingClientStateListener {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private const val URL = "https://shieldlark.holysteps.org/api/billing/play"
    private val products = mapOf("vigil_personal" to Tier.ESSENTIALS, "vigil_premium" to Tier.PREMIUM, "vigil_family" to Tier.FAMILY)
    private var client: BillingClient? = null
    private var connecting = false
    private var message by mutableStateOf("")
    private var owned by mutableStateOf(false)
    private var busy by mutableStateOf(false)
    private var offers by mutableStateOf(emptyList<ProductDetails>())
    private var last = 0L
    private val BillingResult.ok get() = responseCode == BillingClient.BillingResponseCode.OK

    fun resume(activity: Activity) {
        val now = android.os.SystemClock.elapsedRealtime()
        if (last != 0L && now - last < 60000 || connecting || busy) return
        last = now
        val ctx = activity.applicationContext
        val c = client ?: BillingClient.newBuilder(ctx).setListener(this)
            .enablePendingPurchases(PendingPurchasesParams.newBuilder().enableOneTimeProducts().build())
            .build().also { client = it }
        context = ctx
        if (c.isReady) refresh() else {
            connecting = true
            c.startConnection(this)
        }
    }
    private lateinit var context: android.content.Context
    override fun onBillingSetupFinished(result: BillingResult) {
        connecting = false
        if (result.ok) refresh() else message = "Google Play is unavailable. Try Restore purchases later."
    }
    override fun onBillingServiceDisconnected() {
        connecting = false
        offers = emptyList()
        message = "Reconnect to Google Play using Restore purchases."
    }

    private suspend fun request(token: String? = null) = withContext(Dispatchers.IO) {
        val c = java.net.URL(URL).openConnection() as HttpsURLConnection
        try {
            c.instanceFollowRedirects = false
            c.connectTimeout = 10000
            c.readTimeout = 30000
            if (token != null) {
                c.requestMethod = "POST"
                c.doOutput = true
                c.setRequestProperty("Content-Type","application/json")
                c.outputStream.use { it.write(JSONObject().put("token",token).toString().toByteArray()) }
            }
            check(c.responseCode == 200)
            JSONObject(c.inputStream.bufferedReader().use { it.readText() })
        } finally { c.disconnect() }
    }

    private fun refresh() {
        val c = client ?: return
        offers = emptyList()
        c.queryPurchasesAsync(QueryPurchasesParams.newBuilder().setProductType(BillingClient.ProductType.SUBS).build()) { result, purchases ->
            if (!result.ok) { message = "Could not check purchases. Try again."; return@queryPurchasesAsync }
            val mine = purchases.filter { p -> p.products.any { it in products } }
            owned = mine.isNotEmpty()
            if (owned) { verify(mine); return@queryPurchasesAsync }
            scope.launch {
                if (runCatching { request().optBoolean("enabled") }.getOrDefault(false)) {
                    val list = products.keys.map { QueryProductDetailsParams.Product.newBuilder()
                        .setProductId(it).setProductType(BillingClient.ProductType.SUBS).build() }
                    c.queryProductDetailsAsync(QueryProductDetailsParams.newBuilder().setProductList(list).build()) { r, details ->
                        offers = if (r.ok) details.productDetailsList else emptyList()
                        message = if (offers.isEmpty()) "No Google Play offers available." else ""
                    }
                } else message = "Google Play subscriptions are unavailable right now."
            }
        }
    }

    override fun onPurchasesUpdated(result: BillingResult, purchases: MutableList<Purchase>?) {
        busy = false
        when {
            result.ok && !purchases.isNullOrEmpty() -> { owned = true; verify(purchases) }
            result.responseCode == BillingClient.BillingResponseCode.USER_CANCELED -> message = "Purchase cancelled."
            else -> refresh()
        }
    }

    private fun verify(items: List<Purchase>) {
        if (busy) return
        val p = items.firstOrNull { it.purchaseState == Purchase.PurchaseState.PURCHASED && it.products.singleOrNull() in products }
        if (p == null) { message = "Payment pending. Access starts after confirmation."; return }
        val current = Licensing.current.value
        if (current != null && !current.expired && current.name !in setOf("Google Play","ShieldLark trial")) {
            message = "Another license is active. Review it before restoring Google Play."
            return
        }
        busy = true
        scope.launch {
            try {
                check(EnterpriseClient.baseUrl() == app.vigil.security.BuildConfig.ENTERPRISE_URL)
                val key = request(p.purchaseToken).getString("key")
                val grant = checkNotNull(Licensing.parse(key))
                check(grant.tier == products[p.products.single()] && grant.until != null && grant.name == "Google Play")
                EnterpriseClient.activateLicense(context,key).getOrThrow()
                if (!p.isAcknowledged) {
                    client!!.acknowledgePurchase(AcknowledgePurchaseParams.newBuilder().setPurchaseToken(p.purchaseToken).build()) {
                        message = if (it.ok) "Subscription active." else "Confirmation incomplete. Tap Restore purchases."
                    }
                } else message = "Subscription restored."
            } catch (_: Exception) {
                message = "Could not verify this purchase. Try Restore purchases before buying again."
            } finally { busy = false }
        }
    }

    private tailrec fun activity(ctx: android.content.Context): Activity? = when (ctx) {
        is Activity -> ctx
        is android.content.ContextWrapper -> activity(ctx.baseContext)
        else -> null
    }

    @Composable fun Panel(selected: Tier? = null) {
        val activity = activity(LocalContext.current) ?: return
        val license by Licensing.current.collectAsState()
        SectionCard("Google Play subscriptions") {
            if (message.isNotBlank()) Text(message)
            if (selected != null && !owned && (license == null || license?.expired == true || license?.name == "ShieldLark trial") &&
                EnterpriseClient.baseUrl() == app.vigil.security.BuildConfig.ENTERPRISE_URL && offers.isNotEmpty()) {
                var hasPrice = false
                for (item in offers.filter { products[it.productId] == selected }) {
                    val tier = products[item.productId] ?: continue
                    for (offer in item.subscriptionOfferDetails.orEmpty()) {
                        if (offer.offerId != null) continue
                        val price = offer.pricingPhases.pricingPhaseList.singleOrNull() ?: continue
                        val period = when (offer.basePlanId to price.billingPeriod) {
                            "monthly" to "P1M" -> tr("per month")
                            "yearly" to "P1Y" -> tr("per year")
                            else -> continue
                        }
                        if (price.recurrenceMode != ProductDetails.RecurrenceMode.INFINITE_RECURRING) continue
                        if (!hasPrice) Text("Renews automatically until cancelled in Google Play.")
                        hasPrice = true
                        OutlinedButton(enabled = !busy, onClick = {
                            val product = BillingFlowParams.ProductDetailsParams.newBuilder().setProductDetails(item)
                                .setOfferToken(offer.offerToken).build()
                            val params = BillingFlowParams.newBuilder().setProductDetailsParamsList(listOf(product)).build()
                            busy = true
                            if (client?.launchBillingFlow(activity,params)?.ok != true) {
                                busy = false
                                message = "Checkout unavailable. Refresh your offers."
                            }
                        }) { Text("${tr(tier.label)} · ${price.formattedPrice} $period") }
                    }
                }
                if (!hasPrice) Text("This plan is currently unavailable on Google Play.")
            }
            TextButton(enabled = !busy, onClick = { last = 0L; resume(activity) }) { Text("Restore purchases") }
            TextButton(onClick = { runCatching { activity.startActivity(Intent(Intent.ACTION_VIEW,
                Uri.parse("https://play.google.com/store/account/subscriptions"))) } }) { Text("Manage subscriptions") }
        }
    }
}
