@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.browser

import app.vigil.security.i18n.raw
import android.graphics.Bitmap
import android.webkit.CookieManager
import android.webkit.RenderProcessGoneDetail
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.ArrowForward
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.ml.UrlRedirects
import app.vigil.security.ui.screens.UrlVerdictView
import app.vigil.security.ui.roomyLines
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

/**
 * Secure browser (task #15). Not a general-purpose browser — a hardened one for the one moment
 * that matters most (a link from an SMS/email/chat Vigil just flagged, or any URL you want to
 * check before visiting). Every navigation re-runs the same local UrlAnalyzer used everywhere else
 * in the app; FLAG_SECURE (no screenshots/recording) is already applied app-wide in MainActivity.
 */
@Composable
fun SecureBrowserScreen() {
    val ctx = LocalContext.current
    var urlBar by remember { mutableStateOf("") }
    var pendingWarning by remember { mutableStateOf<String?>(null) }
    var currentUrl by remember { mutableStateOf<String?>(null) }
    var pageTitle by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(false) }
    var webViewRef by remember { mutableStateOf<WebView?>(null) }
    var canGoBack by remember { mutableStateOf(false) }

    var errorMsg by remember { mutableStateOf<String?>(null) }
    /** Set when the page's own process ended. The dead view is taken down; a new one is made only when the person asks. */
    var pageGone by remember { mutableStateOf<String?>(null) }
    var pageEverGone by remember { mutableStateOf(false) }

    /** A parent's bedtime, limits and web filter hold here too. Set when they closed the page. */
    var closedByParent by remember { mutableStateOf<String?>(null) }
    fun stop(why: String) { closedByParent = why; pendingWarning = null; currentUrl = null; canGoBack = false }
    LaunchedEffect(Unit) {
        // The website lists are read once, off the screen's thread. After that only the time has to be watched.
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { runCatching { BrowserRules.check("https://example.com/") } }
        while (true) {
            val why = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { runCatching { app.vigil.security.parental.ScreenTimeManager.ownBrowserBlocked() }.getOrNull() }
            if (why != null) stop(why)
            kotlinx.coroutines.delay(10_000)
        }
    }

    fun navigate(raw: String) {
        val input = raw.trim()
        if (input.isEmpty()) return
        errorMsg = null; closedByParent = null
        when (val s = BrowserRules.check(UrlRedirects.openable(input))) {
            is BrowserStep.Stop -> { stop(s.why); return }
            is BrowserStep.Instead -> { navigate(s.url); return }
            BrowserStep.Open -> Unit
        }
        val v = try { UrlAnalyzer.analyze(ctx, input) } catch (e: Throwable) { errorMsg = "Could not check this address: ${e.message}"; return }
        runCatching { val e = EventLog.add(EventKind.LINK, v.severity, "Secure browser: ${v.displayHost}", v.reasons.joinToString("\n"), v.host, v.score, v.reasons); app.vigil.security.proof.ProofStore.keep(ctx, e) { app.vigil.security.proof.Proofs.site(v) } }
        // Always the address as it was given, never one found inside it: that is what was checked and what the person asked for.
        val target = UrlRedirects.openable(v.url)
        if (v.severity >= Severity.HIGH) { pendingWarning = target; return }
        pageGone = null
        urlBar = target
        currentUrl = target
        webViewRef?.let { it.tag = target; it.loadUrl(target) }   // same address typed again must still reload
    }

    // System back steps through the page history before leaving the screen
    androidx.activity.compose.BackHandler(enabled = canGoBack) { webViewRef?.goBack() }

    Column(Modifier.fillMaxSize()) {
        Text("Secure Browser", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold, modifier = Modifier.padding(16.dp, 16.dp, 16.dp, 4.dp).asHeading())
        Row(Modifier.padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
            IconButton({ webViewRef?.goBack() }, enabled = canGoBack) { Icon(Icons.Filled.ArrowBack, "Back") }
            IconButton({ if (pageGone != null) pageGone = null else webViewRef?.reload() }, enabled = currentUrl != null) { Icon(Icons.Filled.Refresh, "Reload") }
            OutlinedTextField(urlBar, { urlBar = it }, Modifier.weight(1f), singleLine = true, placeholder = { Text("https://…") },
                leadingIcon = { Icon(Icons.Filled.Lock, null, tint = if (currentUrl?.startsWith("https") == true) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error) },
                keyboardActions = androidx.compose.foundation.text.KeyboardActions(onDone = { navigate(urlBar) }))
            IconButton({ navigate(urlBar) }) { Icon(Icons.Filled.ArrowForward, "Go") }
        }
        if (loading) LinearProgressIndicator(Modifier.fillMaxWidth())
        errorMsg?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp).announced()) }

        closedByParent?.let { Text(it, Modifier.padding(16.dp).announced(), style = MaterialTheme.typography.bodyMedium) }

        pendingWarning?.let { u ->
            Card(Modifier.padding(16.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
                Column(Modifier.padding(12.dp)) {
                    val warnVerdict = remember(u) { runCatching { UrlAnalyzer.analyze(ctx, u) }.getOrNull() }
                    if (warnVerdict != null) app.vigil.security.ui.screens.ProofView(remember(warnVerdict) { app.vigil.security.proof.Proofs.site(warnVerdict) }) else Text("This address could not be checked and is blocked: $u")
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.padding(top = 8.dp)) {
                        Button({ pageGone = null; currentUrl = u; urlBar = u; pendingWarning = null; webViewRef?.let { it.tag = u; it.loadUrl(u) } }, colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)) { Text("Continue anyway") }
                        OutlinedButton({ pendingWarning = null }) { Text("Cancel") }
                    }
                }
            }
        }

        if (currentUrl == null && pendingWarning == null) {
            Column(Modifier.fillMaxSize().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
                Icon(Icons.Filled.Lock, null, tint = MaterialTheme.colorScheme.primary)
                Text("Every page is checked by ShieldLark's local link analyzer before and during browsing. Cookies are cleared when you leave this screen.", style = MaterialTheme.typography.bodySmall, textAlign = androidx.compose.ui.text.style.TextAlign.Center)
            }
        } else if (currentUrl != null && pageGone != null) {
            Column(Modifier.fillMaxSize().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically)) {
                Text(pageGone.orEmpty(), style = MaterialTheme.typography.bodyMedium, textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                Button({ pageGone = null }) { Text("Load it again") }
                OutlinedButton({ pageGone = null; currentUrl = null; urlBar = "" }) { Text("Close page") }
            }
        } else if (currentUrl != null) {
            Text(raw(pageTitle.ifBlank { currentUrl ?: "" }), style = MaterialTheme.typography.labelSmall, maxLines = roomyLines(1), modifier = Modifier.padding(horizontal = 16.dp))
            AndroidView(
                modifier = Modifier.fillMaxSize(),
                factory = { c ->
                    WebView(c).apply {
                        webViewRef = this
                        CookieManager.getInstance().setAcceptThirdPartyCookies(this, false)
                        settings.apply {
                            javaScriptEnabled = true
                            domStorageEnabled = true
                            saveFormData = false
                            allowFileAccess = false
                            allowContentAccess = false
                            javaScriptCanOpenWindowsAutomatically = false
                            setSupportMultipleWindows(false)
                            setGeolocationEnabled(false)
                            mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW
                            safeBrowsingEnabled = true
                        }
                        webViewClient = object : WebViewClient() {
                            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                                val target = request.url.toString()
                                // Only web pages: never hand intent:, file:, javascript:, market: ... to the system
                                val scheme = request.url.scheme?.lowercase()
                                if (scheme != "http" && scheme != "https") return true
                                when (val s = BrowserRules.check(target)) {
                                    is BrowserStep.Stop -> { if (request.isForMainFrame) stop(s.why); return true }
                                    is BrowserStep.Instead -> { if (request.isForMainFrame) { view.loadUrl(s.url); return true } }
                                    BrowserStep.Open -> Unit
                                }
                                val v = try { UrlAnalyzer.analyze(ctx, target) } catch (_: Throwable) { pendingWarning = target; return true }
                                if (v.severity >= Severity.HIGH) { pendingWarning = target; return true }
                                return false // allow: analyzer already ran and it's clean
                            }
                            override fun onPageStarted(view: WebView, url: String?, favicon: Bitmap?) { loading = true; canGoBack = view.canGoBack(); url?.let { urlBar = it } }
                            override fun onPageCommitVisible(view: WebView, url: String?) {
                                if (url != null && view.url == url && view.isShown)
                                    app.vigil.security.ai.MessageReview.pageVisible(url, EventLog.events.value, System.currentTimeMillis())
                            }
                            override fun onPageFinished(view: WebView, url: String?) { loading = false; pageTitle = view.title ?: ""; canGoBack = view.canGoBack() }
                            override fun onReceivedError(view: WebView, request: WebResourceRequest, error: android.webkit.WebResourceError) {
                                if (request.isForMainFrame) { loading = false; errorMsg = "Could not load the page: ${error.description}" }
                            }
                            // Without this, a page that crashes its renderer (or Android ending it to free memory) closes all of Vigil.
                            // The view cannot be used again: showing the message below takes it off the screen and onRelease destroys it.
                            // The page is not reloaded by itself, because the same page could crash again and again.
                            override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
                                if (webViewRef !== view) return true   // already replaced or being taken down
                                webViewRef = null
                                loading = false; canGoBack = false; pageTitle = ""; pageEverGone = true
                                pageGone = if (detail.didCrash()) "This page crashed. ShieldLark is still running and still protecting you. If it happens again, leave this page alone."
                                    else "Android closed this page to free memory. You can load it again."
                                return true
                            }
                        }
                        tag = currentUrl
                        currentUrl?.let { loadUrl(it) }
                    }
                },
                // Load only when the requested address actually changed (comparing to wv.url would loop after redirects)
                update = { wv -> val want = currentUrl; if (want != null && wv.tag != want) { wv.tag = want; errorMsg = null; wv.loadUrl(want) } },
                onRelease = { wv -> runCatching { wv.stopLoading(); wv.destroy() }; if (webViewRef === wv) webViewRef = null },
            )
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            runCatching {
                CookieManager.getInstance().removeAllCookies(null)
                webViewRef?.apply { clearHistory(); clearCache(true) }
                // After a crash there may be no view left to clear the shared page cache with, so a blank one does it.
                if (webViewRef == null && pageEverGone) WebView(ctx).apply { clearCache(true); destroy() }
                android.webkit.WebStorage.getInstance().deleteAllData()
            }
        }
    }
}
