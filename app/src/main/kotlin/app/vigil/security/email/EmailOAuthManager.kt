package app.vigil.security.email

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.util.Base64
import android.util.Log
import app.vigil.security.BuildConfig
import app.vigil.security.core.KeystoreCrypto
import app.vigil.security.core.SecureHttp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Manages OAuth2 PKCE flows for Google (Gmail) and Microsoft (Outlook/Graph).
 *
 * Gmail connects through Google Play services (see GoogleMailAuth): Android's own account sheet grants read-only
 * access and no browser redirect or local listening socket is involved.
 *
 * Microsoft uses a browser PKCE flow with the custom-scheme redirect app.vigil.security:/oauth2callback.
 *
 * Tokens are stored encrypted via KeystoreCrypto in a dedicated file.
 */
object EmailOAuthManager {

    private const val TAG = "EmailOAuth"
    private const val KEY_ALIAS = "email_oauth_tokens"
    private const val TOKEN_FILE = "email_oauth.enc"

    // --- Google OAuth2 ---
    private const val GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
    private const val GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
    private const val GOOGLE_SCOPE = "https://www.googleapis.com/auth/gmail.readonly openid email"

    // --- Microsoft/Azure OAuth2 ---
    private const val MS_AUTH_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
    private const val MS_TOKEN_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
    private const val MS_SCOPE = "https://graph.microsoft.com/Mail.Read openid email offline_access"

    // Microsoft uses custom scheme redirect
    private const val MS_REDIRECT_URI = "app.vigil.security:/oauth2callback"

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    enum class Provider { GOOGLE, MICROSOFT }

    @Serializable
    data class OAuthTokens(
        val provider: Provider,
        val accessToken: String,
        val refreshToken: String = "",
        val expiresAtMs: Long = 0L,
        val email: String = "",
        /** Distinguishes two explicit connections even if a provider reuses a credential. */
        val grant: String = "",
    )

    @Serializable
    data class TokenStore(
        val accounts: List<OAuthTokens> = emptyList(),
    )

    // In-flight PKCE state
    private var pendingVerifier: String? = null
    private var pendingState: String? = null

    private var pendingSince = 0L

    // ---------- Token persistence (encrypted) ----------

    private fun loadStore(ctx: Context): TokenStore {
        val file = java.io.File(ctx.filesDir, TOKEN_FILE)
        if (!file.exists()) return TokenStore()
        return runCatching { read(file) }.getOrElse { Log.w(TAG, "Token store could not be read now"); TokenStore() }
    }

    private fun read(file: java.io.File) = json.decodeFromString<TokenStore>(String(KeystoreCrypto.open(KEY_ALIAS, file.readBytes())))

    /** Never overwrite an unreadable store or install the result of a stale refresh. */
    @Synchronized
    private fun change(ctx: Context, by: (List<OAuthTokens>) -> List<OAuthTokens>?): Boolean {
        val file = java.io.File(ctx.filesDir, TOKEN_FILE)
        val now = if (file.exists()) read(file) else TokenStore()
        val next = by(now.accounts) ?: return false
        val blob = KeystoreCrypto.seal(KEY_ALIAS, json.encodeToString(TokenStore(next)).toByteArray())
        val part = java.io.File(ctx.filesDir, "$TOKEN_FILE.part")
        part.writeBytes(blob)
        check(part.renameTo(file)) { "Could not save mailbox connection" }
        return true
    }

    internal fun refreshed(all: List<OAuthTokens>, expected: OAuthTokens, updated: OAuthTokens): List<OAuthTokens>? {
        if (updated.provider != expected.provider || updated.grant != expected.grant ||
            (expected.email.isNotBlank() && !expected.email.equals(updated.email, true)) || expected !in all) return null
        return all.map { if (it == expected) updated else it }
    }

    @Synchronized private fun install(ctx: Context, tokens: OAuthTokens, old: OAuthTokens? = null): Boolean {
        if (!change(ctx) { all ->
                if (old == null) others(TokenStore(all), tokens.provider, tokens.email) + tokens
                else refreshed(all, old, tokens)
            }) return false
        if (old == null) {
            MailHealth.clear(ctx, EmailFetcher.cursorKey(tokens.provider.name.lowercase(), tokens.email))
            app.vigil.security.core.NewMessages.connected(tokens.email)
        }
        MailSignIn.worked(ctx, tokens.email)
        return true
    }

    @Synchronized internal fun begin(ctx: Context, account: OAuthTokens): MailHealth.Attempt? {
        if (getAccount(ctx, account.provider, account.email)?.grant != account.grant) return null
        return MailHealth.begin(ctx, EmailFetcher.cursorKey(account.provider.name.lowercase(), account.email))
    }

    @Synchronized private fun refused(ctx: Context, old: OAuthTokens) {
        if (old == getAccount(ctx, old.provider, old.email)) MailSignIn.failed(ctx, old.email)
    }

    /** The worker distinguishes a locked keystore from a disconnected mailbox. */
    internal fun screeningAccounts(ctx: Context): List<OAuthTokens> {
        val file = java.io.File(ctx.filesDir, TOKEN_FILE)
        return if (file.exists()) read(file).accounts else emptyList()
    }

    /** Every signed-in mailbox. A person can have several from the same provider. */
    fun accounts(ctx: Context): List<OAuthTokens> = loadStore(ctx).accounts
    fun accounts(ctx: Context, provider: Provider): List<OAuthTokens> = accounts(ctx).filter { it.provider == provider }

    /** The first account of [provider], or the one with this [email]. */
    fun getAccount(ctx: Context, provider: Provider, email: String? = null): OAuthTokens? =
        accounts(ctx, provider).firstOrNull { email == null || it.email.equals(email, true) }

    fun isConnected(ctx: Context, provider: Provider): Boolean = getAccount(ctx, provider) != null

    fun connectedEmail(ctx: Context, provider: Provider): String =
        getAccount(ctx, provider)?.email ?: ""

    @Synchronized fun disconnect(ctx: Context, provider: Provider, email: String): Boolean = runCatching {
        change(ctx) { all -> all.filterNot { it.provider == provider && it.email.equals(email, true) } }
        MailHealth.clear(ctx, EmailFetcher.cursorKey(provider.name.lowercase(), email))
        MailSignIn.worked(ctx, email)
        true
    }.onFailure { Log.w(TAG, "disconnect failed", it) }.getOrDefault(false)

    /** The mail server no longer takes this mailbox's token, although its time is not up: the next [getValidToken] gets a new one. */
    internal fun expire(ctx: Context, provider: Provider, email: String, accessToken: String, job: MailHealth.Attempt) = change(ctx) { all ->
        if (!job.current()) return@change null
        val old = all.firstOrNull { it.provider == provider && it.email.equals(email, true) && it.accessToken == accessToken }
        old?.let { refreshed(all, it, it.copy(expiresAtMs = 0L)) }
    }

    // ---------- PKCE helpers ----------

    private fun generateVerifier(): String {
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        return Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    }

    private fun generateChallenge(verifier: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII))
        return Base64.encodeToString(digest, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    }

    private fun randomState(): String {
        val bytes = ByteArray(16)
        SecureRandom().nextBytes(bytes)
        return Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    }

    // ---------- Configuration ----------

    private fun clientIdFor(provider: Provider): String = when (provider) {
        Provider.GOOGLE -> BuildConfig.GOOGLE_OAUTH_CLIENT_ID
        Provider.MICROSOFT -> BuildConfig.AZURE_OAUTH_CLIENT_ID
    }

    /**
     * True only when a real OAuth client ID was compiled in. Blank or obvious placeholder
     * values ("YOUR_CLIENT_ID", "REPLACE_ME", "xxxx", "changeme"...) count as NOT configured,
     * so the UI can say so honestly instead of sending the user to a broken sign-in page.
     */
    fun isConfigured(provider: Provider): Boolean {
        // Gmail uses Google Play services' account authorization: no client ID is compiled in.
        if (provider == Provider.GOOGLE) return true
        val id = clientIdFor(provider).trim()
        if (id.length < 16) return false
        val low = id.lowercase()
        val placeholders = listOf("your_", "your-", "yourclient", "replace", "placeholder", "changeme", "example", "todo", "xxxx", "0000-0000", "<", ">")
        if (placeholders.any { it in low }) return false
        if (provider == Provider.GOOGLE && !low.endsWith(".apps.googleusercontent.com")) return false
        return true
    }

    // ---------- Pending sign-in survives Android closing Vigil while the browser is open ----------

    @Volatile private var appCtx: Context? = null
    /** Last reason a sign-in failed, in plain words, for the UI. */
    @Volatile var lastError: String = ""

    fun bind(ctx: Context) { appCtx = ctx.applicationContext }

    private fun pendingPrefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("vigil_oauth_pending", Context.MODE_PRIVATE)

    private fun savePending(ctx: Context) {
        val sp = pendingPrefs(ctx)
        // A failed durable save can still be completed while this process is alive.
        val encrypted = runCatching {
            Base64.encodeToString(KeystoreCrypto.seal(KEY_ALIAS, requireNotNull(pendingVerifier).toByteArray()), Base64.NO_WRAP)
        }.getOrNull()
        sp.edit().clear().putString("sealed", encrypted).putString("s", pendingState).putLong("t", pendingSince).apply()
    }

    @Synchronized private fun takePending(ctx: Context, state: String): String? {
        val sp = pendingPrefs(ctx)
        val memory = pendingVerifier != null
        val created = if (memory) pendingSince else sp.getLong("t", 0L)
        val expected = if (memory) pendingState else sp.getString("s", null)
        if (state.isBlank() || state != expected) return null
        val verifier = if (!MailProviderData.currentGrant(created, System.currentTimeMillis())) null
            else if (memory) pendingVerifier else runCatching {
                val sealed = sp.getString("sealed", null) ?: return@runCatching null
                String(KeystoreCrypto.open(KEY_ALIAS, Base64.decode(sealed, Base64.NO_WRAP)), Charsets.UTF_8)
            }.getOrNull()
        pendingState = null
        pendingVerifier = null
        pendingSince = 0L
        sp.edit().clear().apply()
        return verifier?.takeIf { it.isNotBlank() }
    }

    // ---------- Gmail (Google Play services) ----------

    private fun googleAddress(accessToken: String): String? = runCatching {
        val conn = SecureHttp.openConnection("https://gmail.googleapis.com/gmail/v1/users/me/profile")
        try {
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.setRequestProperty("Authorization", "Bearer $accessToken")
            val code = conn.responseCode
            if (code !in 200..299) {
                val error = conn.errorStream?.let { MailProviderData.read(it, 65536) }.orEmpty()
                lastError = when {
                    "SERVICE_DISABLED" in error || "accessNotConfigured" in error -> "Enable Gmail API in the Google Cloud project and connect again."
                    code == 403 -> "Google refused Gmail access (403). If the app is in testing, add the mailbox as a test user."
                    else -> "Gmail answered $code"
                }
                null
            } else json.decodeFromString<JsonObject>(MailProviderData.read(conn.inputStream, 65536))["emailAddress"]?.jsonPrimitive?.contentOrNull
        } finally { conn.disconnect() }
    }.getOrNull()

    /** Stores the Gmail read-only access Google just granted and looks up which address it belongs to. */
    suspend fun saveGoogleAccess(ctx: Context, accessToken: String, wanted: String? = null): Boolean = withContext(Dispatchers.IO) {
        val email = googleAddress(accessToken) ?: return@withContext false
        if (!MailProviderData.sameMailbox(wanted, email)) {
            lastError = "Google returned a different mailbox. Choose the intended account and connect again."
            return@withContext false
        }
        val tokens = OAuthTokens(Provider.GOOGLE, accessToken, "", System.currentTimeMillis() + 50 * 60_000L, email, java.util.UUID.randomUUID().toString())
        if (!runCatching { install(ctx, tokens) }.getOrDefault(false)) {
            lastError = "Could not save mailbox connection"
            return@withContext false
        }
        lastError = ""
        true
    }

    /** What stays when [email] signs in: every other mailbox. An account saved without its address is replaced. */
    internal fun others(store: TokenStore, provider: Provider, email: String) =
        store.accounts.filterNot { it.provider == provider && (it.email.equals(email, true) || it.email.isBlank()) }

    // ---------- Auth flow launch ----------

    /**
     * Returns an Intent that should be launched (Custom Tabs or fallback browser)
     * to start the OAuth2 PKCE authorization flow.
     *
     * Microsoft only (custom-scheme redirect app.vigil.security:/oauth2callback). Gmail uses GoogleMailAuth instead.
     */
    @Synchronized fun buildAuthIntent(provider: Provider): Intent {
        require(provider == Provider.MICROSOFT)
        val verifier = generateVerifier()
        val challenge = generateChallenge(verifier)
        val state = randomState()

        pendingSince = System.currentTimeMillis()
        pendingVerifier = verifier
        pendingState = state
        appCtx?.let { savePending(it) }

        val clientId = when (provider) {
            Provider.GOOGLE -> BuildConfig.GOOGLE_OAUTH_CLIENT_ID
            Provider.MICROSOFT -> BuildConfig.AZURE_OAUTH_CLIENT_ID
        }
        val authUrl = when (provider) {
            Provider.GOOGLE -> GOOGLE_AUTH_URL
            Provider.MICROSOFT -> MS_AUTH_URL
        }
        val scope = when (provider) {
            Provider.GOOGLE -> GOOGLE_SCOPE
            Provider.MICROSOFT -> MS_SCOPE
        }

        val redirectUri = when (provider) {
            Provider.GOOGLE -> throw IllegalArgumentException("Gmail connects through Google Play services (GoogleMailAuth), not a browser redirect")
            Provider.MICROSOFT -> MS_REDIRECT_URI
        }

        val uri = Uri.parse(authUrl).buildUpon()
            .appendQueryParameter("client_id", clientId)
            .appendQueryParameter("redirect_uri", redirectUri)
            .appendQueryParameter("response_type", "code")
            .appendQueryParameter("scope", scope)
            .appendQueryParameter("code_challenge", challenge)
            .appendQueryParameter("code_challenge_method", "S256")
            .appendQueryParameter("state", state)
            .appendQueryParameter("prompt", "select_account")
            .build()

        // A Custom Tab stays open while the person fetches a sign-in code from their mail, texts or the Authenticator app,
        // and closes by itself when Microsoft hands back to Vigil. (The old NO_HISTORY browser launch could lose the
        // sign-in page as soon as the person switched apps.) Browsers without Custom Tabs open it as a normal page.
        return androidx.browser.customtabs.CustomTabsIntent.Builder().setShowTitle(true).build().intent.apply { data = uri }
    }

    private fun htmlEscape(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;")



    // ---------- Microsoft callback handling ----------

    /**
     * Call from the activity that receives the Microsoft OAuth redirect
     * (app.vigil.security:/oauth2callback). Returns the provider if exchange succeeds.
     */
    suspend fun handleCallback(ctx: Context, uri: Uri): Provider? {
        if (!uri.isHierarchical || uri.scheme != "app.vigil.security" || uri.authority != null ||
            uri.path != "/oauth2callback" || uri.fragment != null) return null
        val state = uri.getQueryParameters("state").singleOrNull() ?: return null
        val verifier = takePending(ctx, state) ?: run {
            lastError = "This sign-in link is out of date. Tap Connect again."
            return null
        }
        val code = uri.getQueryParameters("code").singleOrNull()
        if (code.isNullOrBlank() || uri.getQueryParameter("error") != null) {
            lastError = "Microsoft sign-in was canceled or could not be completed."
            return null
        }
        return withContext(Dispatchers.IO) { exchangeCode(ctx, Provider.MICROSOFT, code, verifier) }
    }

    private fun exchangeCode(ctx: Context, provider: Provider, code: String, verifier: String): Provider? {
        val tokenUrl = when (provider) {
            Provider.GOOGLE -> GOOGLE_TOKEN_URL
            Provider.MICROSOFT -> MS_TOKEN_URL
        }
        val clientId = when (provider) {
            Provider.GOOGLE -> BuildConfig.GOOGLE_OAUTH_CLIENT_ID
            Provider.MICROSOFT -> BuildConfig.AZURE_OAUTH_CLIENT_ID
        }
        val redirectUri = when (provider) {
            Provider.GOOGLE -> return null   // Gmail never uses a code exchange (Play services hands Vigil a token)
            Provider.MICROSOFT -> MS_REDIRECT_URI
        }
        val body = buildString {
            append("grant_type=authorization_code")
            append("&code=").append(Uri.encode(code))
            append("&redirect_uri=").append(Uri.encode(redirectUri))
            append("&client_id=").append(Uri.encode(clientId))
            append("&code_verifier=").append(Uri.encode(verifier))
        }
        val result = httpPost(tokenUrl, body) ?: return null
        return saveTokenResponse(ctx, provider, result)
    }

    // ---------- Token refresh ----------

    /**
     * Returns a valid access token, refreshing if expired. Null if not connected or refresh fails.
     */
    suspend fun getValidToken(ctx: Context, provider: Provider, email: String? = null): String? = withContext(Dispatchers.IO) {
        val tokens = getAccount(ctx, provider, email) ?: return@withContext null
        if (System.currentTimeMillis() < tokens.expiresAtMs - 60_000) {
            return@withContext tokens.accessToken
        }
        if (provider == Provider.GOOGLE && tokens.refreshToken.isBlank()) {
            // Play services hands out a fresh token silently while the user's grant stands.
            return@withContext when (val o = GoogleMailAuth.authorize(ctx, tokens.email.ifBlank { null })) {
                is GoogleMailAuth.Outcome.Token -> {
                    val address = googleAddress(o.accessToken) ?: return@withContext null
                    if (!MailProviderData.sameMailbox(tokens.email, address)) {
                        refused(ctx, tokens)
                        return@withContext null
                    }
                    val next = tokens.copy(accessToken = o.accessToken, expiresAtMs = System.currentTimeMillis() + 50 * 60_000L)
                    if (install(ctx, next, tokens)) o.accessToken else null
                }
                // Google wants the person to agree again. (Failed can also mean no connection, so that says nothing.)
                is GoogleMailAuth.Outcome.NeedsUser -> { refused(ctx, tokens); null }
                else -> null
            }
        }
        if (tokens.refreshToken.isBlank()) { refused(ctx, tokens); return@withContext null }
        refreshToken(ctx, provider, tokens)
    }

    private fun refreshToken(ctx: Context, provider: Provider, old: OAuthTokens): String? {
        val refreshToken = old.refreshToken
        val tokenUrl = when (provider) {
            Provider.GOOGLE -> GOOGLE_TOKEN_URL
            Provider.MICROSOFT -> MS_TOKEN_URL
        }
        val clientId = when (provider) {
            Provider.GOOGLE -> BuildConfig.GOOGLE_OAUTH_CLIENT_ID
            Provider.MICROSOFT -> BuildConfig.AZURE_OAUTH_CLIENT_ID
        }
        val body = buildString {
            append("grant_type=refresh_token")
            append("&refresh_token=").append(Uri.encode(refreshToken))
            append("&client_id=").append(Uri.encode(clientId))
        }
        var code = 0
        val result = httpPost(tokenUrl, body) { code = it } ?: run {
            if (code == 400 || code == 401) refused(ctx, old)   // refused, not merely unreachable
            return null
        }
        val saved = saveTokenResponse(ctx, provider, result, old)
        return if (saved != null) getAccount(ctx, provider, old.email)?.takeIf { it.grant == old.grant }?.accessToken else null
    }

    // ---------- HTTP + JSON helpers ----------

    private fun httpPost(url: String, body: String, answered: (Int) -> Unit = {}): JsonObject? {
        return runCatching {
            val conn = SecureHttp.openConnection(url)
            try {
                conn.instanceFollowRedirects = false
                conn.useCaches = false
                conn.requestMethod = "POST"
                conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                conn.doOutput = true
                OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(body) }
                val code = conn.responseCode
                answered(code)
                if (code in 200..299) json.decodeFromString<JsonObject>(MailProviderData.read(conn.inputStream, 131072))
                else {
                    lastError = "Sign-in server answered $code"
                    null
                }
            } finally { conn.disconnect() }
        }.getOrElse {
            lastError = "Could not complete mailbox sign-in. Check your connection and try again."
            null
        }
    }

    private fun saveTokenResponse(ctx: Context, provider: Provider, obj: JsonObject, old: OAuthTokens? = null): Provider? {
        val accessToken = obj["access_token"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() } ?: return null
        val expiresIn = obj["expires_in"]?.jsonPrimitive?.content?.toLongOrNull() ?: 3600L
        val refreshToken = obj["refresh_token"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() }
            ?: old?.refreshToken ?: ""
        if (expiresIn !in 1L..31_536_000L) return null
        val expiresAtMs = System.currentTimeMillis() + expiresIn * 1000

        // Try to extract email from id_token (JWT) if present
        val email = obj["id_token"]?.jsonPrimitive?.content?.let { extractEmailFromIdToken(it) } ?: ""

        if (old == null && !MailProviderData.sameMailbox(null, email)) {
            lastError = "Microsoft did not supply a mailbox address. Check the account and connect again."
            return null
        }
        val tokens = OAuthTokens(
            provider = provider,
            accessToken = accessToken,
            refreshToken = refreshToken,
            expiresAtMs = expiresAtMs,
            // A refreshed token stays with the mailbox it was refreshed for.
            email = old?.email?.ifBlank { null } ?: email,
            grant = old?.grant ?: java.util.UUID.randomUUID().toString(),
        )

        if (!runCatching { install(ctx, tokens, old) }.getOrElse {
                lastError = "Could not save mailbox connection"
                false
            }) return null
        return provider
    }

    private fun extractEmailFromIdToken(idToken: String): String? {
        return runCatching {
            val parts = idToken.split('.')
            if (parts.size < 2) return null
            val payload = String(Base64.decode(parts[1], Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP))
            val obj = json.decodeFromString<JsonObject>(payload)
            listOf("email", "preferred_username", "upn").firstNotNullOfOrNull { key ->
                obj[key]?.jsonPrimitive?.contentOrNull?.takeIf { MailProviderData.sameMailbox(null, it) }
            }
        }.getOrNull()
    }

    /** Stats for the UI: how many emails scanned and threats found for connected accounts. */
    data class ScanStats(val scanned: Int, val threats: Int)

    /** Sync bookkeeping (counters, last-check timestamps). Not secret; its own file so it never collides with Prefs ("vigil_prefs"). */
    private fun getEncryptedPrefs(ctx: Context): android.content.SharedPreferences =
        ctx.applicationContext.getSharedPreferences("vigil_email_sync", Context.MODE_PRIVATE)

    fun getScanStats(ctx: Context): ScanStats {
        val sp = getEncryptedPrefs(ctx)
        return ScanStats(
            scanned = sp.getInt("email_sync_scanned", 0),
            threats = sp.getInt("email_sync_threats", 0),
        )
    }

    @Synchronized fun incrementStats(ctx: Context, scanned: Int, threats: Int) {
        val sp = getEncryptedPrefs(ctx)
        sp.edit()
            .putInt("email_sync_scanned", sp.getInt("email_sync_scanned", 0) + scanned)
            .putInt("email_sync_threats", sp.getInt("email_sync_threats", 0) + threats)
            .apply()
    }
}
