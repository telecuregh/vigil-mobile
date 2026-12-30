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
    )

    @Serializable
    data class TokenStore(
        val accounts: List<OAuthTokens> = emptyList(),
    )

    // In-flight PKCE state
    private var pendingProvider: Provider? = null
    private var pendingVerifier: String? = null
    private var pendingState: String? = null

    // Google loopback server

    // ---------- Token persistence (encrypted) ----------

    private fun loadStore(ctx: Context): TokenStore {
        val file = java.io.File(ctx.filesDir, TOKEN_FILE)
        if (!file.exists()) return TokenStore()
        return runCatching { read(file) }.getOrElse { Log.w(TAG, "Token store could not be read now"); TokenStore() }
    }

    private fun read(file: java.io.File) = json.decodeFromString<TokenStore>(String(KeystoreCrypto.open(KEY_ALIAS, file.readBytes())))

    /**
     * Changes the list of mailboxes in one step. A background check that renewed one mailbox's access while another was being
     * added used to write back the list it had read before, and the new mailbox was gone. A list that cannot be read is tried
     * once more, and only then started over.
     */
    @Synchronized
    private fun change(ctx: Context, by: (List<OAuthTokens>) -> List<OAuthTokens>) {
        val file = java.io.File(ctx.filesDir, TOKEN_FILE)
        val now = if (!file.exists()) TokenStore() else runCatching { read(file) }.recoverCatching { Thread.sleep(300); read(file) }.getOrElse { Log.w(TAG, "Token store damaged, starting over"); TokenStore() }
        val blob = KeystoreCrypto.seal(KEY_ALIAS, json.encodeToString(now.copy(accounts = by(now.accounts))).toByteArray())
        val part = java.io.File(ctx.filesDir, "$TOKEN_FILE.part")
        part.writeBytes(blob)
        if (!part.renameTo(file)) { file.writeBytes(blob); part.delete() }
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

    fun disconnect(ctx: Context, provider: Provider, email: String) {
        runCatching {
            change(ctx) { all -> all.filterNot { it.provider == provider && it.email.equals(email, true) } }
        }.onFailure { Log.w(TAG, "disconnect failed", it) }
        MailSignIn.worked(ctx, email)   // it is gone, so there is nothing to sign in to
        getEncryptedPrefs(ctx).edit().remove(EmailFetcher.cursorKey(provider.name.lowercase(), email)).apply()
    }

    /** The mail server no longer takes this mailbox's token, although its time is not up: the next [getValidToken] gets a new one. */
    internal fun expire(ctx: Context, provider: Provider, email: String) = change(ctx) { all ->
        all.map { if (it.provider == provider && it.email.equals(email, true)) it.copy(expiresAtMs = 0L) else it }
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
        pendingPrefs(ctx).edit().putString("p", pendingProvider?.name).putString("v", pendingVerifier)
            .putString("s", pendingState).putLong("t", System.currentTimeMillis()).apply()
    }

    private fun restorePending(ctx: Context) {
        if (pendingVerifier != null) return
        val sp = pendingPrefs(ctx)
        if (System.currentTimeMillis() - sp.getLong("t", 0) > 15 * 60_000L) return
        pendingProvider = sp.getString("p", null)?.let { runCatching { Provider.valueOf(it) }.getOrNull() }
        pendingVerifier = sp.getString("v", null)
        pendingState = sp.getString("s", null)
    }

    private fun clearPending(ctx: Context) { pendingPrefs(ctx).edit().clear().apply() }

    // ---------- Gmail (Google Play services) ----------

    /** Stores the Gmail read-only access Google just granted and looks up which address it belongs to. */
    suspend fun saveGoogleAccess(ctx: Context, accessToken: String, wanted: String? = null): Boolean = withContext(Dispatchers.IO) {
        val email = runCatching {
            val conn = SecureHttp.openConnection("https://gmail.googleapis.com/gmail/v1/users/me/profile")
            conn.setRequestProperty("Authorization", "Bearer $accessToken")
            val code = conn.responseCode
            val body = if (code in 200..299) conn.inputStream.bufferedReader().readText() else {
                val err = conn.errorStream?.bufferedReader()?.readText() ?: ""
                lastError = when {
                    "SERVICE_DISABLED" in err || "has not been used" in err || "accessNotConfigured" in err ->
                        "Gmail API is turned off in the Google Cloud project. Enable \"Gmail API\" there, then connect again."
                    code == 403 -> "Google refused Gmail access (403). If the app is in Testing, add your Gmail address as a test user."
                    else -> "Gmail answered $code"
                }
                null
            }
            conn.disconnect()
            body?.let { json.decodeFromString<JsonObject>(it)["emailAddress"]?.jsonPrimitive?.content }
        }.getOrNull() ?: return@withContext false
        // Google answered for another account than the one that was picked: saving it would look as if nothing had been added.
        if (wanted != null && !email.equals(wanted, true) && getAccount(ctx, Provider.GOOGLE, email) != null) {
            lastError = "Google gave access to $email again, not to $wanted. Use an app password for $wanted below."
            return@withContext false
        }
        val tokens = OAuthTokens(Provider.GOOGLE, accessToken, "", System.currentTimeMillis() + 50 * 60_000L, email)
        app.vigil.security.core.NewMessages.connected(email)
        change(ctx) { all -> others(TokenStore(all), Provider.GOOGLE, email) + tokens }
        MailSignIn.worked(ctx, email)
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
    fun buildAuthIntent(provider: Provider): Intent {
        val verifier = generateVerifier()
        val challenge = generateChallenge(verifier)
        val state = randomState()

        pendingProvider = provider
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
        restorePending(ctx)
        val code = uri.getQueryParameter("code") ?: run {
            lastError = uri.getQueryParameter("error_description")?.substringBefore("\r")?.substringBefore("Trace ID")?.trim()
                ?: uri.getQueryParameter("error") ?: "Microsoft did not return a sign-in code"
            Log.w(TAG, "OAuth callback missing code param")
            return null
        }
        val state = uri.getQueryParameter("state")
        if (state != pendingState) {
            lastError = "This sign-in link is out of date. Tap Connect again."
            Log.w(TAG, "OAuth state mismatch")
            return null
        }
        val provider = pendingProvider ?: return null
        val verifier = pendingVerifier ?: return null

        // Clear pending state
        pendingProvider = null
        pendingVerifier = null
        pendingState = null
        clearPending(ctx)

        return withContext(Dispatchers.IO) {
            exchangeCode(ctx, provider, code, verifier)
        }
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
                    change(ctx) { all -> all.map {
                        if (it.provider == Provider.GOOGLE && it.email == tokens.email) it.copy(accessToken = o.accessToken, expiresAtMs = System.currentTimeMillis() + 50 * 60_000L) else it
                    } }
                    o.accessToken
                }
                // Google wants the person to agree again. (Failed can also mean no connection, so that says nothing.)
                is GoogleMailAuth.Outcome.NeedsUser -> { MailSignIn.failed(ctx, tokens.email); null }
                else -> null
            }
        }
        if (tokens.refreshToken.isBlank()) { MailSignIn.failed(ctx, tokens.email); return@withContext null }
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
            if (code == 400 || code == 401) MailSignIn.failed(ctx, old.email)   // refused, not merely unreachable
            return null
        }
        val saved = saveTokenResponse(ctx, provider, result, old)
        return if (saved != null) getAccount(ctx, provider, old.email)?.accessToken else null
    }

    // ---------- HTTP + JSON helpers ----------

    private fun httpPost(url: String, body: String, answered: (Int) -> Unit = {}): JsonObject? {
        return runCatching {
            val conn = SecureHttp.openConnection(url)
            conn.requestMethod = "POST"
            conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            conn.doOutput = true
            OutputStreamWriter(conn.outputStream).use { it.write(body) }

            val code = conn.responseCode
            answered(code)
            val resp = if (code in 200..299) conn.inputStream.bufferedReader().readText()
            else {
                val err = conn.errorStream?.bufferedReader()?.readText() ?: ""
                lastError = runCatching { json.decodeFromString<JsonObject>(err)["error_description"]?.jsonPrimitive?.content }
                    .getOrNull()?.substringBefore("\r")?.substringBefore("Trace ID")?.trim()?.take(300)
                    ?: "Sign-in server answered $code"
                Log.w(TAG, "Token endpoint returned $code")
                null
            }
            conn.disconnect()
            resp?.let { json.decodeFromString<JsonObject>(it) }
        }.getOrElse {
            Log.e(TAG, "HTTP POST failed", it)
            null
        }
    }

    private fun saveTokenResponse(ctx: Context, provider: Provider, obj: JsonObject, old: OAuthTokens? = null): Provider? {
        val accessToken = obj["access_token"]?.jsonPrimitive?.content ?: return null
        val expiresIn = obj["expires_in"]?.jsonPrimitive?.content?.toLongOrNull() ?: 3600L
        val refreshToken = obj["refresh_token"]?.jsonPrimitive?.content
            ?: old?.refreshToken ?: ""
        val expiresAtMs = System.currentTimeMillis() + expiresIn * 1000

        // Try to extract email from id_token (JWT) if present
        val email = obj["id_token"]?.jsonPrimitive?.content?.let { extractEmailFromIdToken(it) } ?: ""

        val tokens = OAuthTokens(
            provider = provider,
            accessToken = accessToken,
            refreshToken = refreshToken,
            expiresAtMs = expiresAtMs,
            // A refreshed token stays with the mailbox it was refreshed for.
            email = old?.email?.ifBlank { null } ?: email,
        )

        if (old == null) app.vigil.security.core.NewMessages.connected(tokens.email)
        change(ctx) { all -> others(TokenStore(all), provider, tokens.email) + tokens }
        MailSignIn.worked(ctx, tokens.email)
        return provider
    }

    private fun extractEmailFromIdToken(idToken: String): String? {
        return runCatching {
            val parts = idToken.split('.')
            if (parts.size < 2) return null
            val payload = String(Base64.decode(parts[1], Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP))
            val obj = json.decodeFromString<JsonObject>(payload)
            (obj["email"] ?: obj["preferred_username"])?.jsonPrimitive?.content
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

    fun incrementStats(ctx: Context, scanned: Int, threats: Int) {
        val sp = getEncryptedPrefs(ctx)
        sp.edit()
            .putInt("email_sync_scanned", sp.getInt("email_sync_scanned", 0) + scanned)
            .putInt("email_sync_threats", sp.getInt("email_sync_threats", 0) + threats)
            .apply()
    }
}
