package app.vigil.security.push

import android.content.Context
import app.vigil.security.BuildConfig
import app.vigil.security.core.Prefs
import app.vigil.security.edition.Edition
import app.vigil.security.edition.EditionRules
import app.vigil.security.family.Caregiver
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.messaging.FirebaseMessaging
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * Instant alerts when the app is closed. Firebase is started in code from build-time values (no google-services plugin).
 * Pushes are content-free wake-ups: the phone then fetches the real alert from the Vigil server over HTTPS, so no scam
 * number, name or message ever passes through Google.
 */
object Push {
    private const val FILE = "vigil_push"
    @Volatile private var ready = false

    fun init(ctx: Context) {
        if (ready || BuildConfig.FIREBASE_API_KEY.isBlank()) return
        if (FirebaseApp.getApps(ctx).isEmpty()) {
            FirebaseApp.initializeApp(ctx, FirebaseOptions.Builder()
                .setApplicationId(BuildConfig.FIREBASE_APP_ID).setApiKey(BuildConfig.FIREBASE_API_KEY)
                .setProjectId(BuildConfig.FIREBASE_PROJECT_ID).setGcmSenderId(BuildConfig.FIREBASE_SENDER_ID).build())
        }
        ready = true
    }

    /** Sends this phone's push token to the server when it is new, changed, or older than a week. Safe to call often. */
    fun register(ctx: Context) {
        if (Prefs.orgToken.isBlank()) return
        runCatching {
            init(ctx); if (!ready) return
            FirebaseMessaging.getInstance().token.addOnSuccessListener { t -> upload(ctx, t) }
        }
    }

    internal fun upload(ctx: Context, token: String) {
        if (Prefs.orgToken.isBlank() || token.isBlank()) return
        val sp = ctx.getSharedPreferences(FILE, Context.MODE_PRIVATE)
        val fresh = sp.getString("token", "") == token && System.currentTimeMillis() - sp.getLong("ts", 0) < 7L * 86_400_000
        if (fresh) return
        Thread {
            runCatching {
                Caregiver.http("POST", "/api/device/push-token", buildJsonObject { put("token", token) })
                sp.edit().putString("token", token).putLong("ts", System.currentTimeMillis()).apply()
            }
        }.start()
    }
}

class VigilPushService : FirebaseMessagingService() {
    override fun onNewToken(token: String) { Push.upload(applicationContext, token) }
    override fun onMessageReceived(msg: RemoteMessage) {
        if (Prefs.orgToken.isBlank() || !EditionRules.acceptsPush(msg.data["type"], Edition.FULL)) return
        when (msg.data["type"]) {
            "poll" -> runCatching { Caregiver.pollAndNotify(applicationContext) }
            "sync" -> if (Edition.FULL) runCatching { app.vigil.security.enterprise.EnterpriseClient.syncNow(applicationContext) }
            "lessons" -> app.vigil.security.train.OwnerFiles.soon(applicationContext)
            "remote" -> runCatching { app.vigil.security.remote.RemoteHelp.checkPending(applicationContext) }
            "live" -> if (Edition.FULL) runCatching { app.vigil.security.family.FamilyLocationService.goLive(applicationContext, System.currentTimeMillis() + 5 * 60_000L) }
        }
    }
}
