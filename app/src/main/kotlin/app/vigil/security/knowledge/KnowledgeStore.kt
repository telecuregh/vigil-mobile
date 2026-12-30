package app.vigil.security.knowledge

import android.content.Context
import app.vigil.security.BuildConfig
import java.io.File

/**
 * The app's one [PackStore]: downloaded packs live in the app's private files folder, the seed comes from the APK's
 * assets, and packs are verified with the license public key built into this app using BouncyCastle.
 */
internal object KnowledgeStore {
    const val SEED_ASSET = "knowledge/seed.json"
    private const val FOLDER = "knowledge"

    val verifier: PackVerifier by lazy { PackVerifier(BuildConfig.LICENSE_PUBKEY_HEX, BuildConfig.VERSION_CODE, BouncyCastleEd25519) }
    @Volatile private var store: PackStore? = null

    fun get(ctx: Context): PackStore = store ?: synchronized(this) {
        store ?: run {
            val app = ctx.applicationContext
            PackStore(File(app.filesDir, FOLDER), verifier) { app.assets.open(SEED_ASSET).use { it.readBytes() } }.also { store = it }
        }
    }
}
