package app.vigil.security.parental

import android.content.Context
import app.vigil.security.core.KeystoreCrypto
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.encodeToString
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import java.io.File

/**
 * Tiny encrypted key/value store for the parental-control settings.
 *
 * Replaces EncryptedSharedPreferences (androidx.security-crypto is not a dependency of this
 * project). Each store is one JSON map sealed with an AES-256-GCM key from the Android Keystore
 * ([KeystoreCrypto]) and written atomically, so a crash mid-write never corrupts the settings.
 */
internal object SecureKv {
    private const val ALIAS = "vigil_parental_kv_key"
    private val json = Json { ignoreUnknownKeys = true }
    private val mapSer = MapSerializer(String.serializer(), String.serializer())
    private val stores = HashMap<String, MutableMap<String, String>>()

    private fun file(ctx: Context, store: String) =
        File(File(ctx.applicationContext.filesDir, "parental").apply { mkdirs() }, "$store.kv")

    @Synchronized
    private fun load(ctx: Context, store: String): MutableMap<String, String> =
        stores.getOrPut(store) {
            val f = file(ctx, store)
            val loaded = runCatching {
                if (f.exists()) json.decodeFromString(mapSer, String(KeystoreCrypto.open(ALIAS, f.readBytes()))) else emptyMap()
            }.getOrDefault(emptyMap())
            loaded.toMutableMap()
        }

    @Synchronized
    private fun flush(ctx: Context, store: String) {
        val data = stores[store] ?: return
        runCatching {
            val f = file(ctx, store)
            val tmp = File(f.parentFile, f.name + ".tmp")
            tmp.writeBytes(KeystoreCrypto.seal(ALIAS, json.encodeToString(mapSer, data).toByteArray()))
            if (!tmp.renameTo(f)) { f.delete(); tmp.renameTo(f) }
        }
    }

    @Synchronized
    fun getString(ctx: Context, store: String, key: String): String? = load(ctx, store)[key]

    @Synchronized
    fun putString(ctx: Context, store: String, key: String, value: String?) {
        val m = load(ctx, store)
        if (value == null) m.remove(key) else m[key] = value
        flush(ctx, store)
    }

    @Synchronized
    fun getBoolean(ctx: Context, store: String, key: String, default: Boolean = false): Boolean =
        load(ctx, store)[key]?.toBooleanStrictOrNull() ?: default

    @Synchronized
    fun putBoolean(ctx: Context, store: String, key: String, value: Boolean) = putString(ctx, store, key, value.toString())

    @Synchronized
    fun getStringSet(ctx: Context, store: String, key: String): Set<String> =
        load(ctx, store)[key]?.let { raw -> runCatching { json.decodeFromString<List<String>>(raw).toSet() }.getOrNull() } ?: emptySet()

    @Synchronized
    fun putStringSet(ctx: Context, store: String, key: String, value: Set<String>) =
        putString(ctx, store, key, json.encodeToString(value.toList()))
}
