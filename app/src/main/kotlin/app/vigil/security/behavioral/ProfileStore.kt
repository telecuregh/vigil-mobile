package app.vigil.security.behavioral

import android.content.Context
import app.vigil.security.core.KeystoreCrypto
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.util.UUID

enum class ProfileType { OWNER, TRUSTED, GUEST }

@Serializable
data class BehavioralProfile(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val type: ProfileType,
    val createdAt: Long = System.currentTimeMillis(),
    var lastUpdated: Long = System.currentTimeMillis(),
    var sampleCount: Int = 0,
    var centroid: DoubleArray = DoubleArray(BehavioralEngine.FEATURE_DIM),
    var invCovariance: Array<DoubleArray>? = null,
    // Trusted profile restrictions
    var allowedApps: Set<String> = emptySet(),       // empty = all allowed
    var blockedApps: Set<String> = emptySet(),
    var screenTimeLimitMin: Int = 0,                  // 0 = no limit
    var contentFilterEnabled: Boolean = false,
    var canAccessVault: Boolean = false,
    var canAccessSettings: Boolean = false
) {
    /** Learning progress as 0..100 percent. */
    val learningProgress: Int
        get() = ((sampleCount.toFloat() / MIN_SAMPLES_RELIABLE) * 100).toInt().coerceIn(0, 100)

    val isReliable: Boolean get() = sampleCount >= MIN_SAMPLES_RELIABLE

    companion object {
        const val MIN_SAMPLES_RELIABLE = 200
    }

    // equals/hashCode cover every user-visible field. They used to compare ids only, which made StateFlow
    // conflate every update and the UI never saw learning progress change.
    override fun equals(other: Any?): Boolean =
        other is BehavioralProfile && other.id == id && other.name == name && other.type == type &&
            other.sampleCount == sampleCount && other.lastUpdated == lastUpdated &&
            other.allowedApps == allowedApps && other.blockedApps == blockedApps &&
            other.screenTimeLimitMin == screenTimeLimitMin && other.contentFilterEnabled == contentFilterEnabled &&
            other.canAccessVault == canAccessVault && other.canAccessSettings == canAccessSettings
    override fun hashCode(): Int {
        var h = id.hashCode()
        h = 31 * h + name.hashCode()
        h = 31 * h + type.hashCode()
        h = 31 * h + sampleCount
        h = 31 * h + lastUpdated.hashCode()
        return h
    }
}

/**
 * Encrypted on-disk storage for behavioral profiles.
 * Keeps a rolling window of the last [MAX_SAMPLES_STORED] feature vectors per
 * profile for recomputing statistics after new data arrives.
 */
object ProfileStore {

    private const val KEYSTORE_ALIAS = "vigil_behavioral_key"
    private const val MAX_PROFILES = 6               // 1 owner + 5 trusted
    private const val MAX_SAMPLES_STORED = 500        // per profile, rolling window
    private const val BATCH_SIZE = 20                 // samples before recomputing stats

    private var profileDir: File? = null
    private var sampleDir: File? = null
    private val pDir: File get() = profileDir ?: error("ProfileStore.init() has not been called")
    private val sDir: File get() = sampleDir ?: error("ProfileStore.init() has not been called")
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true; allowStructuredMapKeys = true }

    private val _profiles = MutableStateFlow<List<BehavioralProfile>>(emptyList())
    val profiles: StateFlow<List<BehavioralProfile>> get() = _profiles

    private val sampleBuffers = mutableMapOf<String, MutableList<DoubleArray>>()
    private val pendingCount = mutableMapOf<String, Int>()

    @Synchronized
    fun init(ctx: Context) {
        if (profileDir != null) return
        profileDir = File(ctx.applicationContext.filesDir, "behavioral/profiles").also { it.mkdirs() }
        sampleDir = File(ctx.applicationContext.filesDir, "behavioral/samples").also { it.mkdirs() }
        loadAll()
    }

    /* ── CRUD ──────────────────────────────────────────────────────────────── */

    fun allProfiles(): List<BehavioralProfile> = _profiles.value

    fun ownerProfile(): BehavioralProfile? = _profiles.value.firstOrNull { it.type == ProfileType.OWNER }

    fun getProfile(id: String): BehavioralProfile? = _profiles.value.firstOrNull { it.id == id }

    @Synchronized
    fun createProfile(name: String, type: ProfileType, restrictions: ProfileRestrictions? = null): BehavioralProfile {
        require(_profiles.value.size < MAX_PROFILES) { "Maximum $MAX_PROFILES profiles reached" }
        if (type == ProfileType.OWNER) {
            require(_profiles.value.none { it.type == ProfileType.OWNER }) { "Owner profile already exists" }
        }

        val profile = BehavioralProfile(
            name = name,
            type = type,
            allowedApps = restrictions?.allowedApps ?: emptySet(),
            blockedApps = restrictions?.blockedApps ?: emptySet(),
            screenTimeLimitMin = restrictions?.screenTimeLimitMin ?: 0,
            contentFilterEnabled = restrictions?.contentFilterEnabled ?: false,
            canAccessVault = restrictions?.canAccessVault ?: (type == ProfileType.OWNER),
            canAccessSettings = restrictions?.canAccessSettings ?: (type == ProfileType.OWNER)
        )
        sampleBuffers[profile.id] = mutableListOf()
        pendingCount[profile.id] = 0
        persist(profile)
        _profiles.value = _profiles.value + profile
        return profile
    }

    @Synchronized
    fun updateRestrictions(profileId: String, restrictions: ProfileRestrictions) {
        val old = getProfile(profileId) ?: return
        val profile = old.copy(
            allowedApps = restrictions.allowedApps,
            blockedApps = restrictions.blockedApps,
            screenTimeLimitMin = restrictions.screenTimeLimitMin,
            contentFilterEnabled = restrictions.contentFilterEnabled,
            canAccessVault = restrictions.canAccessVault,
            canAccessSettings = restrictions.canAccessSettings,
            lastUpdated = System.currentTimeMillis()
        )
        persist(profile)
        _profiles.value = _profiles.value.map { if (it.id == profileId) profile else it }
    }

    @Synchronized
    fun deleteProfile(id: String) {
        require(allProfiles().firstOrNull { it.id == id }?.type != ProfileType.OWNER) { "Cannot delete owner profile" }
        File(pDir, "$id.enc").delete()
        File(sDir, "$id.enc").delete()
        sampleBuffers.remove(id)
        pendingCount.remove(id)
        _profiles.value = _profiles.value.filter { it.id != id }
    }

    /** Deletes the owner profile too. Used by "reset behavioral data" in the UI, which asks for confirmation first. */
    @Synchronized
    fun deleteAll() {
        _profiles.value.forEach { File(pDir, "${it.id}.enc").delete(); File(sDir, "${it.id}.enc").delete() }
        sampleBuffers.clear()
        pendingCount.clear()
        _profiles.value = emptyList()
    }

    @Synchronized
    fun resetProfile(id: String) {
        val old = getProfile(id) ?: return
        val profile = old.copy(
            sampleCount = 0,
            centroid = DoubleArray(BehavioralEngine.FEATURE_DIM),
            invCovariance = null,
            lastUpdated = System.currentTimeMillis()
        )
        sampleBuffers[id] = mutableListOf()
        pendingCount[id] = 0
        persist(profile)
        persistSamples(id)
        _profiles.value = _profiles.value.map { if (it.id == id) profile else it }
    }

    /** Writes any batch that has not been persisted yet (call when learning stops). */
    @Synchronized
    fun flush() {
        for (p in _profiles.value) {
            if ((pendingCount[p.id] ?: 0) > 0) {
                persist(p); persistSamples(p.id); pendingCount[p.id] = 0
            }
        }
    }

    /* ── Sample management ─────────────────────────────────────────────────── */

    @Synchronized
    fun addSample(profileId: String, features: DoubleArray) {
        val old = getProfile(profileId) ?: return
        val samples = sampleBuffers.getOrPut(profileId) { loadSamples(profileId).toMutableList() }

        samples.add(features)
        while (samples.size > MAX_SAMPLES_STORED) samples.removeAt(0)

        var centroid = old.centroid
        var invCov = old.invCovariance
        // Adaptive centroid shift for established profiles
        if (old.isReliable) {
            centroid = BehavioralEngine.adaptCentroid(centroid, features)
        }

        // Batch recompute full stats periodically
        val newCount = old.sampleCount + 1
        val pending = (pendingCount[profileId] ?: 0) + 1
        pendingCount[profileId] = pending

        var persistNow = false
        if (pending >= BATCH_SIZE || newCount <= BATCH_SIZE * 2) {
            val (newCentroid, newInvCov) = BehavioralEngine.recomputeStats(samples)
            centroid = newCentroid
            invCov = newInvCov
            pendingCount[profileId] = 0
            persistNow = true
        }

        // New immutable object so the StateFlow emits and the UI sees learning progress move
        val updated = old.copy(
            sampleCount = newCount,
            lastUpdated = System.currentTimeMillis(),
            centroid = centroid,
            invCovariance = invCov
        )
        if (persistNow) {
            persist(updated)
            persistSamples(profileId)
        }
        _profiles.value = _profiles.value.map { if (it.id == profileId) updated else it }
    }

    /** A copy of the stored feature vectors (newest last). Safe to iterate on any thread. */
    @Synchronized
    fun getSamples(profileId: String): List<DoubleArray> {
        return sampleBuffers.getOrPut(profileId) { loadSamples(profileId).toMutableList() }.toList()
    }

    /* ── Export / Import ───────────────────────────────────────────────────── */

    @Synchronized
    fun exportProfile(profileId: String): ByteArray {
        val profile = getProfile(profileId) ?: error("Profile not found")
        val samples = getSamples(profileId)
        val export = ProfileExport(profile, samples.map { it.toList() })
        val plainJson = json.encodeToString(export).toByteArray()
        return KeystoreCrypto.seal(KEYSTORE_ALIAS, plainJson)
    }

    @Synchronized
    fun importProfile(encrypted: ByteArray): BehavioralProfile {
        val plain = KeystoreCrypto.open(KEYSTORE_ALIAS, encrypted)
        val export = json.decodeFromString<ProfileExport>(String(plain))
        require(_profiles.value.size < MAX_PROFILES) { "Maximum $MAX_PROFILES profiles reached" }
        val imported = export.profile
        require(imported.type != ProfileType.OWNER || _profiles.value.none { it.type == ProfileType.OWNER }) { "Owner profile already exists" }
        val profile = imported.copy(id = UUID.randomUUID().toString()) // new ID on import
        val samples = export.samples.map { it.toDoubleArray() }

        sampleBuffers[profile.id] = samples.toMutableList()
        pendingCount[profile.id] = 0
        persist(profile)
        persistSamples(profile.id)
        _profiles.value = _profiles.value + profile
        return profile
    }

    /* ── Persistence (encrypted) ───────────────────────────────────────────── */

    private fun persist(profile: BehavioralProfile) {
        val data = json.encodeToString(
            ProfileData(
                id = profile.id,
                name = profile.name,
                type = profile.type,
                createdAt = profile.createdAt,
                lastUpdated = profile.lastUpdated,
                sampleCount = profile.sampleCount,
                centroid = profile.centroid.toList(),
                invCovariance = profile.invCovariance?.map { it.toList() },
                allowedApps = profile.allowedApps,
                blockedApps = profile.blockedApps,
                screenTimeLimitMin = profile.screenTimeLimitMin,
                contentFilterEnabled = profile.contentFilterEnabled,
                canAccessVault = profile.canAccessVault,
                canAccessSettings = profile.canAccessSettings
            )
        ).toByteArray()
        File(pDir, "${profile.id}.enc").writeBytes(KeystoreCrypto.seal(KEYSTORE_ALIAS, data))
    }

    private fun persistSamples(profileId: String) {
        val samples = sampleBuffers[profileId] ?: return
        val data = json.encodeToString(SampleData(samples.map { it.toList() })).toByteArray()
        File(sDir, "$profileId.enc").writeBytes(KeystoreCrypto.seal(KEYSTORE_ALIAS, data))
    }

    private fun loadAll() {
        val loaded = mutableListOf<BehavioralProfile>()
        pDir.listFiles { _, name -> name.endsWith(".enc") }?.forEach { file ->
            try {
                val plain = KeystoreCrypto.open(KEYSTORE_ALIAS, file.readBytes())
                val pd = json.decodeFromString<ProfileData>(String(plain))
                loaded += BehavioralProfile(
                    id = pd.id, name = pd.name, type = pd.type,
                    createdAt = pd.createdAt, lastUpdated = pd.lastUpdated,
                    sampleCount = pd.sampleCount,
                    centroid = pd.centroid.toDoubleArray(),
                    invCovariance = pd.invCovariance?.map { it.toDoubleArray() }?.toTypedArray(),
                    allowedApps = pd.allowedApps, blockedApps = pd.blockedApps,
                    screenTimeLimitMin = pd.screenTimeLimitMin,
                    contentFilterEnabled = pd.contentFilterEnabled,
                    canAccessVault = pd.canAccessVault, canAccessSettings = pd.canAccessSettings
                )
            } catch (_: Exception) {
                file.delete() // corrupted
            }
        }
        _profiles.value = loaded
    }

    private fun loadSamples(profileId: String): List<DoubleArray> {
        val file = File(sDir, "$profileId.enc")
        if (!file.exists()) return emptyList()
        return try {
            val plain = KeystoreCrypto.open(KEYSTORE_ALIAS, file.readBytes())
            json.decodeFromString<SampleData>(String(plain)).samples.map { it.toDoubleArray() }
        } catch (_: Exception) {
            emptyList()
        }
    }

    /* ── Serialization helpers ─────────────────────────────────────────────── */

    @Serializable
    private data class ProfileData(
        val id: String, val name: String, val type: ProfileType,
        val createdAt: Long, val lastUpdated: Long, val sampleCount: Int,
        val centroid: List<Double>,
        val invCovariance: List<List<Double>>?,
        val allowedApps: Set<String>, val blockedApps: Set<String>,
        val screenTimeLimitMin: Int, val contentFilterEnabled: Boolean,
        val canAccessVault: Boolean, val canAccessSettings: Boolean
    )

    @Serializable
    private data class SampleData(val samples: List<List<Double>>)

    @Serializable
    private data class ProfileExport(val profile: BehavioralProfile, val samples: List<List<Double>>)
}

data class ProfileRestrictions(
    val allowedApps: Set<String> = emptySet(),
    val blockedApps: Set<String> = emptySet(),
    val screenTimeLimitMin: Int = 0,
    val contentFilterEnabled: Boolean = false,
    val canAccessVault: Boolean = false,
    val canAccessSettings: Boolean = false
)
