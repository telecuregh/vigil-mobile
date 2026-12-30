package app.vigil.security.passkey

/**
 * One saved passkey, as read from a vault item's fields. [privateKey] stays in its stored text form (PKCS#8,
 * base64url) and is decoded only for the moment of signing, so no second copy of the key sits in memory.
 */
class Passkey(
    val rpId: String,
    val rpName: String,
    val userName: String,
    val userDisplayName: String,
    val userHandle: ByteArray,
    val credentialId: ByteArray,
    val privateKey: String,
    val signCount: Long,
    val created: Long,
    /** Unix milliseconds of the last sign-in, or 0 when it has never been used. */
    val lastUsed: Long,
    /** Vault items of older passkeys for the same account, removed once the site is known to accept this one. Empty when there are none. */
    val replaces: List<String> = emptyList(),
) {
    /** What the vault item is called: the site's name, or its address when the site gave no name. */
    val title: String get() = rpName.ifBlank { rpId }

    fun replacing(items: List<String>) = Passkey(rpId, rpName, userName, userDisplayName, userHandle, credentialId, privateKey, signCount, created, lastUsed, items)

    /** The line that tells two passkeys for the same site apart. */
    val accountLabel: String get() = userName.ifBlank { userDisplayName }.ifBlank { "Account without a name" }
}

/**
 * The field names of a passkey vault item. They are a contract shared with the vault screen, the encrypted backup and
 * sync between a person's devices, so they must not change.
 */
object PasskeyFields {
    const val RP_ID = "rpId"
    const val RP_NAME = "rpName"
    const val USER_NAME = "userName"
    const val USER_DISPLAY_NAME = "userDisplayName"
    const val USER_HANDLE = "userHandle"
    const val CREDENTIAL_ID = "credentialId"
    const val PRIVATE_KEY = "privateKey"
    const val ALGORITHM = "algorithm"
    const val SIGN_COUNT = "signCount"
    const val CREATED = "created"
    const val LAST_USED = "lastUsed"
    /** Only while it is not known that the site accepts a new passkey: the items it will replace, separated by spaces. */
    const val REPLACES = "replaces"

    private const val ES256 = "-7"

    fun toFields(p: Passkey): Map<String, String> = mapOf(
        RP_ID to p.rpId,
        RP_NAME to p.rpName,
        USER_NAME to p.userName,
        USER_DISPLAY_NAME to p.userDisplayName,
        USER_HANDLE to Base64Url.encode(p.userHandle),
        CREDENTIAL_ID to Base64Url.encode(p.credentialId),
        PRIVATE_KEY to p.privateKey,
        ALGORITHM to ES256,
        SIGN_COUNT to p.signCount.toString(),
        CREATED to p.created.toString(),
        LAST_USED to if (p.lastUsed > 0) p.lastUsed.toString() else "",
    ) + if (p.replaces.isEmpty()) emptyMap() else mapOf(REPLACES to p.replaces.joinToString(" "))

    /** Null when the fields are not a passkey this version can use (a field is missing, damaged, or not ES256). */
    fun parse(fields: Map<String, String>): Passkey? {
        if (fields[ALGORITHM] != ES256) return null
        val rpId = fields[RP_ID]?.takeIf { it.isNotEmpty() } ?: return null
        val userHandle = fields[USER_HANDLE]?.let { Base64Url.decode(it) } ?: return null
        val credentialId = fields[CREDENTIAL_ID]?.let { Base64Url.decode(it) }?.takeIf { it.isNotEmpty() } ?: return null
        val privateKey = fields[PRIVATE_KEY]?.takeIf { it.isNotEmpty() } ?: return null
        return Passkey(
            rpId = rpId,
            rpName = fields[RP_NAME].orEmpty(),
            userName = fields[USER_NAME].orEmpty(),
            userDisplayName = fields[USER_DISPLAY_NAME].orEmpty(),
            userHandle = userHandle,
            credentialId = credentialId,
            privateKey = privateKey,
            signCount = fields[SIGN_COUNT]?.toLongOrNull()?.takeIf { it in 0..0xFFFFFFFFL } ?: 0L,
            created = fields[CREATED]?.toLongOrNull() ?: 0L,
            lastUsed = fields[LAST_USED]?.toLongOrNull() ?: 0L,
            replaces = replaces(fields),
        )
    }

    fun replaces(fields: Map<String, String>): List<String> = fields[REPLACES].orEmpty().split(' ').filter { it.isNotBlank() }

    /** The fields after one more sign-in: last use moves to [now] and the counter moves to [signCount]. */
    fun afterUse(fields: Map<String, String>, signCount: Long, now: Long): Map<String, String> =
        fields + (SIGN_COUNT to signCount.toString()) + (LAST_USED to now.toString())
}

/** Which saved passkeys a request is about. A passkey only ever answers for the exact site it was created for. */
object PasskeyMatch {
    /** Passkeys that may sign in to [rpId]. An empty [allow] list means every passkey for the site (discoverable sign-in). */
    fun forSignIn(all: List<Passkey>, rpId: String, allow: List<ByteArray>): List<Passkey> =
        all.filter { p -> p.rpId == rpId && (allow.isEmpty() || allow.any { it.contentEquals(p.credentialId) }) }

    /** A passkey the site listed as already registered for this account, which blocks creating another one. */
    fun excluded(all: List<Passkey>, rpId: String, exclude: List<ByteArray>): Passkey? =
        all.firstOrNull { p -> p.rpId == rpId && exclude.any { it.contentEquals(p.credentialId) } }

    private const val DAY_MS = 86_400_000L

    /**
     * Whether the site is known to have accepted [passkey]. It is when the site names it in its request, or when it was already
     * used a day or more ago and the person comes back to it. Merely signing once proves nothing: Vigil is never told
     * whether the site accepted the signature.
     */
    fun accepted(passkey: Passkey, allow: List<ByteArray>, now: Long): Boolean =
        allow.any { it.contentEquals(passkey.credentialId) } || (passkey.lastUsed > 0 && now - passkey.lastUsed >= DAY_MS)

    /**
     * The passkeys already held for the same account at the same site; a new one replaces them (section 6.3.2). Vigil does
     * that only once the site is known to have [accepted] the new one: without the old one the person could be locked out.
     */
    fun sameAccount(all: List<Passkey>, rpId: String, userHandle: ByteArray): List<Passkey> =
        all.filter { it.rpId == rpId && it.userHandle.contentEquals(userHandle) }

    /**
     * The signature counter to send with the next sign-in.
     *
     * Passkeys Vigil creates keep it at zero for good. The counter exists so a site can spot a copied key, but a vault
     * passkey is meant to be on several of the person's devices: each copy counting on its own would hand the site a
     * lower number sooner or later, and the specification tells sites to treat that as a possible clone (Level 3,
     * section 6.1.1). Zero means "no counter", which every site accepts. A passkey that arrives with a counter already
     * running (for example imported from another manager) keeps counting, because going back to zero would also look
     * like a clone.
     */
    fun nextSignCount(stored: Long): Long = when {
        stored <= 0L -> 0L
        stored >= 0xFFFFFFFFL -> 0xFFFFFFFFL
        else -> stored + 1
    }
}
