package app.vigil.security.files

/** Which installed apps get a fingerprint, and when Vigil's server may be asked about one. Pure Kotlin. */
object AppCheckRules {
    /** An unknown file is asked about again after a week: malware is often named days after it first appears. */
    const val ASK_AGAIN_MS = 7L * 86_400_000L
    /** The server allows 120 questions an hour for everything Vigil does on one phone. */
    const val MAX_ASKED_PER_RUN = 20

    private val STORES = setOf("com.android.vending", "com.sec.android.app.samsungapps", "com.amazon.venezia", "com.huawei.appmarket",
        "com.xiaomi.market", "com.xiaomi.mipicks", "com.oppo.market", "com.heytap.market")
    private val HAND_INSTALLERS = setOf("com.android.shell", "com.google.android.packageinstaller", "com.android.packageinstaller")

    /**
     * [installer] is the installer of record and [initiator] the app that really started the install. The first can be
     * set to anything by whoever installs from a computer; Android keeps the second as it was.
     */
    fun fromStore(installer: String?, initiator: String?): Boolean = installer in STORES && initiator !in HAND_INSTALLERS

    /** What is remembered about one installed app. [updated] and [size] tell when the file is a new one. */
    data class Record(val updated: Long, val size: Long, val sha256: String, val askedAt: Long = 0, val malware: String = "") {
        fun encode() = listOf("1", updated, size, sha256, askedAt, malware.replace(Regex("[|\\p{Cntrl}]"), " ").take(120)).joinToString("|")
        fun matches(updated: Long, size: Long) = this.updated == updated && this.size == size

        companion object {
            fun decode(s: String?): Record? {
                val f = s?.split('|') ?: return null
                if (f.size != 6 || f[0] != "1" || !Regex("[0-9a-f]{64}").matches(f[3])) return null
                return Record(f[1].toLongOrNull() ?: return null, f[2].toLongOrNull() ?: return null, f[3], f[4].toLongOrNull() ?: return null, f[5])
            }
        }
    }

    /**
     * A listed file is asked about again too, so a listing that turns out to be wrong goes away. A clock set back must
     * not stop the questions, so an answer "from the future" counts as old.
     */
    private const val POSITIVE_TTL_MS = 86_400_000L
    fun mayAsk(r: Record, now: Long): Boolean = r.askedAt <= 0 || r.askedAt > now ||
        now - r.askedAt >= (if (r.malware.isNotBlank()) POSITIVE_TTL_MS else ASK_AGAIN_MS)

    fun currentListing(r: Record, now: Long): String? = r.malware.takeIf { it.isNotBlank() && !mayAsk(r, now) }

    /** Newest apps first, because they are the ones nobody has looked at yet. */
    fun toAsk(records: Map<String, Record>, now: Long, online: Boolean, licensed: Boolean, network: Boolean): List<String> =
        if (!online || !licensed || !network) emptyList()
        else records.filter { mayAsk(it.value, now) }.entries.sortedByDescending { it.value.updated }.take(MAX_ASKED_PER_RUN).map { it.key }
}
