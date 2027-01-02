package app.vigil.security.radar

/**
 * The public stalkerware list by Echap (assets/stalkerware, CC BY 4.0): app IDs and signing certificates that
 * researchers have tied to named products. A match is a fact with a source, never a guess, so it is the only thing
 * about an app that may alert on its own. Pure Kotlin.
 */
class SpyList private constructor(
    /** The date of the list, `2026-10-20`, or "" when no list could be read. */
    val date: String,
    private val packages: Map<String, Entry>,
    private val certificates: Map<String, Entry>,
) {
    /** [visible]: a parental or family app that shows itself. Worth knowing about, never an alert. */
    data class Entry(val family: String, val visible: Boolean)

    enum class How { APP_ID, CERTIFICATE, BOTH }
    data class Match(val family: String, val visible: Boolean, val how: How)

    /** How an app got onto the phone, as far as Android can prove it. */
    enum class Origin {
        /** Installed by someone after the phone left the factory. */
        INSTALLED,
        /** Sits on the system partition. */
        SYSTEM_PARTITION,
        /** Signed with the phone maker's own private system key, which nobody else can use. */
        SYSTEM_SIGNED,
    }

    val loaded: Boolean get() = packages.isNotEmpty() && certificates.isNotEmpty()
    val stalkerwareIds: Int get() = packages.values.count { !it.visible }
    val stalkerwareCertificates: Int get() = certificates.values.count { !it.visible }

    /**
     * [certs] are the upper-case SHA-1 fingerprints of the certificates the app proves it is signed with.
     *
     * Spyware likes names such as "com.android.services", and a phone maker may really own such a name. So an app that
     * the maker signed is never matched, and one on the system partition only by its certificate. The certificate still
     * counts there because someone who roots a phone can put spyware on that partition.
     */
    fun match(packageName: String, certs: Set<String>, origin: Origin): Match? {
        if (origin == Origin.SYSTEM_SIGNED) return null
        val byCert = certs.firstNotNullOfOrNull { certificates[it] }
        val byId = if (origin == Origin.INSTALLED) packages[packageName] else null
        val hit = byId ?: byCert ?: return null
        // The more specific listing (the exact app ID) decides what kind of app it is.
        return Match(hit.family, hit.visible, when { byId != null && byCert != null -> How.BOTH; byId != null -> How.APP_ID; else -> How.CERTIFICATE })
    }

    companion object {
        const val SOURCE = "Echap's public stalkerware list"
        const val ASSET = "stalkerware/echap.tsv"
        private const val HEADER = "#vigil-stalkerware-1"

        val EMPTY = SpyList("", emptyMap(), emptyMap())

        /**
         * SHA-1 of the four example keys published with Android's source code. Their private halves are public, so
         * anyone can sign with them: they never identify a maker, and "same key as the system" proves nothing with them.
         * Computed from platform/build/target/product/security/{testkey,platform,shared,media}.x509.pem.
         */
        val PUBLIC_TEST_KEYS = setOf(
            "61ED377E85D386A8DFEE6B864BD85B0BFAA5AF81", "27196E386B875E76ADF700E7EA84E4C6EEE33DFA",
            "5B368CFF2DA2686996BC95EAC190EAA4F5630FE5", "B79DF4A82E90B57EA76525AB7037AB238A42F5D3",
        )

        /** Reads the table. Anything unexpected makes the whole list unusable, so a damaged file is noticed, not half used. */
        fun parse(text: String): SpyList {
            val lines = text.lineSequence().filter { it.isNotEmpty() }.toList()
            require(lines.firstOrNull() == HEADER) { "not a stalkerware list" }
            var date = ""
            val ids = HashMap<String, Entry>(); val certs = HashMap<String, Entry>()
            for (line in lines.drop(1)) {
                val f = line.split('\t')
                if (line.startsWith("#")) { if (f[0] == "#date") date = f.getOrElse(1) { "" }; continue }
                require(f.size == 4 && f[2] in setOf("S", "M") && f[3].isNotBlank()) { "bad line" }
                val e = Entry(f[3], f[2] == "M")
                when (f[0]) {
                    "P" -> ids[f[1]] = e
                    "C" -> { require(f[1].length == 40 && f[1].all { it in "0123456789ABCDEF" }) { "bad certificate" }; if (f[1] !in PUBLIC_TEST_KEYS) certs[f[1]] = e }
                    else -> throw IllegalArgumentException("bad kind")
                }
            }
            require(Regex("\\d{4}-\\d{2}-\\d{2}").matches(date)) { "no date" }
            return SpyList(date, ids, certs)
        }

        fun sha1(der: ByteArray): String = java.security.MessageDigest.getInstance("SHA-1").digest(der).joinToString("") { "%02X".format(it) }
    }
}

/** What Vigil says about listed spyware. Kept in one place because a careless sentence here can put someone in danger. */
object SpyAdvice {
    /** Shown before any way to remove the app. */
    const val BEFORE_REMOVAL = "Before you remove it: the person who put it there may be told, or may notice that it stopped. " +
        "If that could put you at risk, leave it for now, use a different phone they have never had, and make a plan with someone you trust or a support service. " +
        "Removing it also removes evidence."
    /** Checked on Dec 23, 2026 against the FTC's stalkerware page and stopstalkerware.org. */
    const val HELP = "In the US, the National Domestic Violence Hotline is free: call 1-800-799-7233, text START to 88788, or visit thehotline.org. " +
        "In other countries, stopstalkerware.org lists support services. If you are in danger now, call your local emergency number."
    /** Some listed products are also sold for finding a lost phone, so the person may have installed it themselves. */
    const val OWN_CHOICE = "If you installed it yourself, for example to find a lost phone, you can keep it."

    /**
     * The notification names nothing. Whoever installed the app may be looking at the screen, and the app itself may be
     * able to read notifications.
     */
    const val NOTICE_TITLE = "ShieldLark has something to show you"
    const val NOTICE_TEXT = "Open ShieldLark when you have a private moment."

    /** On log entries that may only be read in full inside Vigil. A watch or a notice shows [NOTICE_TITLE] for them instead. */
    const val TAG_PRIVATE = "private"

    /** What may be shown outside the app for an entry with this title and these tags. */
    fun outsideTitle(title: String, tags: List<String>): String = if (TAG_PRIVATE in tags) NOTICE_TITLE else title

    fun reason(m: SpyList.Match, listDate: String): String {
        val how = when (m.how) {
            SpyList.How.BOTH -> "Its app ID and its signing certificate are"
            SpyList.How.APP_ID -> "Its app ID is"
            SpyList.How.CERTIFICATE -> "It is signed with a certificate that is"
        }
        return "$how on ${SpyList.SOURCE} ($listDate) as ${m.family}."
    }

    fun visibleNote(label: String): String =
        "$label is a family or parental monitoring app. It shows itself, but it can share things such as your location with other people. That is fine if you agreed to it."
}
