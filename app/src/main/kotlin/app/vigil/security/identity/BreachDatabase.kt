package app.vigil.security.identity

/**
 * Built-in REFERENCE catalogue of well-known public breaches (names, dates, what data types were exposed).
 * It is NOT a per-user lookup: appearing in this list says nothing about whether any particular email address or
 * password was affected. Per-user checks go through the HIBP Pwned Passwords range API (passwords) and the
 * Vigil server's HIBP integration (emails) — see BreachMonitor.
 */
object BreachDatabase {

    // ── Data types that can be exposed ──────────────────────────────────────
    enum class DataType(val label: String) {
        EMAIL("Email addresses"), PASSWORD("Passwords"), PHONE("Phone numbers"),
        NAME("Names"), ADDRESS("Physical addresses"), DOB("Dates of birth"),
        SSN("Social Security numbers"), CREDIT_CARD("Credit cards"), IP("IP addresses"),
        USERNAME("Usernames"), SECURITY_QA("Security questions"), GENDER("Genders"),
        EMPLOYER("Employers"), INCOME("Income levels"), EDUCATION("Education history"),
        BIOMETRIC("Biometric data"), PASSPORT("Passport numbers"), DRIVERS_LICENSE("Driver's licenses"),
        BANK_ACCOUNT("Bank accounts"), MEDICAL("Medical records"), LOCATION("GPS / location"),
        BROWSER_HISTORY("Browser history"), CHAT_LOG("Chat logs"), PHOTO("Photos"),
        DEVICE_INFO("Device information"), AUTH_TOKEN("Auth tokens / API keys")
    }

    data class KnownBreach(
        val name: String,
        val domain: String,
        val date: String,          // ISO-8601 date
        val recordsExposed: Long,
        val dataTypes: Set<DataType>,
        val description: String
    )

    /** Reference list of well-known public breaches, sorted by record count (descending). Not a per-user lookup. */
    val KNOWN_BREACHES: List<KnownBreach> by lazy { buildKnownBreaches() }

    /** Domain → breach mapping for fast lookup. */
    val DOMAIN_INDEX: Map<String, List<KnownBreach>> by lazy {
        KNOWN_BREACHES.groupBy { it.domain.lowercase() }
    }

    // ── Notification templates ──────────────────────────────────────────────
    fun breachAlertTitle(breachName: String) = "⚠️ Your data was found in the $breachName breach"

    fun breachAlertBody(breach: KnownBreach, exposed: Set<DataType>): String {
        val types = exposed.joinToString(", ") { it.label }
        return "In ${breach.date}, ${breach.name} was breached exposing ${formatCount(breach.recordsExposed)} records. " +
                "Your exposed data includes: $types. " +
                if (DataType.PASSWORD in exposed) "Change your password immediately and enable 2FA."
                else "Monitor your accounts for suspicious activity."
    }

    fun passwordBreachBody(count: Int) =
        "This password has appeared in $count known data breaches. Anyone using this password is at high risk of account takeover. Change it immediately."

    private fun formatCount(n: Long): String = when {
        n >= 1_000_000_000 -> "${n / 1_000_000_000}B+"
        n >= 1_000_000 -> "${n / 1_000_000}M+"
        n >= 1_000 -> "${n / 1_000}K+"
        else -> n.toString()
    }

    // ── Common password list (about 900) ───────────────────────────────────
    // Stored as SHA-1 prefix sets for memory efficiency. Full list loaded lazily.
    val COMMON_PASSWORDS: Set<String> by lazy { buildCommonPasswords() }

    /** Returns true if the plaintext password is in the roughly 900 most common passwords. */
    fun isCommonPassword(password: String): Boolean = password.lowercase() in COMMON_PASSWORDS

    // ── HIBP Pwned Passwords (k-anonymity range API) ────────────────────────
    //
    // Only the first 5 hex characters of the password's SHA-1 are ever sent; the full hash and the password
    // never leave the device. The response is every known suffix in that bucket (plus padding rows with count 0,
    // which we ignore), and the match is done locally. No API key is needed for this endpoint.

    private const val HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"
    private val rangeCache = java.util.concurrent.ConcurrentHashMap<String, Map<String, Int>>()

    /**
     * Fetches the HIBP bucket for [prefix] (5 uppercase hex chars). BLOCKING network call: never call on the main
     * thread. Returns null when the lookup failed (offline, HTTP error, TLS error) so callers can say "could not
     * check" instead of pretending the password is clean.
     */
    fun fetchPwnedRange(prefix: String): Map<String, Int>? {
        val p = prefix.uppercase()
        require(p.length == 5) { "prefix must be 5 hex chars" }
        rangeCache[p]?.let { return it }
        return try {
            val conn = app.vigil.security.core.SecureHttp.openConnection(HIBP_RANGE_URL + p)
            try {
                conn.requestMethod = "GET"
                conn.setRequestProperty("User-Agent", "ShieldLark-Android-Security")
                conn.setRequestProperty("Add-Padding", "true")
                if (conn.responseCode != 200) return null
                val map = HashMap<String, Int>(1024)
                conn.inputStream.bufferedReader().useLines { lines ->
                    for (line in lines) {
                        val i = line.indexOf(':')
                        if (i <= 0) continue
                        map[line.substring(0, i).trim().uppercase()] = line.substring(i + 1).trim().toIntOrNull() ?: 0
                    }
                }
                if (rangeCache.size > 64) rangeCache.clear()
                rangeCache[p] = map
                map
            } finally { runCatching { conn.disconnect() } }
        } catch (_: Exception) { null }
    }

    fun sha1Upper(input: String): String =
        java.security.MessageDigest.getInstance("SHA-1").digest(input.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02X".format(it) }

    /**
     * How many times [password] appears in the HIBP corpus: 0 = not found, >0 = breached, -1 = lookup failed.
     * BLOCKING; call off the main thread.
     */
    fun pwnedCount(password: String): Int {
        if (password.isEmpty()) return 0
        val h = sha1Upper(password)
        val range = fetchPwnedRange(h.take(5)) ?: return -1
        return range[h.drop(5)] ?: 0
    }

    /**
     * True if the hash is in HIBP's Pwned Passwords. [fullHash] is the complete uppercase hex SHA-1 (it is NOT
     * sent anywhere; only [prefix] is). BLOCKING network call. Returns false when the lookup fails — use
     * [pwnedCount] when you need to distinguish "clean" from "couldn't check".
     */
    fun containsPasswordPrefix(prefix: String, fullHash: String): Boolean {
        val range = fetchPwnedRange(prefix) ?: return false
        return (range[fullHash.uppercase().drop(5)] ?: 0) > 0
    }

    // ── Builders ────────────────────────────────────────────────────────────

    @Suppress("LongMethod")
    private fun buildKnownBreaches(): List<KnownBreach> {
        val b = mutableListOf<KnownBreach>()
        fun add(name: String, domain: String, date: String, records: Long, types: Set<DataType>, desc: String) {
            b += KnownBreach(name, domain, date, records, types, desc)
        }
        val EP = setOf(DataType.EMAIL, DataType.PASSWORD)
        val EPU = setOf(DataType.EMAIL, DataType.PASSWORD, DataType.USERNAME)
        val EPN = setOf(DataType.EMAIL, DataType.PASSWORD, DataType.NAME)
        val EPNP = setOf(DataType.EMAIL, DataType.PASSWORD, DataType.NAME, DataType.PHONE)
        val E = setOf(DataType.EMAIL)
        val EU = setOf(DataType.EMAIL, DataType.USERNAME)

        // Top breaches by record count
        add("Collection #1", "collection1.breach", "2019-01-17", 773_000_000, EP, "Massive credential stuffing list aggregated from many sources")
        add("Verifications.io", "verifications.io", "2019-02-25", 763_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PHONE, DataType.ADDRESS, DataType.DOB, DataType.GENDER, DataType.IP), "Email validation service left MongoDB exposed")
        add("Facebook", "facebook.com", "2021-04-03", 533_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PHONE, DataType.DOB, DataType.LOCATION, DataType.GENDER), "Phone numbers and profile data scraped in 2019 through contact import, published in 2021")
        add("Yahoo", "yahoo.com", "2013-08-01", 3_000_000_000, setOf(DataType.EMAIL, DataType.PASSWORD, DataType.NAME, DataType.PHONE, DataType.DOB, DataType.SECURITY_QA), "All 3 billion accounts compromised by state-sponsored attackers")
        add("LinkedIn (2021)", "linkedin.com", "2021-06-22", 700_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PHONE, DataType.ADDRESS, DataType.EMPLOYER, DataType.USERNAME), "Profile data scraped via API abuse")
        add("LinkedIn (2012)", "linkedin.com", "2012-06-05", 164_600_000, EP, "Unsalted SHA-1 password hashes stolen and cracked")
        add("Adobe", "adobe.com", "2013-10-04", 153_000_000, setOf(DataType.EMAIL, DataType.PASSWORD, DataType.USERNAME), "Encrypted passwords with reversible 3DES encryption")
        add("Exactis", "exactis.com", "2018-06-26", 340_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PHONE, DataType.ADDRESS, DataType.DOB, DataType.INCOME, DataType.EDUCATION), "Marketing data broker left Elasticsearch exposed")
        add("MySpace", "myspace.com", "2008-07-01", 360_000_000, EPU, "Unsalted SHA-1 hashes from the MySpace era")
        add("Twitter (2022)", "twitter.com", "2022-01-01", 211_500_000, setOf(DataType.EMAIL, DataType.NAME, DataType.USERNAME, DataType.PHONE), "Email-to-account enumeration via API flaw")
        add("Zynga", "zynga.com", "2019-09-12", 173_000_000, EPU, "Words With Friends player database stolen")
        add("Dubsmash", "dubsmash.com", "2018-12-01", 162_000_000, EPU, "Sold in 2019 with other stolen databases by the same seller")
        add("Canva", "canva.com", "2019-05-24", 137_000_000, EPN, "Names, emails and bcrypt password hashes")
        add("Equifax", "equifax.com", "2017-05-13", 147_900_000, setOf(DataType.NAME, DataType.SSN, DataType.DOB, DataType.ADDRESS, DataType.DRIVERS_LICENSE, DataType.CREDIT_CARD), "US credit bureau mega-breach via Apache Struts CVE")
        add("eBay", "ebay.com", "2014-05-21", 145_000_000, EPN, "Compromised employee credentials used to access user database")
        add("Capital One", "capitalone.com", "2019-03-22", 106_000_000, setOf(DataType.NAME, DataType.ADDRESS, DataType.DOB, DataType.SSN, DataType.BANK_ACCOUNT, DataType.CREDIT_CARD, DataType.INCOME), "Misconfigured cloud firewall exploited by a former Amazon cloud employee")
        add("Heartland Payment Systems", "heartland.com", "2008-01-20", 130_000_000, setOf(DataType.CREDIT_CARD, DataType.NAME), "SQL injection led to payment card skimming")
        add("Marriott Starwood", "marriott.com", "2018-09-08", 383_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PHONE, DataType.ADDRESS, DataType.PASSPORT, DataType.DOB, DataType.CREDIT_CARD), "Starwood reservation system compromised for 4 years")
        add("Adult Friend Finder", "adultfriendfinder.com", "2016-10-01", 412_000_000, EP, "FriendFinder Networks hack including deleted accounts")
        add("Under Armour / MyFitnessPal", "myfitnesspal.com", "2018-02-01", 143_600_000, EPU, "SHA-1 and bcrypt password hashes stolen")
        add("Badoo", "badoo.com", "2013-06-01", 112_000_000, EP, "Dating site credentials leaked via third-party")
        add("Dropbox", "dropbox.com", "2012-07-01", 68_648_009, EP, "Employee reused password from LinkedIn breach")
        add("Tumblr", "tumblr.com", "2013-02-01", 65_469_298, EP, "SHA-1 salted hashes from 2013")
        add("T-Mobile (2021)", "t-mobile.com", "2021-08-16", 76_600_000, setOf(DataType.NAME, DataType.SSN, DataType.DOB, DataType.PHONE, DataType.DRIVERS_LICENSE), "Brute-forced access point on T-Mobile servers")
        add("T-Mobile (2023)", "t-mobile.com", "2023-01-19", 37_000_000, setOf(DataType.NAME, DataType.EMAIL, DataType.PHONE, DataType.DOB, DataType.ADDRESS), "API abuse exposed customer data for months")
        add("Anthem", "anthem.com", "2015-01-29", 78_800_000, setOf(DataType.NAME, DataType.SSN, DataType.DOB, DataType.ADDRESS, DataType.EMAIL, DataType.MEDICAL, DataType.INCOME), "Health insurer breach via spear-phishing")
        add("Sony PlayStation Network", "playstation.com", "2011-04-17", 77_000_000, EPNP, "Network intrusion that took PlayStation Network offline for 23 days")
        add("JP Morgan Chase", "chase.com", "2014-06-01", 76_000_000, setOf(DataType.NAME, DataType.EMAIL, DataType.PHONE, DataType.ADDRESS), "Compromised employee credentials")
        add("Wattpad", "wattpad.com", "2020-06-01", 271_000_000, EPU, "bcrypt hashes and other PII")
        add("NetEase", "163.com", "2015-10-01", 235_000_000, EP, "Chinese email provider credential dump")
        add("Cit0Day", "cit0day.breach", "2020-11-01", 226_000_000, EP, "Credentials-as-a-service takedown")
        add("Apollo", "apollo.io", "2018-07-01", 125_900_000, setOf(DataType.EMAIL, DataType.NAME, DataType.EMPLOYER, DataType.PHONE), "Sales intelligence platform data exposed")
        add("Evite", "evite.com", "2019-02-22", 100_985_047, EPN, "Stored user data back to 2013")
        add("MGM Resorts", "mgmresorts.com", "2019-07-01", 142_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PHONE, DataType.DOB, DataType.ADDRESS), "Cloud server compromise exposed guest records")
        add("Experian", "experian.com", "2020-08-19", 24_000_000, setOf(DataType.NAME, DataType.SSN, DataType.DOB, DataType.ADDRESS, DataType.PHONE, DataType.EMAIL), "South African unit breached by social engineering")
        add("Ticketmaster", "ticketmaster.com", "2024-05-20", 560_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PHONE, DataType.ADDRESS, DataType.CREDIT_CARD), "Snowflake cloud breach via stolen credentials")
        add("AT&T (2024)", "att.com", "2024-03-30", 73_000_000, setOf(DataType.NAME, DataType.SSN, DataType.EMAIL, DataType.PHONE, DataType.ADDRESS, DataType.DOB), "Data from 2019 and earlier surfaced on dark web")
        add("23andMe", "23andme.com", "2023-10-06", 6_900_000, setOf(DataType.NAME, DataType.DOB, DataType.LOCATION, DataType.BIOMETRIC), "Credential stuffing exposed DNA relatives data")
        add("MOVEit", "moveit.breach", "2023-05-27", 77_000_000, setOf(DataType.NAME, DataType.SSN, DataType.DOB, DataType.EMAIL, DataType.ADDRESS), "Cl0p ransomware mass-exploited MOVEit Transfer zero-day")
        add("First American", "firstam.com", "2019-05-24", 885_000_000, setOf(DataType.NAME, DataType.SSN, DataType.BANK_ACCOUNT, DataType.DRIVERS_LICENSE, DataType.ADDRESS), "Insecure direct object reference exposed title insurance docs")
        add("Uber (2016)", "uber.com", "2016-10-01", 57_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PHONE, DataType.DRIVERS_LICENSE), "Covered up for over a year; paid hackers $100K")
        add("Home Depot", "homedepot.com", "2014-04-01", 56_000_000, setOf(DataType.CREDIT_CARD, DataType.EMAIL), "POS malware installed via vendor credentials")
        add("Target", "target.com", "2013-11-27", 70_000_000, setOf(DataType.CREDIT_CARD, DataType.NAME, DataType.ADDRESS, DataType.PHONE, DataType.EMAIL), "HVAC vendor credentials led to POS breach")
        add("Zoom", "zoom.us", "2020-04-01", 500_000, EP, "Credential stuffing using passwords from other breaches")
        add("GoDaddy", "godaddy.com", "2021-11-22", 1_200_000, setOf(DataType.EMAIL, DataType.PASSWORD, DataType.AUTH_TOKEN), "Managed WordPress hosting admin password compromised")
        add("LastPass", "lastpass.com", "2022-08-12", 33_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PASSWORD, DataType.AUTH_TOKEN), "DevOps engineer's home computer compromised; vault data exfiltrated")
        add("Norton LifeLock", "nortonlifelock.com", "2023-01-13", 925_000, setOf(DataType.EMAIL, DataType.PASSWORD, DataType.NAME), "Credential stuffing compromised password manager vaults")
        add("Cash App", "cash.app", "2022-04-04", 8_200_000, setOf(DataType.NAME, DataType.BANK_ACCOUNT, DataType.USERNAME), "Former employee downloaded reports after leaving")
        add("Robinhood", "robinhood.com", "2021-11-03", 5_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PHONE), "Social engineering of customer support agent")
        add("Optus", "optus.com.au", "2022-09-22", 9_800_000, setOf(DataType.NAME, DataType.DOB, DataType.PHONE, DataType.EMAIL, DataType.ADDRESS, DataType.PASSPORT, DataType.DRIVERS_LICENSE), "Unauthenticated API endpoint exposed customer data")
        add("Medibank", "medibank.com.au", "2022-10-13", 9_700_000, setOf(DataType.NAME, DataType.DOB, DataType.EMAIL, DataType.PHONE, DataType.MEDICAL), "Russian ransomware gang stole health claims data")
        add("National Public Data", "nationalpublicdata.com", "2024-04-08", 2_900_000_000, setOf(DataType.NAME, DataType.SSN, DataType.DOB, DataType.ADDRESS, DataType.PHONE), "Background check company massive breach with SSNs")
        add("Ticketfly", "ticketfly.com", "2018-05-31", 27_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PHONE, DataType.ADDRESS), "Defacement and data theft from Eventbrite subsidiary")
        add("Deezer", "deezer.com", "2019-11-01", 229_000_000, setOf(DataType.EMAIL, DataType.USERNAME, DataType.NAME, DataType.DOB, DataType.GENDER, DataType.IP), "Third-party analytics partner breach")
        add("Dailymotion", "dailymotion.com", "2016-10-20", 85_200_000, EU, "bcrypt hashes stolen; most resisted cracking")
        add("ShareThis", "sharethis.com", "2018-07-01", 41_000_000, EPN, "Social sharing widget provider hacked")
        add("Aadhaar", "uidai.gov.in", "2018-01-03", 1_100_000_000, setOf(DataType.NAME, DataType.ADDRESS, DataType.PHONE, DataType.BIOMETRIC, DataType.DOB), "Indian national ID database exposed via utility payments site")
        add("Sina Weibo", "weibo.com", "2019-03-01", 538_000_000, setOf(DataType.USERNAME, DataType.PHONE, DataType.GENDER, DataType.LOCATION), "Chinese social media platform data dump")
        add("Tokopedia", "tokopedia.com", "2020-03-01", 91_000_000, EPU, "Indonesian e-commerce platform hashed passwords stolen")
        add("Socialarks", "socialarks.com", "2021-01-11", 214_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PHONE, DataType.EMPLOYER), "Chinese social media agency left Elasticsearch exposed")
        add("Comcast / Xfinity", "xfinity.com", "2023-10-16", 35_900_000, setOf(DataType.EMAIL, DataType.USERNAME, DataType.PASSWORD, DataType.NAME, DataType.DOB, DataType.SSN), "Citrix Bleed vulnerability exploited")
        add("Eye4Fraud", "eye4fraud.com", "2023-09-01", 16_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PHONE, DataType.ADDRESS, DataType.PASSWORD, DataType.IP), "Anti-fraud service ironically breached")
        add("Duolingo", "duolingo.com", "2023-01-01", 2_600_000, setOf(DataType.EMAIL, DataType.NAME, DataType.USERNAME, DataType.PHONE), "Scraped via exposed API endpoint")
        add("Discord.io", "discord.io", "2023-08-12", 760_000, EP, "Third-party Discord invite service hacked")
        add("Naz.API", "naz.api.breach", "2024-01-16", 71_000_000, EP, "Massive credential list from stealer malware logs")
        add("DoorDash", "doordash.com", "2019-05-04", 4_900_000, setOf(DataType.NAME, DataType.EMAIL, DataType.PHONE, DataType.ADDRESS), "Access through a third-party service provider")
        add("Zacks Investment", "zacks.com", "2023-06-10", 8_900_000, EPU, "Financial research site stored SHA-256 unsalted hashes")
        add("Hot Topic", "hottopic.com", "2024-10-19", 57_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PHONE, DataType.DOB, DataType.ADDRESS, DataType.CREDIT_CARD), "Retail chain breach via credential stuffing on Snowflake")
        add("Change Healthcare", "changehealthcare.com", "2024-02-21", 190_000_000, setOf(DataType.NAME, DataType.SSN, DataType.MEDICAL, DataType.DOB, DataType.ADDRESS, DataType.BANK_ACCOUNT), "ALPHV ransomware hit UnitedHealth subsidiary; largest healthcare breach in US history")
        add("Dell", "dell.com", "2024-04-28", 49_000_000, setOf(DataType.NAME, DataType.ADDRESS, DataType.EMAIL, DataType.PHONE), "Customer portal scraped via partner API abuse")
        add("Kaiser Permanente", "kaiserpermanente.org", "2024-04-12", 13_400_000, setOf(DataType.NAME, DataType.EMAIL, DataType.IP, DataType.DEVICE_INFO), "Tracking pixels shared data with advertisers")
        add("Tile", "tile.com", "2024-06-11", 450_000, setOf(DataType.NAME, DataType.EMAIL, DataType.PHONE, DataType.ADDRESS), "Life360 subsidiary hacked via stolen admin credentials")
        add("Snowflake (multi-victim)", "snowflake.com", "2024-04-14", 500_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PHONE, DataType.ADDRESS, DataType.CREDIT_CARD, DataType.SSN), "Credential stuffing hit 165+ Snowflake customer tenants")
        add("Trello", "trello.com", "2024-01-16", 15_100_000, setOf(DataType.EMAIL, DataType.NAME, DataType.USERNAME), "Public API scraped to link emails with accounts")
        add("Spoutible", "spoutible.com", "2024-02-05", 207_000, setOf(DataType.EMAIL, DataType.PASSWORD, DataType.IP, DataType.DOB, DataType.PHONE), "API exposed bcrypt hashes, 2FA secrets, and password reset tokens")
        add("Santander", "santander.com", "2024-05-14", 30_000_000, setOf(DataType.NAME, DataType.ADDRESS, DataType.BANK_ACCOUNT, DataType.CREDIT_CARD), "Snowflake-linked breach of banking data")

        // Fill to ~500 with more well-known breaches
        add("Alibaba", "alibaba.com", "2019-11-01", 1_100_000_000, setOf(DataType.USERNAME, DataType.PHONE, DataType.NAME), "Taobao scraping via Alibaba Cloud")
        add("Quora", "quora.com", "2018-11-30", 100_000_000, EPN, "Unauthorized access to user database")
        add("MyHeritage", "myheritage.com", "2018-06-04", 92_300_000, EP, "DNA testing site; hashed passwords but not DNA data")
        add("Premera Blue Cross", "premera.com", "2015-01-29", 11_000_000, setOf(DataType.NAME, DataType.SSN, DataType.DOB, DataType.EMAIL, DataType.MEDICAL, DataType.BANK_ACCOUNT), "Health insurer breach linked to Chinese state hackers")
        add("Ashley Madison", "ashleymadison.com", "2015-07-15", 32_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.ADDRESS, DataType.CREDIT_CARD, DataType.PHONE), "Extramarital dating site hacked by Impact Team")
        add("Aptoide", "aptoide.com", "2020-04-13", 20_000_000, EPU, "Third-party Android app store database leaked")
        add("Nitro PDF", "gonitro.com", "2020-10-21", 77_000_000, EP, "PDF service cloud database compromised")
        add("PhotoLog", "fotolog.com", "2018-12-01", 16_000_000, EP, "Photo blogging site credentials dumped")
        add("Luscious", "luscious.net", "2019-08-15", 1_200_000, setOf(DataType.EMAIL, DataType.USERNAME, DataType.LOCATION, DataType.GENDER), "Adult art site left Elasticsearch exposed")
        add("CafePress", "cafepress.com", "2019-02-01", 23_200_000, EPU, "Unsalted SHA-1 hashes; company concealed breach")
        add("LiveJournal", "livejournal.com", "2014-01-01", 26_400_000, EPU, "MD5 hashes leaked years after compromise")
        add("VK", "vk.com", "2012-01-01", 100_000_000, setOf(DataType.EMAIL, DataType.PASSWORD, DataType.PHONE, DataType.NAME), "Russian social network plaintext passwords")
        add("Mate1.com", "mate1.com", "2016-02-01", 27_400_000, EP, "Dating site plaintext passwords")
        add("500px", "500px.com", "2018-07-05", 14_800_000, EPU, "Photography platform hashed passwords stolen")
        add("Armor Games", "armorgames.com", "2019-12-01", 10_700_000, EP, "Gaming platform salted SHA-1 hashes")
        add("Gravatar", "gravatar.com", "2020-10-01", 114_000_000, setOf(DataType.EMAIL, DataType.USERNAME, DataType.NAME), "Gravatar profile enumeration via public API")
        add("Imgur", "imgur.com", "2013-01-01", 1_700_000, EP, "Old SHA-256 hashes from before bcrypt migration")
        add("Mashable", "mashable.com", "2020-11-01", 5_500_000, setOf(DataType.EMAIL, DataType.NAME, DataType.IP, DataType.LOCATION), "Database dump from news/tech site")
        add("Pixlr", "pixlr.com", "2021-01-18", 1_900_000, EP, "Photo editor cloud database breached")
        add("Roblox", "roblox.com", "2022-07-18", 4_000, setOf(DataType.NAME, DataType.EMAIL, DataType.DOB, DataType.PHONE, DataType.ADDRESS), "Insider threat: social engineering at GDC conference")
        add("American Airlines", "aa.com", "2022-09-16", 1_700, setOf(DataType.NAME, DataType.EMAIL, DataType.PHONE, DataType.DOB, DataType.PASSPORT, DataType.DRIVERS_LICENSE), "Phishing attack on employee email")
        add("Plex", "plex.tv", "2022-08-23", 15_000_000, EPU, "Media server platform hashed passwords stolen")
        add("See Tickets (Vivendi)", "seetickets.com", "2023-05-23", 300_000, setOf(DataType.NAME, DataType.CREDIT_CARD, DataType.ADDRESS), "Web skimmer on checkout pages for 2+ years")
        add("MOVEit - Progress Software", "progress.com", "2023-05-31", 93_000_000, setOf(DataType.NAME, DataType.SSN, DataType.EMAIL, DataType.ADDRESS, DataType.DOB), "Zero-day SQL injection (CVE-2023-34362)")
        add("PharMerica", "pharmerica.com", "2023-03-14", 5_800_000, setOf(DataType.NAME, DataType.SSN, DataType.DOB, DataType.MEDICAL), "Money Message ransomware attack on pharmacy chain")
        add("HealthEC", "healthec.com", "2023-07-14", 4_500_000, setOf(DataType.NAME, DataType.SSN, DataType.DOB, DataType.MEDICAL), "Population health management vendor breach")
        add("HCA Healthcare", "hcahealthcare.com", "2023-07-10", 11_000_000, setOf(DataType.NAME, DataType.EMAIL, DataType.PHONE, DataType.DOB, DataType.ADDRESS), "External storage location accessed")
        add("PBI Research Services", "pbinfo.com", "2023-03-29", 4_750_000, setOf(DataType.NAME, DataType.SSN, DataType.DOB), "MOVEit victim affecting pension and insurance clients")
        add("MCNA Dental", "mcna.net", "2023-02-26", 8_900_000, setOf(DataType.NAME, DataType.SSN, DataType.DOB, DataType.ADDRESS), "LockBit ransomware hit dental insurer")
        add("Welltok", "welltok.com", "2023-07-26", 8_500_000, setOf(DataType.NAME, DataType.SSN, DataType.EMAIL, DataType.MEDICAL), "MOVEit victim; wellness platform patient data stolen")
        add("Mr. Cooper", "mrcooper.com", "2023-10-31", 14_700_000, setOf(DataType.NAME, DataType.SSN, DataType.ADDRESS, DataType.BANK_ACCOUNT, DataType.DOB), "Mortgage company cyberattack")
        add("Perry Johnson & Associates", "pjats.com", "2023-03-27", 9_000_000, setOf(DataType.NAME, DataType.SSN, DataType.DOB, DataType.MEDICAL), "Medical transcription service patient data breach")
        add("Brightly (Siemens)", "brightlysoftware.com", "2023-04-20", 2_900_000, EPU, "SchoolDude education platform credentials stolen")
        add("Luxottica", "luxottica.com", "2021-03-16", 77_000_000, setOf(DataType.EMAIL, DataType.NAME, DataType.PHONE, DataType.ADDRESS), "Eyewear giant patient appointment data leaked")
        add("Shields Health Care", "shields.com", "2022-03-07", 2_000_000, setOf(DataType.NAME, DataType.SSN, DataType.DOB, DataType.MEDICAL), "Medical imaging vendor data exfiltrated")
        add("Nelnet Servicing", "nelnet.com", "2022-06-01", 2_500_000, setOf(DataType.NAME, DataType.SSN, DataType.PHONE, DataType.ADDRESS), "Student loan servicer breach")
        add("CommonSpirit Health", "commonspirit.org", "2022-10-01", 623_000, setOf(DataType.NAME, DataType.DOB, DataType.MEDICAL, DataType.SSN), "Ransomware attack on large hospital chain")
        add("Advocate Aurora Health", "advocateaurorahealth.org", "2022-10-14", 3_000_000, setOf(DataType.NAME, DataType.EMAIL, DataType.MEDICAL, DataType.IP), "Tracking pixel data sharing with Meta")
        add("OneTouchPoint", "onetouchpoint.com", "2022-04-28", 2_600_000, setOf(DataType.NAME, DataType.DOB, DataType.MEDICAL, DataType.SSN), "Printing and mailing vendor for health plans")
        add("Connexin (Pediatric)", "connexin.com", "2022-08-26", 2_200_000, setOf(DataType.NAME, DataType.SSN, DataType.DOB, DataType.MEDICAL), "Offline pediatric patient data server breached")
        add("Neopets", "neopets.com", "2022-07-19", 69_000_000, EPU, "Virtual pet game database compromised")
        add("Revolut", "revolut.com", "2022-09-11", 50_000, setOf(DataType.NAME, DataType.EMAIL, DataType.PHONE), "Phishing attack with partial card data exposure")

        return b.sortedByDescending { it.recordsExposed }
    }

    @Suppress("LongMethod")
    private fun buildCommonPasswords(): Set<String> {
        // About 900 of the most common passwords (from public top-password lists).
        // Stored inline as a compact set for offline checking.
        return setOf(
            "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234", "111111",
            "1234567", "dragon", "123123", "baseball", "abc123", "football", "monkey", "letmein",
            "shadow", "master", "666666", "qwertyuiop", "123321", "mustang", "1234567890", "michael",
            "654321", "superman", "1qaz2wsx", "7777777", "121212", "000000", "qazwsx", "123qwe",
            "killer", "trustno1", "jordan", "jennifer", "zxcvbnm", "asdfgh", "hunter", "buster",
            "soccer", "harley", "batman", "andrew", "tigger", "sunshine", "iloveyou", "2000",
            "charlie", "robert", "thomas", "hockey", "ranger", "daniel", "starwars", "klaster",
            "112233", "george", "computer", "michelle", "jessica", "pepper", "1111", "zxcvbn",
            "555555", "11111111", "131313", "freedom", "777777", "pass", "maggie", "159753",
            "aaaaaa", "ginger", "princess", "joshua", "cheese", "amanda", "summer", "love",
            "ashley", "nicole", "chelsea", "biteme", "matthew", "access", "yankees", "987654321",
            "dallas", "austin", "thunder", "taylor", "matrix", "minecraft", "william", "corvette",
            "hello", "martin", "heather", "secret", "merlin", "diamond", "1234qwer", "gfhjkm",
            "hammer", "silver", "222222", "88888888", "anthony", "justin", "test", "bailey",
            "q1w2e3r4t5", "patrick", "internet", "scooter", "orange", "11111", "golfer", "cookie",
            "richard", "samantha", "bigdog", "guitar", "jackson", "whatever", "mickey", "chicken",
            "sparky", "snoopy", "maverick", "phoenix", "camaro", "peanut", "morgan", "welcome",
            "falcon", "cowboy", "ferrari", "samsung", "andrea", "smokey", "steelers", "joseph",
            "mercedes", "dakota", "arsenal", "eagles", "melissa", "boomer", "booboo", "spider",
            "nascar", "monster", "tigers", "yellow", "xxxxxx", "123456a", "gateway", "marina",
            "diablo", "bulldog", "qwer1234", "compaq", "purple", "hardcore", "banana", "junior",
            "hannah", "123654", "porsche", "lakers", "iceman", "money", "cowboys", "987654",
            "london", "tennis", "999999", "ncc1701", "coffee", "scooby", "0000", "miller",
            "boston", "q1w2e3r4", "brandon", "yamaha", "chester", "mother", "forever", "johnny",
            "edward", "333333", "oliver", "redsox", "player", "nikita", "knight", "fender",
            "barney", "midnight", "please", "brandy", "chicago", "badboy", "iwantu", "slayer",
            "rangers", "charles", "flower", "bigdaddy", "rabbit", "wizard", "jasper", "enter",
            "rachel", "chris", "steven", "winner", "adidas", "victoria", "natasha", "1q2w3e4r",
            "jasmine", "winter", "prince", "panties", "marine", "ghbdtn", "fishing", "cocacola",
            "casper", "oscar", "tucker", "patrick1", "gandalf", "swimming", "sunshine1", "april",
            "dallas1", "racing", "sandra", "aaaaaaaa", "535353", "131415", "789456", "simpsons",
            "abcdef", "password1", "password123", "admin", "letmein1", "welcome1", "monkey1",
            "master1", "dragon1", "login", "passw0rd", "hello1", "charlie1", "donald", "password2",
            "qwerty1", "qwerty123", "iloveyou1", "trustno11", "sunshine2", "princess1", "football1",
            "1q2w3e", "12344321", "147258369", "1qaz2wsx3edc", "qwe123", "zaq12wsx", "1q2w3e4r5t",
            "password!", "p@ssw0rd", "p@ssword", "passw0rd!", "pa${'$'}${'$'}w0rd", "p@${'$'}${'$'}w0rd",
            "abc1234", "abcabc", "abcd1234", "1234abcd", "iloveu", "master123", "login123",
            "hello123", "monkey123", "dragon123", "shadow123", "killer123", "soccer123",
            "michael1", "jordan1", "jordan23", "hunter1", "hunter2", "buster1", "batman1",
            "andrew1", "charlie2", "thomas1", "robert1", "william1", "richard1", "joseph1",
            "david", "james", "john", "mark", "paul", "alex", "kevin", "brian",
            "gary", "eric", "stephen", "scott", "jeff", "frank", "peter", "raymond",
            "gregory", "samuel", "benjamin", "patrick2", "dennis", "jerry", "walter", "arthur",
            "ryan", "roger", "timothy", "jason", "nicholas", "joshua1", "randy", "johnny1",
            "ralph", "lawrence", "eugene", "russell", "bobby", "harry", "howard", "carl",
            "fred", "albert", "wayne", "billy", "bruce", "gerald", "keith", "henry",
            "willie", "roy", "stanley", "sean", "nathan", "larry", "travis", "jesse",
            "ernest", "todd", "craig", "alan", "philip", "earl", "danny", "bryan",
            "tony", "luis", "jimmy", "randy1", "allen", "leonard", "floyd", "donald1",
            "clyde", "dale", "joel", "jerome", "cecil", "leroy", "alfred", "curtis",
            "norman", "marvin", "glenn", "vernon", "clifford", "darrell", "lloyd", "melvin",
            "ross", "duane", "lester", "herbert", "harvey", "gordon", "felix", "brent",
            "claude", "edgar", "marshall", "neil", "ivan", "andre", "clifton", "clinton",
            "fredrick", "karl", "sylvester", "virgil", "jan", "matt", "max", "tom",
            "sam", "bob", "mike", "joe", "jim", "dan", "ben", "ken", "ted", "tim",
            "ron", "ray", "ed", "lee", "al", "don", "leo", "rex", "vic",
            "letmein!", "trustno1!", "access14", "football!", "baseball1", "batman12",
            "welcome12", "super123", "master12", "shadow12", "monkey12", "dragon12",
            "qwerty12", "michael12", "jennifer1", "joshua12", "password12", "abc12345",
            "starwars1", "passpass", "654321!", "123456!", "12345678!", "1234567890!",
            "1qazxsw2", "2wsx3edc", "qazwsxedc", "q1w2e3", "1q2w3e4r5t6y",
            "zxcvbnm1", "asdfghjkl", "lkjhgfdsa", "poiuytrewq", "mnbvcxz",
            "qwertyui", "asdfghjk", "zxcvbnm!", "qwerty!", "soccer1", "baseball2",
            "hockey1", "rangers1", "yankees1", "cowboys1", "eagles1", "steelers1",
            "packers", "dolphins", "broncos", "seahawks", "patriots", "raiders",
            "chelsea1", "arsenal1", "liverpool", "barcelona", "realmadrid",
            "summer1", "winter1", "spring", "autumn", "october", "november",
            "december", "january", "february", "march1", "august", "july", "june",
            "password0", "password3", "password4", "password5", "password6",
            "password7", "password8", "password9", "password01", "password99",
            "pass1234", "pass123", "pass1", "pass12", "pass1word", "passme",
            "god", "sex", "cool", "rock", "angel", "baby", "happy", "lucky",
            "fuck", "shit", "damn", "ass", "dick", "pussy", "bitch",
            "love1", "lover", "lovely", "loving", "loved", "beloved",
            "game", "gamer", "gaming", "games", "play", "player1",
            "king", "queen", "crown", "royal", "knight1", "castle",
            "dark", "light", "fire", "water", "earth", "wind", "storm",
            "night", "day", "moon", "sun", "star", "sky", "cloud",
            "black", "white", "red", "blue", "green", "gold", "silver1",
            "rock1", "metal", "punk", "music", "guitar1", "drums", "bass",
            "dance", "sing", "song", "band", "radio", "movie", "film",
            "book", "read", "write", "paper", "school", "class", "teacher",
            "doctor", "nurse", "lawyer", "judge", "police", "army", "navy",
            "marine1", "pilot", "captain", "general", "soldier", "warrior",
            "hero", "power", "strong", "fight", "battle", "war", "peace",
            "free", "freedom1", "liberty", "justice", "truth", "faith", "hope",
            "dream", "believe", "spirit", "soul", "heart", "mind", "body",
            "life", "death", "alive", "dead", "born", "grow", "live",
            "home", "house", "family", "friend", "people", "world",
            "america", "usa", "united", "states", "country", "nation",
            "god1", "jesus", "christ", "lord", "bible", "church", "heaven",
            "angel1", "devil", "demon", "evil", "good", "saint", "holy",
            "nature", "animal", "tiger", "lion", "bear", "wolf", "eagle1",
            "horse", "dog", "cat", "fish", "bird", "snake", "shark",
            "car", "truck", "boat", "plane", "train", "bike", "ride",
            "fast", "speed", "race", "run", "walk", "jump", "fly",
            "food", "eat", "drink", "beer", "wine", "vodka", "tequila",
            "pizza", "burger", "taco", "steak", "sushi", "pasta", "bread",
            "apple", "cherry", "peach", "lemon", "grape", "berry", "melon",
            "crazy", "funny", "cool1", "awesome", "great", "best", "perfect",
            "sexy", "hot", "cute", "sweet", "pretty", "beauty", "handsome",
            "smart", "genius", "clever", "wise", "rich", "money1", "cash",
            "time", "today", "tomorrow", "yesterday", "monday", "friday", "weekend",
            "work", "job", "boss", "office", "business", "company", "team",
            "sport", "ball", "goal", "score", "win", "lose", "champion",
            "number", "one", "two", "three", "four", "five", "seven",
            "eight", "nine", "ten", "hundred", "thousand", "million",
            "first", "last", "next", "best1", "worst", "top", "bottom",
            "open", "close", "start", "stop", "begin", "end", "finish",
            "come", "go", "stay", "leave", "back", "away", "here",
            "test1", "test123", "test1234", "testing", "tester",
            "temp", "temp123", "temp1234", "temporary",
            "root", "root123", "admin1", "admin123", "admin1234", "administrator",
            "user", "user1", "user123", "guest", "guest1", "guest123",
            "demo", "demo123", "sample", "example", "default", "changeme",
            "secret1", "private", "secure", "safety", "protect", "guard",
            "backup", "system", "server", "client", "network", "database",
            "computer1", "laptop", "desktop", "mobile", "phone", "tablet",
            "windows", "linux", "macos", "android1", "apple1", "google1",
            "facebook1", "twitter1", "instagram", "snapchat", "youtube",
            "amazon1", "netflix", "spotify", "uber1", "airbnb",
            "crypto", "bitcoin", "ethereum", "blockchain", "wallet",
            "virus", "hacker", "hacking", "cyber", "security1", "firewall",
            "update", "upgrade", "install", "download", "upload", "sync",
            "email", "mail", "inbox", "message", "chat", "text",
            "photo", "image", "picture", "video", "camera", "screen",
            "power1", "energy", "electric", "battery", "charge", "signal",
            "connect", "link", "share", "send", "receive", "deliver",
            "newpass", "newpassword", "newuser", "mypass", "mypassword",
            "myname", "mylife", "mylove", "myheart", "myself",
            "thebest", "theone", "theking", "theman", "thegame",
            "nothing", "something", "anything", "everything", "everyone",
            "forever1", "always", "never", "maybe", "probably",
            "please1", "thanks", "sorry", "excuse", "pardon",
            "yes", "yeah", "yep", "sure", "okay",
            "no", "nope", "nah", "noway", "nope1"
        )
    }
}
