package app.vigil.security.vault

import app.vigil.security.autofill.SiteHosts
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Reads the CSV files other password managers export. Pure text in, items out: no files, no network, nothing logged.
 * Problems are reported by line number and column name only, never with a value from the file.
 */
object VaultImport {
    enum class Source(val label: String) {
        GOOGLE("Google Password Manager or a Chrome-based browser"), FIREFOX("Firefox"), APPLE("Apple Passwords"), BITWARDEN("Bitwarden"),
        ONEPASSWORD("1Password"), LASTPASS("LastPass"), DASHLANE("Dashlane"), KEEPASSXC("KeePassXC"), PROTON("Proton Pass"), NORDPASS("NordPass"),
        KEEPER("Keeper"), OTHER("Another password manager"),
    }
    enum class Kind { LOGIN, CARD, NOTE }

    /** [fields] uses the vault's own field names. [toString] hides everything because it holds passwords. */
    class Entry(val kind: Kind, val title: String, val fields: Map<String, String>, val notes: String, val favorite: Boolean) {
        override fun toString() = "Entry(hidden)"
        /** Two entries with the same key are the same thing saved twice. A different password makes a different key. */
        val key: List<String> get() = keyOf(kind, title, fields, notes)
    }

    sealed interface Result
    class Parsed(
        val source: Source, val entries: List<Entry>,
        /** Lines that could not be read, as numbered in the file. */
        val unreadableLines: List<Int>,
        /** Rows with neither a user name, a password nor a note. */
        val emptyRows: Int,
        /** Columns that held something Vigil has no place for, such as folders. */
        val notCarried: List<String>,
    ) : Result
    class Failed(val problem: Problem) : Result
    enum class Problem { EMPTY, BROKEN_QUOTES, NOT_RECOGNIZED, TOO_MANY_ROWS }

    const val MAX_ROWS = 20_000

    fun keyOf(kind: Kind, title: String, fields: Map<String, String>, notes: String): List<String> = when (kind) {
        Kind.LOGIN -> listOf("login", SiteHosts.hostOf(fields["url"]) ?: fields["url"].orEmpty().ifEmpty { fields["android_package"].orEmpty().ifEmpty { title.trim().lowercase() } },
            (fields["username"] ?: fields["email"]).orEmpty().trim().lowercase(), fields["password"].orEmpty())
        Kind.CARD -> listOf("card", fields["number"].orEmpty().filter { it.isDigit() }, fields["expiry"].orEmpty())
        Kind.NOTE -> listOf("note", title.trim(), notes.trim())
    }

    /** @param asKeeper the person said this is a Keeper export, which has no line of column names and so cannot be recognized. */
    fun parse(text: String, asKeeper: Boolean = false): Result {
        val body = text.removePrefix("\uFEFF")
        if (body.isBlank()) return Failed(Problem.EMPTY)
        val rows = Csv.read(body) ?: return Failed(Problem.BROKEN_QUOTES)
        if (rows.isEmpty()) return Failed(Problem.EMPTY)
        if (rows.size > MAX_ROWS) return Failed(Problem.TOO_MANY_ROWS)
        if (asKeeper) return keeper(rows)

        val header = rows.first().cells.map { it.trim().lowercase() }
        val source = detect(header) ?: return Failed(Problem.NOT_RECOGNIZED)
        val entries = ArrayList<Entry>(); val bad = ArrayList<Int>(); var empty = 0
        val dropped = LinkedHashSet<String>()
        for (row in rows.drop(1)) {
            // Too many cells means a comma was not quoted, and then a password may sit in the wrong column. Fewer is only missing empty ends.
            if (row.cells.size > header.size && row.cells.drop(header.size).any { it.isNotBlank() }) { bad += row.line; continue }
            val r = Row(header.indices.associate { header[it] to row.cells.getOrElse(it) { "" } })
            val e = entry(source, r)
            if (e == null) empty++ else {
                entries += e
                header.filterTo(dropped) { it !in r.used && it !in HOUSEKEEPING && !r.peek(it).isNullOrBlank() && r.peek(it) !in setOf("0", "false") }
            }
        }
        return Parsed(source, entries.distinctBy { it.key }, bad, empty, dropped.map { name -> rows.first().cells[header.indexOf(name)].trim() })
    }

    /** Columns that are bookkeeping of the other app, not something a person typed. */
    private val HOUSEKEEPING = setOf("guid", "httprealm", "formactionorigin", "timecreated", "timelastused", "createtime", "modifytime", "icon", "last modified", "created", "reprompt", "autofillurls", "type")

    private fun detect(h: List<String>): Source? {
        fun has(vararg c: String) = c.all { it in h }
        return when {
            has("login_uri", "login_password") -> Source.BITWARDEN
            has("cc_number", "account_name") || has("username", "username2", "password") -> Source.DASHLANE
            h == listOf("title", "note") -> Source.DASHLANE
            has("url", "password", "httprealm") -> Source.FIREFOX
            has("url", "password", "extra", "grouping") -> Source.LASTPASS
            has("name", "password", "cardnumber", "cardholdername") -> Source.NORDPASS
            has("type", "name", "password", "vault") -> Source.PROTON
            has("group", "title", "username", "password") -> Source.KEEPASSXC
            has("title", "password", "archived") || has("title", "password", "tags") -> Source.ONEPASSWORD
            has("title", "url", "password", "otpauth") -> Source.APPLE
            has("name", "url", "username", "password") -> Source.GOOGLE
            has("password") && h.any { it in URL || it in USER } -> Source.OTHER
            else -> null
        }
    }

    private val TITLE = listOf("title", "name")
    private val URL = listOf("url", "login_uri", "website", "web site", "website address", "uri")
    private val USER = listOf("username", "login_username", "user name", "login", "user")
    private val PASSWORD = listOf("password", "login_password")
    private val NOTES = listOf("notes", "note", "extra", "comments")
    private val TOTP = listOf("totp", "login_totp", "otpauth", "otpurl", "otpsecret")
    private val FAVORITE = listOf("favorite", "fav")

    private class Row(private val cells: Map<String, String>) {
        val used = HashSet<String>()
        fun peek(name: String): String? = cells[name]
        fun raw(names: List<String>): String { var v = ""; for (n in names) { val c = cells[n] ?: continue; used += n; if (v.isEmpty()) v = c }; return v }
        fun text(vararg names: String) = raw(names.toList()).trim()
        fun leftovers() = cells.filter { (k, v) -> k !in used && v.isNotBlank() }.also { used += it.keys }
    }

    private fun entry(source: Source, r: Row): Entry? {
        val favorite = r.raw(FAVORITE).trim().lowercase() in setOf("1", "true", "yes")
        val type = r.peek("type")?.trim()?.lowercase().orEmpty()
        when (source) {
            Source.BITWARDEN -> if (type == "note") return note(r, favorite)
            Source.LASTPASS -> if (r.peek("url")?.trim() == "http://sn") { r.raw(URL); return note(r, favorite) }
            Source.DASHLANE -> when {
                r.peek("cc_number") != null -> {
                    if (type != "payment_card" && type != "credit_card") return everything(r, favorite)
                    val title = r.text("name"); val holder = r.text("account_holder", "account_name")
                    return card(title.ifEmpty { holder }, holder, r.text("cc_number"), r.text("expiration_month") + "/" + r.text("expiration_year"), r.text("code"), "", "", favorite)
                }
                r.peek("password") == null -> return note(r, favorite)
            }
            Source.NORDPASS -> when (type) {
                "credit_card" -> return card(r.raw(TITLE), r.text("cardholdername"), r.text("cardnumber"), r.text("expirydate"), r.text("cvc"), r.text("zipcode"), r.raw(NOTES), favorite)
                "note" -> return note(r, favorite)
                "password", "" -> Unit
                else -> return everything(r, favorite)
            }
            Source.PROTON -> when (type) {
                "creditcard" -> protonCard(r, favorite)?.let { return it } ?: return everything(r, favorite)
                "note" -> return note(r, favorite)
                "login", "" -> Unit
                else -> return everything(r, favorite)
            }
            else -> Unit
        }
        return login(source, r, favorite)
    }

    private fun login(source: Source, r: Row, favorite: Boolean): Entry? {
        val notes = ArrayList<String>()
        r.raw(NOTES).trimEnd().takeIf { it.isNotBlank() }?.let { notes += it }
        val urls = splitUrls(source, r.raw(URL).trim())
        val extraUrls = r.text("additional_urls").takeIf { it.startsWith("[") }?.let { jsonStrings(it) }.orEmpty()
        val all = (urls + extraUrls).map { it.trim() }.filter { it.isNotEmpty() && it != "http://" && it != "https://" }.distinct()
        val apps = all.mapNotNull(::packageOf)
        val sites = all.filter { packageOf(it) == null }
        val user = r.raw(USER).trim(); val email = r.text("email")
        val password = r.raw(PASSWORD)   // spaces can be part of a password, so it is never trimmed
        val totp = r.raw(TOTP).trim()
        val fields = LinkedHashMap<String, String>()
        sites.firstOrNull()?.let { fields["url"] = it }
        apps.firstOrNull()?.let { fields["android_package"] = it }
        if (user.isNotEmpty()) fields["username"] = user
        if (email.isNotEmpty() && email != user) fields["email"] = email
        if (password.isNotEmpty()) fields["password"] = password
        if (totp.isNotEmpty()) fields["totp_secret"] = totp
        if (source == Source.FIREFOX) r.text("timepasswordchanged").takeIf { t -> t.isNotEmpty() && t.all { it.isDigit() } }?.let { fields["pw_changed"] = it }
        if (sites.size > 1) notes += "Other websites: " + sites.drop(1).joinToString(", ")
        listOf("username2", "username3").map { r.text(it) }.filter { it.isNotEmpty() }.takeIf { it.isNotEmpty() }?.let { notes += "Other user names: " + it.joinToString(", ") }
        listOf("fields", "custom_fields").map { r.text(it) }.filter { it.isNotEmpty() && it != "[]" }.forEach { notes += it }
        if (user.isEmpty() && email.isEmpty() && password.isEmpty() && totp.isEmpty()) return if (notes.isEmpty()) null else Entry(Kind.NOTE, title(r, sites, apps), emptyMap(), notes.joinToString("\n"), favorite)
        return Entry(Kind.LOGIN, title(r, sites, apps), fields, notes.joinToString("\n"), favorite)
    }

    private fun title(r: Row, sites: List<String>, apps: List<String>): String =
        r.raw(TITLE).trim().ifEmpty { sites.firstOrNull()?.let { SiteHosts.hostOf(it)?.removePrefix("www.") ?: it } ?: apps.firstOrNull() ?: "Imported item" }

    private fun note(r: Row, favorite: Boolean): Entry? {
        val text = r.raw(NOTES).trimEnd()
        val custom = r.text("fields")
        val title = r.raw(TITLE).trim()
        if (text.isBlank() && custom.isEmpty() && title.isEmpty()) return null
        return Entry(Kind.NOTE, title.ifEmpty { "Imported note" }, emptyMap(), listOf(text, custom).filter { it.isNotBlank() }.joinToString("\n"), favorite)
    }

    private fun card(title: String, holder: String, number: String, expiry: String, cvv: String, zip: String, notes: String, favorite: Boolean): Entry? {
        val f = LinkedHashMap<String, String>()
        if (holder.isNotBlank()) f["cardholder"] = holder
        if (number.isNotBlank()) f["number"] = number.filter { it.isDigit() }.ifEmpty { number }
        app.vigil.security.autofill.CardExpiry.parse(expiry)?.let { (m, y) -> f["expiry"] = m.toString().padStart(2, '0') + "/" + (y % 100).toString().padStart(2, '0') } ?: expiry.trim('/', ' ').takeIf { it.isNotEmpty() }?.let { f["expiry"] = it }
        if (cvv.isNotBlank()) f["cvv"] = cvv
        if (zip.isNotBlank()) f["zip"] = zip
        if (f.isEmpty() && notes.isBlank()) return null
        return Entry(Kind.CARD, title.trim().ifEmpty { "Imported card" }, f, notes.trimEnd(), favorite)
    }

    /** Proton Pass writes the whole card as JSON into the note column. */
    private fun protonCard(r: Row, favorite: Boolean): Entry? {
        val o = try { Json.parseToJsonElement(r.peek("note").orEmpty()) as? JsonObject } catch (_: Exception) { null } ?: return null
        fun s(k: String) = (o[k] as? JsonPrimitive)?.takeIf { it.isString }?.content.orEmpty()
        val title = r.raw(TITLE); r.raw(NOTES)
        val pin = s("pin").let { if (it.isEmpty()) "" else "PIN: $it" }
        return card(title, s("cardholderName"), s("number"), s("expirationDate"), s("verificationNumber"), "", listOf(s("note"), pin).filter { it.isNotEmpty() }.joinToString("\n"), favorite)
    }

    /** Things Vigil has no form for (identities, bank accounts) become a secure note with every value, so nothing is lost. */
    private fun everything(r: Row, favorite: Boolean): Entry? {
        val title = r.raw(TITLE).trim()
        val left = r.leftovers().filterKeys { it !in HOUSEKEEPING - "type" }
        if (left.keys.all { it == "type" } && title.isEmpty()) return null
        return Entry(Kind.NOTE, title.ifEmpty { left["type"].orEmpty().ifEmpty { "Imported item" } }, emptyMap(), left.entries.joinToString("\n") { "${it.key}: ${it.value.trim()}" }, favorite)
    }

    /** Bitwarden joins several addresses with a comma and Proton Pass with a comma and a space; a comma inside one address stays. */
    private fun splitUrls(source: Source, text: String): List<String> =
        if (source == Source.BITWARDEN || source == Source.PROTON) text.split(Regex(",\\s*(?=[A-Za-z][A-Za-z0-9+.-]*://)")) else listOf(text)

    /** "android://certificate@com.example.app/" (Google) and "androidapp://com.example.app" (Bitwarden, LastPass). */
    private fun packageOf(url: String): String? {
        val rest = when { url.startsWith("androidapp://", true) -> url.substringAfter("://"); url.startsWith("android://", true) -> url.substringAfter("://").substringAfterLast('@'); else -> return null }
        return rest.substringBefore('/').trim().takeIf { p -> '.' in p && p.all { it.isLetterOrDigit() || it == '.' || it == '_' } }
    }

    private fun jsonStrings(text: String): List<String> = try {
        (Json.parseToJsonElement(text) as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }.orEmpty()
    } catch (_: Exception) { emptyList() }

    /** Keeper: folder, title, login, password, website, notes, shared folder, then pairs of custom field name and value. */
    private fun keeper(rows: List<Csv.Row>): Result {
        val entries = ArrayList<Entry>(); val bad = ArrayList<Int>(); var empty = 0; var folders = false
        for (row in rows) {
            val c = row.cells
            if (c.size < 6) { bad += row.line; continue }
            if (row === rows.first() && c[1].trim().equals("title", true) && c[3].trim().equals("password", true)) continue
            if (c[0].isNotBlank() || c.getOrNull(6)?.isNotBlank() == true) folders = true
            val pairs = c.drop(7).chunked(2).filter { it.size == 2 && it[1].isNotBlank() }
            val totp = pairs.firstOrNull { it[0] == "TFC:Keeper" }?.get(1).orEmpty()
            val custom = pairs.filter { it[0] != "TFC:Keeper" }.joinToString("\n") { "${it[0].trim()}: ${it[1].trim()}" }
            val e = login(Source.KEEPER, Row(mapOf("title" to c[1], "login" to c[2], "password" to c[3], "url" to c[4], "notes" to listOf(c[5].trimEnd(), custom).filter { it.isNotBlank() }.joinToString("\n"), "totp" to totp)), false)
            if (e == null) empty++ else entries += e
        }
        if (entries.isEmpty()) return Failed(Problem.NOT_RECOGNIZED)
        return Parsed(Source.KEEPER, entries.distinctBy { it.key }, bad, empty, if (folders) listOf("Folder") else emptyList())
    }
}

/** A comma-separated file as RFC 4180 describes it: quoted cells may hold commas, line breaks and doubled quotes. */
internal object Csv {
    class Row(val line: Int, val cells: List<String>)

    /** Null when a quote is never closed, because then every later cell would be in the wrong place. */
    fun read(text: String): List<Row>? {
        val delimiter = delimiter(text)
        val rows = ArrayList<Row>(); var cells = ArrayList<String>(); val cell = StringBuilder()
        var quoted = false; var line = 1; var start = 1; var i = 0
        fun endCell() { cells.add(cell.toString()); cell.setLength(0) }
        fun endRow() { endCell(); if (cells.any { it.isNotEmpty() }) rows += Row(start, cells); cells = ArrayList() }
        while (i < text.length) {
            val c = text[i]
            if (quoted) {
                if (c == '"') { if (text.getOrNull(i + 1) == '"') { cell.append('"'); i++ } else quoted = false }
                else { if (c == '\n') line++; cell.append(c) }
            } else when {
                c == '"' && cell.isEmpty() -> quoted = true
                c == delimiter -> endCell()
                c == '\r' || c == '\n' -> { if (c == '\r' && text.getOrNull(i + 1) == '\n') i++; endRow(); line++; start = line }
                else -> cell.append(c)
            }
            i++
        }
        if (quoted) return null
        if (cell.isNotEmpty() || cells.isNotEmpty()) endRow()
        return rows
    }

    /** A spreadsheet that opened and saved the file again may have switched to semicolons or tabs. */
    private fun delimiter(text: String): Char {
        var quoted = false; val n = IntArray(3)
        for (c in text) { if (c == '"') quoted = !quoted else if (!quoted) when (c) { ',' -> n[0]++; ';' -> n[1]++; '\t' -> n[2]++; '\n' -> break } }
        return when { n[0] >= n[1] && n[0] >= n[2] -> ','; n[1] >= n[2] -> ';'; else -> '\t' }
    }
}
