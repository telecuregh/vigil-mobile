package app.vigil.security.workspace

import app.vigil.security.vault.VaultCrypto
import app.vigil.security.vault.docs.PagePdf
import app.vigil.security.train.Passages
import app.vigil.security.money.MoneyText
import java.io.*
import java.security.MessageDigest
import java.time.LocalDate
import java.util.UUID
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

@Serializable internal data class BoxMark(val label: String, val x: Float, val y: Float, val right: Float, val bottom: Float)
@Serializable internal data class Sheet(val text: String, val marks: List<BoxMark>, val issue: String = "")
@Serializable internal data class Expense(
    val supplier: String = "", val date: String = "", val currency: String = "",
    val total: String = "", val tax: String = "", val approved: Boolean = false
) {
    fun valid() = supplier.isNotBlank() && runCatching { LocalDate.parse(date) }.isSuccess &&
        currency.matches(Regex("[A-Z]{3}")) && amount.matches(total) && (tax.isBlank() || amount.matches(tax))
    fun duplicateKey() = listOf(supplier.trim().lowercase(), date, currency, total.toBigDecimalOrNull()?.stripTrailingZeros().toString())
    companion object {
        private val amount = Regex("-?[0-9]{1,12}([.][0-9]{1,2})?")
        private val datePattern = Regex("""\b20\d\d-\d\d-\d\d\b""")
        private val taxPattern = Regex("""(?i)\b(?:tax|vat|gst)\s*[: ]*[^0-9\n]{0,5}(\d+[.,]\d{2})\b""")
        fun suggest(text: String): Expense {
            val line = text.lines().lastOrNull { Regex("""(?i)\b(?:total|amount due|refund)\b""").containsMatchIn(it) }
            val price = line?.let { MoneyText.price(it.replace(Regex("(?i)refund"), "total")) }
            val sign = if (line?.contains("refund", true) == true || line?.contains('-') == true) -1 else 1
            return Expense(text.lineSequence().firstOrNull { it.isNotBlank() }.orEmpty().take(80),
                datePattern.find(text)?.value.orEmpty(), price?.currency.orEmpty(),
                price?.let { java.math.BigDecimal.valueOf(it.cents * sign, 2).toPlainString() }.orEmpty(),
                taxPattern.find(text)?.groupValues?.get(1).orEmpty().replace(',', '.'))
        }
    }
}

@Serializable internal data class Record(val name: String, val pages: List<Sheet>, val id: String = UUID.randomUUID().toString(),
    val expense: Expense? = null)
internal class Document(val record: Record, val bytes: ByteArray)
internal data class Citation(val id: String, val name: String, val page: Int, val text: String)

internal class ClientBook(val client: String, val docs: List<Document> = emptyList()) {
    val pageCount get() = docs.sumOf { it.record.pages.size }
    val size get() = docs.sumOf { it.bytes.size }
    init {
        require(client.isNotBlank() && client.length <= 80 && docs.size <= 20 && pageCount <= 40 && size <= MAX_FILES)
        require(docs.distinctBy { it.record.id }.size == docs.size)
        for ((r,b) in docs.map { it.record to it.bytes }) {
            require(r.name.length in 1..120 && r.pages.isNotEmpty() && b.isNotEmpty())
            require(r.expense?.approved != true || r.expense.valid())
            for (p in r.pages) {
                require(p.text.length <= 24000 && p.marks.size <= 250)
                require(p.marks.all { it.x in 0f..it.right && it.right <= 1f && it.y in 0f..it.bottom && it.bottom <= 1f })
            }
        }
    }
    fun update(id: String, change: (Record) -> Record) = ClientBook(client, docs.map {
        if (it.record.id == id) Document(change(it.record),it.bytes) else it
    })
    fun search(question: String, ids: Set<String>): List<Citation> {
        val terms = Passages.terms(question).toSet()
        if (terms.isEmpty()) return emptyList()
        return docs.filter { it.record.id in ids }.mapNotNull { d ->
            val parts = d.record.pages.flatMapIndexed { i, p ->
                Passages.cut(p.text).map { Passages.Part(i.toLong(), "", it) }
            }
            val hit = Passages.Index(parts).search(question).hits.firstOrNull() ?: return@mapNotNull null
            val page = hit.lesson.toInt()
            val quote = Passages.quote(d.record.pages[page].text, question, 500)
            if (Passages.terms(quote).none { it in terms }) null else Citation(d.record.id,d.record.name,page,quote)
        }
    }
    fun csv(): String {
        val rows = docs.map { it.record }.filter { it.expense?.approved == true }
        require(rows.isNotEmpty())
        fun cell(s: String): String {
            val clean = s.replace(Regex("[\\p{Cc}\\p{Cf}]")," ").trim()
            val prefix = if (clean.firstOrNull() in listOf('=','+','-','@')) "'" else ""
            return "\"" + prefix + clean.replace("\"","\"\"") + "\""
        }
        return buildString {
            append("Supplier,Date,Currency,Total,Tax,Source,Document ID\r\n")
            for (r in rows) {
                val e = requireNotNull(r.expense)
                require(e.valid())
                append(listOf(cell(e.supplier),e.date,e.currency,e.total,e.tax,cell(r.name),cell(r.id)).joinToString(","))
                append("\r\n")
            }
        }
    }
    companion object {
        const val MAX_FILES = 12 * 1024 * 1024
        const val MAX_ARCHIVE = 18 * 1024 * 1024
    }
}

/** Each client has a separate portable encrypted archive. Nothing is indexed outside the unlocked session. */
internal class ClientArchive private constructor(private val key: ByteArray, private val salt: ByteArray) : Closeable {
    @Synchronized override fun close() { key.fill(0); closed = true }
    private var closed = false
    @Synchronized fun seal(book: ClientBook): ByteArray {
        check(!closed)
        val data = PagePdf.Wiped(book.size + 1024)
        try {
            DataOutputStream(data).use { out ->
                out.writeUTF("VigilClient1")
                out.writeUTF(book.client)
                out.writeInt(book.docs.size)
                for (d in book.docs) {
                    val meta = Json.encodeToString(d.record).toByteArray()
                    require(meta.size <= MAX_META && data.size() + meta.size + d.bytes.size + 8 < ClientBook.MAX_ARCHIVE - 100)
                    out.writeInt(meta.size); out.write(meta); out.writeInt(d.bytes.size); out.write(d.bytes)
                }
            }
            val plain = data.toByteArray()
            return try { VaultCrypto.seal(key,plain,salt) } finally { plain.fill(0) }
        } finally { data.wipe() }
    }
    @Synchronized fun read(blob: ByteArray): ClientBook {
        check(!closed)
        require(blob.size <= ClientBook.MAX_ARCHIVE && VaultCrypto.readHeader(blob).salt.contentEquals(salt))
        val plain = VaultCrypto.open(key,blob)
        try {
            val input = DataInputStream(ByteArrayInputStream(plain))
            fun field(limit: Int): ByteArray {
                val n = input.readInt()
                require(n in 1..minOf(limit,input.available()))
                return ByteArray(n).also { input.readFully(it) }
            }
            require(input.readUTF() == "VigilClient1")
            val name = input.readUTF()
            val count = input.readInt()
            require(count in 0..20)
            val docs = List(count) {
                val record = Json.decodeFromString<Record>(field(MAX_META).decodeToString())
                Document(record,field(ClientBook.MAX_FILES))
            }
            require(input.available() == 0)
            return ClientBook(name,docs)
        } finally { plain.fill(0) }
    }
    companion object {
        private const val MAX_META = 2 * 1024 * 1024
        fun create(password: CharArray, blob: ByteArray? = null): ClientArchive {
            try {
                val salt = if (blob == null) VaultCrypto.randomBytes(32) else VaultCrypto.readHeader(blob).let {
                    require(it.logN == VaultCrypto.LOG_N && it.r == VaultCrypto.R && it.p == VaultCrypto.P)
                    it.salt
                }
                return ClientArchive(VaultCrypto.deriveKey(password,salt),salt)
            } finally { password.fill(' ') }
        }
        fun matches(a: ClientBook, b: ClientBook) = a.client == b.client && a.docs.size == b.docs.size &&
            a.docs.zip(b.docs).all { (x,y) -> x.record == y.record && MessageDigest.isEqual(x.bytes,y.bytes) }
    }
}

/** Compare only the two cited extracts. Preserve word order and repeated words. */
internal fun wordingChanges(first: String, second: String): String {
    val token = Regex("""[\p{L}\p{N}]+|[^\s\p{L}\p{N}]""")
    fun words(s: String) = token.findAll(s.take(500)).map { it.value }.toList()
    val a = words(first)
    val b = words(second)
    val common = Array(a.size+1) { IntArray(b.size+1) }
    for (i in a.indices.reversed()) for (j in b.indices.reversed()) {
        common[i][j] = if (a[i] == b[j]) common[i+1][j+1]+1 else maxOf(common[i+1][j],common[i][j+1])
    }
    val changes = mutableListOf<String>()
    var i = 0
    var j = 0
    while (i < a.size || j < b.size) {
        if (i < a.size && j < b.size && a[i] == b[j]) { i++; j++; continue }
        val left = i
        val right = j
        while (i < a.size || j < b.size) {
            if (i < a.size && j < b.size && a[i] == b[j]) break
            if (j == b.size || i < a.size && common[i+1][j] >= common[i][j+1]) i++ else j++
        }
        fun part(tokens: List<String>, from: Int, until: Int) =
            tokens.subList(from,until).joinToString(" ").take(90).ifBlank { "—" }
        changes += "[1] ${part(a,left,i)}   →   [2] ${part(b,right,j)}"
    }
    return if (changes.isEmpty()) "The extracted passages have the same wording apart from spacing."
        else "Wording changes in these passages · ${changes.size}\n" + changes.take(6).joinToString("\n") +
            if (changes.size > 6) "\nShowing the first six changes." else ""
}
