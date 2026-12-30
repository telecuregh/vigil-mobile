package app.vigil.security.email.memory

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.KeystoreCrypto
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom

/** What the reading of mailboxes needs from the memory. */
internal interface MailMemory {
    data class Place(val cursor: String?, val done: Boolean)
    fun put(box: String, items: List<MailItem>)
    fun times(box: String, ids: List<String>): Map<String, Long>
    fun idsAfter(box: String, at: Long): List<String>
    fun delete(ids: List<String>)
    fun mark(id: String, unread: Boolean)
    fun place(box: String): Place?
    fun setPlace(account: String, box: String, p: Place)
}

/**
 * What Vigil remembers of the person's mail, on this phone only. Every email is sealed with a key that the phone's own key
 * store protects. The file is left out of backups. Only times, read marks and scrambled mailbox names are readable in it.
 */
internal class MailStore private constructor(private val ctx: Context) :
    SQLiteOpenHelper(ctx, File(ctx.noBackupFilesDir, "mail_memory.db").path, null, 1), MailMemory {

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("CREATE TABLE mail (id TEXT PRIMARY KEY, acct TEXT NOT NULL, box TEXT NOT NULL, at INTEGER NOT NULL, unread INTEGER NOT NULL, data BLOB NOT NULL)")
        db.execSQL("CREATE INDEX mail_at ON mail (box, at)")
        db.execSQL("CREATE TABLE place (box TEXT PRIMARY KEY, acct TEXT NOT NULL, cursor TEXT, done INTEGER NOT NULL)")
    }
    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {}

    private val codec: MailCodec by lazy { MailCodec(key()) }

    private fun key(): ByteArray {
        val f = File(ctx.noBackupFilesDir, "mail_memory.key")
        if (f.exists()) runCatching { return KeystoreCrypto.open(ALIAS, f.readBytes()) }.onFailure {
            // The phone's key store was reset: what was sealed can't be read again, so it is learned anew.
            CrashReporter.recordCaught("MailStore.key", it)
            writableDatabase.delete("mail", null, null); writableDatabase.delete("place", null, null)
        }
        return ByteArray(32).also(SecureRandom()::nextBytes).also { f.writeBytes(KeystoreCrypto.seal(ALIAS, it)) }
    }

    @Synchronized override fun put(box: String, items: List<MailItem>) {
        if (items.isEmpty()) return
        val db = writableDatabase
        db.beginTransaction()
        try {
            for (m in items) db.insertWithOnConflict("mail", null, ContentValues().apply {
                put("id", m.id); put("acct", tag(m.account)); put("box", box); put("at", m.at); put("unread", if (m.unread) 1 else 0); put("data", codec.seal(m))
            }, SQLiteDatabase.CONFLICT_REPLACE)
            db.setTransactionSuccessful()
        } finally { db.endTransaction() }
    }

    /** Every remembered email, newest first, one at a time so memory stays small. [since], [until]: a time window. */
    fun each(since: Long = 0, until: Long = Long.MAX_VALUE, block: (MailItem) -> Unit) {
        codec   // before the cursor is open: a lost key empties the table
        readableDatabase.rawQuery("SELECT id, at, unread, data FROM mail WHERE at >= ? AND at < ? ORDER BY at DESC", arrayOf(since.toString(), until.toString())).use { c ->
            while (c.moveToNext()) runCatching { codec.open(c.getString(0), c.getLong(1), c.getInt(2) == 1, c.getBlob(3)) }.getOrNull()?.let(block)
        }
    }

    // Bound work per incoming request. Only decrypt records from this account.
    fun recentForComparison(account: String, since: Long, until: Long): List<MailItem> {
        codec
        val sql = "SELECT id, at, unread, data FROM mail WHERE acct = ? AND at >= ? AND at < ? ORDER BY at DESC LIMIT 250"
        return readableDatabase.rawQuery(sql, arrayOf(tag(account), since.toString(), until.toString())).use { c ->
            buildList {
                while (c.moveToNext()) runCatching {
                    codec.open(c.getString(0), c.getLong(1), c.getInt(2) == 1, c.getBlob(3))
                }.getOrNull()?.let { add(it) }
            }
        }
    }

    override fun times(box: String, ids: List<String>): Map<String, Long> {
        val out = HashMap<String, Long>()
        for (part in ids.chunked(400)) readableDatabase.rawQuery("SELECT id, at FROM mail WHERE box = ? AND id IN (${part.joinToString { "?" }})", (listOf(box) + part).toTypedArray()).use { c ->
            while (c.moveToNext()) out[c.getString(0)] = c.getLong(1)
        }
        return out
    }

    override fun idsAfter(box: String, at: Long): List<String> = readableDatabase.rawQuery("SELECT id FROM mail WHERE box = ? AND at > ?", arrayOf(box, at.toString())).use { c ->
        ArrayList<String>().apply { while (c.moveToNext()) add(c.getString(0)) } }

    @Synchronized override fun delete(ids: List<String>) { for (part in ids.chunked(400)) writableDatabase.delete("mail", "id IN (${part.joinToString { "?" }})", part.toTypedArray()) }

    @Synchronized override fun mark(id: String, unread: Boolean) { writableDatabase.execSQL("UPDATE mail SET unread = ? WHERE id = ? AND unread != ?", arrayOf<Any>(if (unread) 1 else 0, id, if (unread) 1 else 0)) }

    override fun place(box: String): MailMemory.Place? = readableDatabase.rawQuery("SELECT cursor, done FROM place WHERE box = ?", arrayOf(box)).use { c -> if (c.moveToFirst()) MailMemory.Place(c.getString(0), c.getInt(1) == 1) else null }
    @Synchronized override fun setPlace(account: String, box: String, p: MailMemory.Place) {
        writableDatabase.insertWithOnConflict("place", null, ContentValues().apply { put("box", box); put("acct", tag(account)); put("cursor", p.cursor); put("done", if (p.done) 1 else 0) }, SQLiteDatabase.CONFLICT_REPLACE)
    }

    data class Known(val count: Int, val oldest: Long, val unread: Int, val complete: Boolean)
    fun known(account: String, since: Long = 0L, until: Long = Long.MAX_VALUE): Known {
        val t = arrayOf(tag(account))
        val complete = readableDatabase.rawQuery("SELECT COUNT(*), SUM(done) FROM place WHERE acct = ?", t).use { it.moveToFirst(); it.getInt(0) > 0 && it.getInt(0) == it.getInt(1) }
        return readableDatabase.rawQuery("SELECT COUNT(*), MIN(at), SUM(unread) FROM mail WHERE acct = ? AND at BETWEEN ? AND ?", arrayOf(tag(account), since.toString(), until.toString())).use { it.moveToFirst(); Known(it.getInt(0), it.getLong(1), it.getInt(2), complete) }
    }
    fun count(): Int = readableDatabase.rawQuery("SELECT COUNT(*) FROM mail", null).use { it.moveToFirst(); it.getInt(0) }

    /** Keeps the newest [MAX]. */
    @Synchronized fun trim() { writableDatabase.execSQL("DELETE FROM mail WHERE id IN (SELECT id FROM mail ORDER BY at DESC LIMIT -1 OFFSET $MAX)") }

    /** After the scam rules changed: what the old ones held against an email is judged again when it is next read. */
    @Synchronized fun recheckRisky() {
        val ids = ArrayList<String>()
        each { if (it.risk > 0) ids += it.id }
        delete(ids)
        // The list of emails is walked again; what is still known is skipped.
        writableDatabase.delete("place", null, null)
    }

    @Synchronized fun forget(account: String) { for (t in listOf("mail", "place")) writableDatabase.delete(t, "acct = ?", arrayOf(tag(account))) }
    /** Mailboxes that are no longer connected leave nothing behind. */
    @Synchronized fun keepOnly(accounts: List<String>) {
        val keep = accounts.map(::tag).toTypedArray()
        for (t in listOf("mail", "place")) if (keep.isEmpty()) writableDatabase.delete(t, null, null) else writableDatabase.delete(t, "acct NOT IN (${keep.joinToString { "?" }})", keep)
    }
    @Synchronized fun forgetAll() {
        writableDatabase.delete("mail", null, null); writableDatabase.delete("place", null, null)
        runCatching { writableDatabase.execSQL("VACUUM") }
    }

    companion object {
        const val MAX = 20_000
        private const val ALIAS = "vigil_mail_memory_v1"
        @Volatile private var one: MailStore? = null
        fun get(ctx: Context): MailStore = one ?: synchronized(this) { one ?: MailStore(ctx.applicationContext).also { one = it } }
        fun tag(account: String): String = MessageDigest.getInstance("SHA-256").digest(("vigil-mail:" + account.lowercase()).toByteArray()).take(8).joinToString("") { "%02x".format(it) }
    }
}
