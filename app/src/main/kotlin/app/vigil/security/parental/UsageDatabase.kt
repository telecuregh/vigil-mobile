package app.vigil.security.parental

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

/**
 * Local SQLite database for tracking app usage events, daily totals, blocked attempts,
 * and content filter hits. Retains 90 days of history with automatic cleanup.
 */
class UsageDatabase private constructor(context: Context) :
    SQLiteOpenHelper(context, DB_NAME, null, DB_VERSION) {

    companion object {
        private const val DB_NAME = "vigil_usage.db"
        private const val DB_VERSION = 1
        private const val RETENTION_DAYS = 90L
        private const val MS_PER_DAY = 86_400_000L

        @Volatile
        private var instance: UsageDatabase? = null
        fun get(context: Context): UsageDatabase =
            instance ?: synchronized(this) {
                instance ?: UsageDatabase(context.applicationContext).also { instance = it }
            }
    }

    /* ── schema ── */

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("""
            CREATE TABLE usage_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                package_name TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'UNKNOWN',
                start_time INTEGER NOT NULL,
                end_time INTEGER NOT NULL,
                duration_ms INTEGER NOT NULL,
                day_key TEXT NOT NULL
            )
        """)
        db.execSQL("CREATE INDEX idx_sessions_day ON usage_sessions(day_key)")
        db.execSQL("CREATE INDEX idx_sessions_pkg ON usage_sessions(package_name, day_key)")

        db.execSQL("""
            CREATE TABLE daily_totals (
                day_key TEXT NOT NULL,
                package_name TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'UNKNOWN',
                total_ms INTEGER NOT NULL DEFAULT 0,
                session_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (day_key, package_name)
            )
        """)

        db.execSQL("""
            CREATE TABLE blocked_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                package_name TEXT NOT NULL,
                reason TEXT NOT NULL,
                day_key TEXT NOT NULL
            )
        """)
        db.execSQL("CREATE INDEX idx_blocked_day ON blocked_events(day_key)")

        db.execSQL("""
            CREATE TABLE content_filter_hits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                domain TEXT NOT NULL,
                category TEXT NOT NULL,
                action TEXT NOT NULL DEFAULT 'BLOCKED',
                day_key TEXT NOT NULL
            )
        """)
        db.execSQL("CREATE INDEX idx_filter_day ON content_filter_hits(day_key)")
    }

    override fun onUpgrade(db: SQLiteDatabase, old: Int, new: Int) {
        // future migrations
    }

    /* ── day key helper ── */

    fun dayKey(timestamp: Long = System.currentTimeMillis()): String {
        val cal = java.util.Calendar.getInstance().apply { timeInMillis = timestamp }
        return "%04d-%02d-%02d".format(
            cal.get(java.util.Calendar.YEAR),
            cal.get(java.util.Calendar.MONTH) + 1,
            cal.get(java.util.Calendar.DAY_OF_MONTH)
        )
    }

    /* ── session recording ── */

    /**
     * Stores one finished foreground session. When [updateTotals] is false only the raw session
     * row is written (used when daily totals are rebuilt from system usage events via
     * [replaceDailyTotals], so nothing is counted twice).
     */
    fun recordSession(pkg: String, category: String, startTime: Long, endTime: Long, updateTotals: Boolean = true) {
        val duration = endTime - startTime
        if (duration < 1000) return // ignore sub-second
        val dk = dayKey(startTime)
        val db = writableDatabase
        db.insert("usage_sessions", null, ContentValues().apply {
            put("package_name", pkg)
            put("category", category)
            put("start_time", startTime)
            put("end_time", endTime)
            put("duration_ms", duration)
            put("day_key", dk)
        })
        if (!updateTotals) return
        // upsert daily total
        db.execSQL("""
            INSERT INTO daily_totals (day_key, package_name, category, total_ms, session_count)
            VALUES (?, ?, ?, ?, 1)
            ON CONFLICT(day_key, package_name) DO UPDATE SET
                total_ms = total_ms + excluded.total_ms,
                session_count = session_count + 1,
                category = excluded.category
        """, arrayOf<Any>(dk, pkg, category, duration))
    }

    /** End time of the newest stored session (0 if none) so event syncing never records a session twice. */
    fun lastSessionEnd(): Long {
        readableDatabase.rawQuery("SELECT COALESCE(MAX(end_time), 0) FROM usage_sessions", null).use { c ->
            return if (c.moveToFirst()) c.getLong(0) else 0L
        }
    }

    /** Atomically replaces every daily_totals row of [day] with [rows] (authoritative system usage). */
    fun replaceDailyTotals(day: String, rows: List<DailyAppUsage>) {
        val db = writableDatabase
        db.beginTransaction()
        try {
            db.delete("daily_totals", "day_key = ?", arrayOf(day))
            for (r in rows) {
                db.insert("daily_totals", null, ContentValues().apply {
                    put("day_key", day)
                    put("package_name", r.packageName)
                    put("category", r.category)
                    put("total_ms", r.totalMs)
                    put("session_count", r.sessionCount)
                })
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    /* ── blocked events ── */

    fun recordBlocked(pkg: String, reason: String) {
        val now = System.currentTimeMillis()
        writableDatabase.insert("blocked_events", null, ContentValues().apply {
            put("timestamp", now)
            put("package_name", pkg)
            put("reason", reason)
            put("day_key", dayKey(now))
        })
    }

    /* ── content filter hits ── */

    fun recordFilterHit(domain: String, category: String, action: String = "BLOCKED") {
        val now = System.currentTimeMillis()
        writableDatabase.insert("content_filter_hits", null, ContentValues().apply {
            put("timestamp", now)
            put("domain", domain)
            put("category", category)
            put("action", action)
            put("day_key", dayKey(now))
        })
    }

    /* ── queries ── */

    data class DailyAppUsage(val packageName: String, val category: String, val totalMs: Long, val sessionCount: Int)
    data class BlockedEvent(val timestamp: Long, val packageName: String, val reason: String)
    data class FilterHit(val timestamp: Long, val domain: String, val category: String, val action: String)

    /** Per-app usage for a specific day */
    fun getDailyUsage(day: String = dayKey()): List<DailyAppUsage> {
        val list = mutableListOf<DailyAppUsage>()
        readableDatabase.rawQuery(
            "SELECT package_name, category, total_ms, session_count FROM daily_totals WHERE day_key = ? ORDER BY total_ms DESC",
            arrayOf(day)
        ).use { c ->
            while (c.moveToNext()) {
                list += DailyAppUsage(c.getString(0), c.getString(1), c.getLong(2), c.getInt(3))
            }
        }
        return list
    }

    /** Total screen time in ms for a specific day */
    fun getTotalScreenTime(day: String = dayKey()): Long {
        readableDatabase.rawQuery(
            "SELECT COALESCE(SUM(total_ms), 0) FROM daily_totals WHERE day_key = ?",
            arrayOf(day)
        ).use { c ->
            return if (c.moveToFirst()) c.getLong(0) else 0L
        }
    }

    /** Usage for a specific package on a specific day */
    fun getAppUsage(pkg: String, day: String = dayKey()): Long {
        readableDatabase.rawQuery(
            "SELECT COALESCE(total_ms, 0) FROM daily_totals WHERE day_key = ? AND package_name = ?",
            arrayOf(day, pkg)
        ).use { c ->
            return if (c.moveToFirst()) c.getLong(0) else 0L
        }
    }

    /** Category total for a day */
    fun getCategoryUsage(category: String, day: String = dayKey()): Long {
        readableDatabase.rawQuery(
            "SELECT COALESCE(SUM(total_ms), 0) FROM daily_totals WHERE day_key = ? AND category = ?",
            arrayOf(day, category)
        ).use { c ->
            return if (c.moveToFirst()) c.getLong(0) else 0L
        }
    }

    /** Weekly totals (last 7 days) for chart display */
    fun getWeeklyTotals(): List<Pair<String, Long>> {
        val results = mutableListOf<Pair<String, Long>>()
        val cal = java.util.Calendar.getInstance()
        for (i in 6 downTo 0) {
            cal.timeInMillis = System.currentTimeMillis() - i * MS_PER_DAY
            val dk = dayKey(cal.timeInMillis)
            results += dk to getTotalScreenTime(dk)
        }
        return results
    }

    /** Top N most-used apps over last N days */
    fun getTopApps(days: Int = 7, limit: Int = 10): List<DailyAppUsage> {
        val cutoff = dayKey(System.currentTimeMillis() - days * MS_PER_DAY)
        val list = mutableListOf<DailyAppUsage>()
        readableDatabase.rawQuery(
            """SELECT package_name, category, SUM(total_ms) as total, SUM(session_count) as sessions
               FROM daily_totals WHERE day_key >= ? GROUP BY package_name
               ORDER BY total DESC LIMIT ?""",
            arrayOf(cutoff, limit.toString())
        ).use { c ->
            while (c.moveToNext()) {
                list += DailyAppUsage(c.getString(0), c.getString(1), c.getLong(2), c.getInt(3))
            }
        }
        return list
    }

    /** Blocked events for a day */
    fun getBlockedEvents(day: String = dayKey()): List<BlockedEvent> {
        val list = mutableListOf<BlockedEvent>()
        readableDatabase.rawQuery(
            "SELECT timestamp, package_name, reason FROM blocked_events WHERE day_key = ? ORDER BY timestamp DESC",
            arrayOf(day)
        ).use { c ->
            while (c.moveToNext()) {
                list += BlockedEvent(c.getLong(0), c.getString(1), c.getString(2))
            }
        }
        return list
    }

    /** Blocked event count for a day */
    fun getBlockedCount(day: String = dayKey()): Int {
        readableDatabase.rawQuery(
            "SELECT COUNT(*) FROM blocked_events WHERE day_key = ?", arrayOf(day)
        ).use { c -> return if (c.moveToFirst()) c.getInt(0) else 0 }
    }

    /** Content filter hits for a day */
    fun getFilterHits(day: String = dayKey()): List<FilterHit> {
        val list = mutableListOf<FilterHit>()
        readableDatabase.rawQuery(
            "SELECT timestamp, domain, category, action FROM content_filter_hits WHERE day_key = ? ORDER BY timestamp DESC",
            arrayOf(day)
        ).use { c ->
            while (c.moveToNext()) {
                list += FilterHit(c.getLong(0), c.getString(1), c.getString(2), c.getString(3))
            }
        }
        return list
    }

    /** Cleanup records older than 90 days */
    fun cleanup() {
        val cutoff = dayKey(System.currentTimeMillis() - RETENTION_DAYS * MS_PER_DAY)
        val db = writableDatabase
        db.delete("usage_sessions", "day_key < ?", arrayOf(cutoff))
        db.delete("daily_totals", "day_key < ?", arrayOf(cutoff))
        db.delete("blocked_events", "day_key < ?", arrayOf(cutoff))
        db.delete("content_filter_hits", "day_key < ?", arrayOf(cutoff))
    }
}
