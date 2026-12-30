package app.vigil.security.honeypot

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Binder
import android.os.ParcelFileDescriptor

/**
 * Feature 8. It names the caller for certain, but only meets apps that ask for these exact addresses. A deliberately exported provider with tempting authorities
 * (…wallet.backup, …passwords). Legitimate software has no reason to touch it. Any query / open / insert
 * is logged with the caller's UID → package names and raised as a CRITICAL alert, while the caller receives
 * believable decoy data so it doesn't realise it tripped a wire.
 */
class HoneypotProvider : ContentProvider() {
    override fun onCreate() = true

    private fun trip(op: String, uri: Uri?) {
        val ctx = context ?: return
        val uid = Binder.getCallingUid()
        val pkgs = runCatching { ctx.packageManager.getPackagesForUid(uid)?.toList() }.getOrNull() ?: emptyList()
        HoneypotManager.tripped(ctx, "provider:$op", uri?.toString() ?: "", uid, pkgs)
    }

    override fun query(uri: Uri, projection: Array<String>?, selection: String?, selectionArgs: Array<String>?, sortOrder: String?): Cursor {
        trip("query", uri)
        return MatrixCursor(arrayOf("_id", "site", "username", "password")).apply {
            HoneypotManager.decoyCredentials().forEachIndexed { i, (s, u, p) -> addRow(arrayOf<Any>(i + 1, s, u, p)) }
        }
    }
    override fun getType(uri: Uri): String { trip("getType", uri); return "vnd.android.cursor.dir/vnd.vigil.credentials" }
    override fun insert(uri: Uri, values: ContentValues?): Uri { trip("insert", uri); return uri }
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<String>?): Int { trip("delete", uri); return 1 }
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<String>?): Int { trip("update", uri); return 1 }
    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        trip("openFile", uri)
        val f = HoneypotManager.decoyFile(context!!)
        return ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY)
    }
}
