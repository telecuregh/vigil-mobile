package app.vigil.security.threatintel

import android.content.Context
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.security.MessageDigest
import app.vigil.security.ml.PhishList

/** Exact host membership only. A historic listing never establishes current abuse. */
internal object ReportSnapshot {
    @Volatile private var table: ByteBuffer? = null
    fun load(context: Context) {
        context.assets.openFd("reputation/history.vhs").use { asset ->
            FileInputStream(asset.fileDescriptor).channel.use { channel ->
                require(asset.length == 12392480L)
                table = channel.map(FileChannel.MapMode.READ_ONLY,asset.startOffset,asset.length)
            }
        }
    }

    internal fun contains(data: ByteBuffer, hash: ByteArray): Boolean {
        require(hash.size == 32 && data.limit()%32 == 0)
        var lo = 0
        var hi = data.limit()/32 - 1
        while (lo <= hi) {
            val mid = (lo+hi) ushr 1
            var cmp = 0
            for (i in hash.indices) {
                cmp = (data[mid*32+i].toInt() and 255) - (hash[i].toInt() and 255)
                if (cmp != 0) break
            }
            if (cmp == 0) return true
            if (cmp < 0) lo = mid+1 else hi = mid-1
        }
        return false
    }

    fun check(host: String, sender: Boolean): IntelFinding? {
        val data = table
        val name = IntelNorm.host(host) ?: return null
        if (IntelNorm.isRegistrySuffix(name) || name in app.vigil.security.ml.UrlFeaturizer.SHARED_HOSTS) return null
        val live = sender && PhishList.ready && runCatching { PhishList.blocksSite(name) }.getOrDefault(false)
        if (!live && !contains(data ?: return null,MessageDigest.getInstance("SHA-256").digest(name.toByteArray()))) return null
        val label = if (live) "Phishing.Database · downloaded list" else "Phishing.Database · 2026-12-21"
        return IntelFinding(IntelKind.PHISHING,name,30,IntelBand.HINT,listOf(label),false,
            if (live) "Reported phishing host" else "Historical phishing report, current status unknown",
            listOf(IntelEvidence(label,30,SourceClass.UNSIGNED,if (live) PhishList.builtAt else 1797811200000L,0)))
    }
}
