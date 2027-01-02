package app.vigil.security.core

import app.vigil.security.traffic.openObservedConnection

import java.net.HttpURLConnection
import java.net.URL
import java.security.SecureRandom
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext

/**
 * Provides a hardened HttpURLConnection factory that enforces:
 *  - TLS 1.2+ (no fallback to SSLv3 / TLS 1.0 / 1.1)
 *  - Sane connect / read timeouts
 *
 * Usage: replace `URL(u).openConnection() as HttpURLConnection`
 *        with   `SecureHttp.openConnection(u)`.
 */
object SecureHttp {

    private val tlsSocketFactory by lazy {
        val sc = SSLContext.getInstance("TLSv1.2")
        sc.init(null, null, SecureRandom())
        sc.socketFactory
    }

    /**
     * Opens a connection to [urlStr] with enforced TLS 1.2+ and default timeouts.
     */
    fun openConnection(urlStr: String): HttpURLConnection {
        val url = URL(urlStr)
        val conn = url.openObservedConnection("Protected web request") as HttpURLConnection

        if (conn is HttpsURLConnection) {
            conn.sslSocketFactory = tlsSocketFactory
        }
        conn.connectTimeout = 15_000
        conn.readTimeout = 15_000
        return conn
    }
}
