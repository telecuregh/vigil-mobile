package app.vigil.security.traffic

import java.net.URL
import java.net.URLConnection

/** Only the hostname and a fixed category reach the meter. This records an attempt,
 * including failures and cached responses. Transport, redirects and TLS stay with the caller. */
internal fun URL.openObservedConnection(purpose: String): URLConnection {
    TrafficWatch.request(host.orEmpty(), purpose)
    return openConnection()
}

/** Report the response of a specific write. Do not record a mere URL open as a transfer. */
internal fun java.net.HttpURLConnection.observedStatus(kind: Outbound): Int {
    val status = responseCode
    runCatching { TrafficWatch.outgoing(url.host, kind, status) }
    return status
}
