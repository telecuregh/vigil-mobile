package app.vigil.security.passkey

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * The browser allow-list that ships in the app. It is read on the phone by the Jetpack Credentials library
 * (CallingAppInfo.getOrigin), which needs exactly this shape: {"apps":[{"type":"android","info":{"package_name":...,
 * "signatures":[{"build":...,"cert_fingerprint_sha256":"AA:BB:..."}]}}]}. A file in any other shape would make
 * every browser sign-in fail, so the shape is checked here at build time.
 */
class PrivilegedBrowsersAssetTest {
    private fun asset(name: String): File =
        listOf("src/main/assets/passkey/$name", "app/src/main/assets/passkey/$name").map(::File).first { it.exists() }

    private val bytes = asset("privileged_browsers.json").readBytes()
    private val apps: JsonArray = (Json.parseToJsonElement(String(bytes, Charsets.UTF_8)) as JsonObject)["apps"]!!.jsonArray

    @Test fun everyEntryHasTheShapeTheLibraryReads() {
        assertTrue("the list must not be empty", apps.size > 0)
        val fingerprint = Regex("([0-9A-F]{2}:){31}[0-9A-F]{2}")
        val packageName = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+")
        val seen = HashSet<String>()
        for (entry in apps) {
            val app = entry.jsonObject
            assertEquals("android", app["type"]!!.jsonPrimitive.content)
            val info = app["info"]!!.jsonObject
            val pkg = info["package_name"]!!.jsonPrimitive.content
            assertTrue("package name: $pkg", packageName.matches(pkg))
            assertTrue("listed twice: $pkg", seen.add(pkg))
            val signatures = info["signatures"]!!.jsonArray
            assertTrue("no signatures for $pkg", signatures.size > 0)
            for (s in signatures) {
                val sig = s.jsonObject
                assertTrue("fingerprint for $pkg", fingerprint.matches(sig["cert_fingerprint_sha256"]!!.jsonPrimitive.content))
                assertTrue("build for $pkg", sig["build"]!!.jsonPrimitive.content in setOf("release", "userdebug"))
            }
        }
    }

    @Test fun theBrowsersMostPeopleUseAreOnIt() {
        val packages = apps.map { it.jsonObject["info"]!!.jsonObject["package_name"]!!.jsonPrimitive.content }.toSet()
        for (pkg in listOf("com.android.chrome", "org.mozilla.firefox", "com.brave.browser", "com.microsoft.emmx", "com.sec.android.app.sbrowser", "com.duckduckgo.mobile.android", "com.opera.browser"))
            assertTrue("$pkg is missing", pkg in packages)
        // Google Play services: it asks on behalf of a nearby computer when the phone is used to sign in there.
        assertTrue("com.google.android.gms" in packages)
    }

    @Test fun theNoticeDescribesThisExactFile() {
        val notice = asset("NOTICE.txt").readText()
        assertTrue(notice.contains("https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json"))
        val recorded = Regex("SHA-256:\\s+([0-9a-f]{64})").find(notice)!!.groupValues[1]
        val actual = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 0xFF) }
        assertEquals("NOTICE.txt and privileged_browsers.json are out of step", recorded, actual)
        val counts = Regex("Entries:\\s+(\\d+) packages, (\\d+) certificate fingerprints").find(notice)!!.groupValues
        assertEquals(counts[1].toInt(), apps.size)
        assertEquals(counts[2].toInt(), apps.sumOf { it.jsonObject["info"]!!.jsonObject["signatures"]!!.jsonArray.size })
    }
}
