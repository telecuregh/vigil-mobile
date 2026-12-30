package app.vigil.security.sos

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** What only the source can show: every emergency text takes the one tracked way, and an SOS can always be ended. */
class SosWiringTest {
    private val src = File("src/main/kotlin/app/vigil/security")
    private fun read(f: String) = File(src, f).readText()

    @Test fun noTextGoesWithoutAskingAndroidWhatBecameOfIt() {
        val senders = src.walkTopDown().filter { it.extension == "kt" }.flatMap { f -> f.readLines().filter { Regex("\\.send(Multipart)?TextMessage\\(").containsMatchIn(it) }.map { f.name to it } }.toList()
        assertEquals(setOf("Outbox.kt", "SosSender.kt"), senders.map { it.first }.toSet())
        assertFalse(senders.any { Regex("null\\s*,\\s*null\\s*\\)").containsMatchIn(it.second) })
    }

    @Test fun theSosCanBeEndedFromBothNoticesAndWhenSharingStops() {
        val service = read("family/FamilyLocationService.kt")
        assertTrue("SosSender.ACTION_END" in service && "FamilySosManager.sharingStopped(this)" in service && "FamilySosManager.expireIfDue(this)" in service)
        assertTrue("tr(\"End SOS\")" in read("sos/SosSender.kt"))
    }

    @Test fun theReceiverIsClosedToOtherAppsAndItsRequestsCannotBeChanged() {
        val manifest = File("src/main/AndroidManifest.xml").readText()
        assertTrue("<receiver android:name=\".sos.SosReceiver\" android:exported=\"false\" />" in manifest)
        assertFalse("FLAG_MUTABLE" in read("sos/SosSender.kt"))
    }

    @Test fun aRepeatedCallForHelpNeverCalls911Again() {
        val again = read("family/FamilySosManager.kt").substringAfter("Trigger.AGAIN -> {").substringBefore("Trigger.START")
        assertTrue("text(app" in again); assertFalse("911" in again)
    }
}
