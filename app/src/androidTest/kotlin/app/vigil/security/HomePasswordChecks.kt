package app.vigil.security

import android.app.Instrumentation
import android.os.Bundle
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import app.vigil.security.i18n.Text
import app.vigil.security.core.PrivateRecords
import kotlinx.serialization.encodeToString
import app.vigil.security.iot.*
import app.vigil.security.ui.MainActivity
import app.vigil.security.ui.screens.SavedHomeDevice
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.screens.DevicePasswordStatus
import kotlinx.serialization.json.*
import androidx.compose.ui.platform.LocalContext

// Local in-memory test records only. No device discovery, network checks or entitlement changes.
@Composable
internal fun PasswordReviewFixture() {
    var home by remember {
        val result = Json.parseToJsonElement("""{"devices":[{"id":"test","flags":[],
            "defaultCredCves":[{"cve":"CVE-0000-0000"}]}]}""").jsonObject
        val device = DiscoveredDevice("test",true,friendlyName="Living room TV",maker="Test device",model="QA",firmware="1.0")
        mutableStateOf(HomeLedger("test","offline").inventory(homeProfiles(listOf(device),result),System.currentTimeMillis()))
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Home Guardian · Test devices",style=MaterialTheme.typography.titleLarge)
        val device = home.devices.single()
        SavedHomeDevice(device,true) { choice ->
            val next = home.notePassword(device,choice,System.currentTimeMillis())
            if (next != null) home = next
            next != null
        }
        SectionCard("Kitchen appliance") { DevicePasswordStatus(PasswordSignal.REVIEW) }
        SectionCard("Speaker") { DevicePasswordStatus(PasswordSignal.UNKNOWN) }
    }
}

@Composable
internal fun SetupGuideFixture() {
    val ctx = LocalContext.current
    val catalog = remember { SetupGuides.load(ctx) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Home Guardian · Test devices",style=MaterialTheme.typography.titleLarge)
        SectionCard("Brother HL-L2400DW") {
            DevicePasswordStatus(PasswordSignal.UNKNOWN,guide=catalog.match("Brother","HL-L2400DW"))
        }
        SectionCard("AXIS M3085-V") {
            DevicePasswordStatus(PasswordSignal.UNKNOWN,guide=catalog.match("Axis","M3085-V"))
        }
        SectionCard("Unlisted model") {
            DevicePasswordStatus(PasswordSignal.UNKNOWN,guide=catalog.match("Other","HL-L2400DW"))
        }
    }
}

internal fun Instrumentation.checkPasswordReview(robot: PhoneRobot, screen: MainActivity, log: Bundle) {
    val ctx = targetContext
    check(HomeGuardian.load(ctx) == null)
    // Exercise the real local record store in isolation without enrolling a home.
    val time = System.currentTimeMillis()
    val d = HomeDevice("QA fixture", "Test", "QA", "1.0", time)
    val ledger = HomeLedger("test","offline", devices=listOf(d))
    check(!HomeGuardian.notePassword(ctx, ledger, d, PasswordChoice.FACTORY))
    val noted = checkNotNull(ledger.notePassword(d, PasswordChoice.FACTORY, time))
    val file = ctx.cacheDir.resolve("password-qa.v1")
    check(!file.exists())
    try {
        val storage = PrivateRecords(file)
        check(storage.read { it } == null)
        storage.write(Json.encodeToString(noted))
        val record = file.readBytes().decodeToString()
        check(record.startsWith("VIGIL1") && "FACTORY" !in record && "QA fixture" !in record)
        check(PrivateRecords(file).read { Json.decodeFromString<HomeLedger>(it) } == noted)
        log.putString("localRecord", "encrypted note reopened, unenrolled write declined")
    } finally { file.delete() }
    robot.show("iotReview")
    fun checkCard(text: String) {
        robot.waitFor(text)
        robot.waitFor("Possible factory login risk")
        check(robot.nodes().none { it.isEditable || it.isPassword })
    }
    checkCard("Review password")
    robot.waitFor("Check for a factory password")
    robot.waitFor("Factory password status unknown")
    robot.tap("Review password")
    checkCard("Still using factory password")
    robot.tap("Cancel")
    checkCard("Review password")
    robot.tap("Review password")
    robot.tap("Still using factory password")
    checkCard("You reported a factory password")
    robot.tap("Edit password note")
    robot.tap("I changed the password")
    checkCard("You reported changing the password")
    fun capture(name: String) {
        if (!ctx.cacheDir.resolve("capture-qa").exists()) return
        Thread.sleep(300)
        lateinit var shot: android.graphics.Bitmap
        runOnMainSync {
            val root = screen.window.decorView.findViewById<android.view.View>(android.R.id.content)
            shot = android.graphics.Bitmap.createBitmap(root.width,root.height,android.graphics.Bitmap.Config.ARGB_8888)
            root.draw(android.graphics.Canvas(shot))
        }
        ctx.cacheDir.resolve(name).outputStream().use {
            check(shot.compress(android.graphics.Bitmap.CompressFormat.PNG,100,it))
        }
        shot.recycle()
    }
    capture("qa-iot.png")
    robot.tap("Edit password note")
    robot.tap("Clear note")
    checkCard("Review password")
    check(robot.nodes().none { robot.label(it).startsWith("You reported") })
    check(HomeGuardian.status.value.home == null)
    val bundled = ctx.assets.open("iot/setup-guides.json").bufferedReader().use { Json.parseToJsonElement(it.readText()).jsonObject }
    val catalog = SetupGuides.load(ctx)
    val groups = bundled.getValue("models").jsonObject
    val edition = catalog.revision + 1
    fun response(revision: Int, models: JsonObject) = buildJsonObject {
        put("setupGuides", buildJsonObject { put("revision",revision); put("models",models) })
    }
    check(SetupGuides.load(ctx,response(edition,groups)).revision == edition)
    check(SetupGuides.load(ctx,response(edition+1,JsonObject(emptyMap()))).revision == edition)
    check(SetupGuides.load(ctx,response(edition-1,groups)).revision == edition)
    check(SetupGuides.load(ctx).revision == edition)
    robot.show("iotGuides")
    robot.waitFor(FACTORY_REVIEW)
    robot.waitFor("Current password unverified")
    robot.waitFor("Follow the guide to replace any factory password with a unique one.")
    robot.waitFor("The maker asks you to create an admin login during setup.")
    robot.waitFor("Factory password status unknown")
    check(robot.nodes().count { robot.label(it) == "Manufacturer’s guide" } == 2)
    check(robot.nodes().none { it.isEditable || it.isPassword })
    capture("qa-guides.png")
    log.putString("setupGuides","models=${catalog.size}, factory, owner-created, unknown, cache, rollback and malformed update checks passed")
    log.putString("passwordReview","advisory retained, generic and unknown states, cancel, factory, changed, clear, no password entry")
}
