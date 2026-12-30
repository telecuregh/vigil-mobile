package app.vigil.security.radar

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import kotlinx.coroutines.delay
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import java.util.UUID
import kotlin.coroutines.resume

/**
 * Makes an unknown tracker near you beep so you can find it, using the anti-stalking "non-owner play sound"
 * commands that trackers expose to anyone nearby (the same ones Apple's and Google's tracker alerts use):
 *  - AirTag:                      service 7DFC9000-…, characteristic 7DFC9001-…, write 0xAF
 *  - Find My network accessories: service FD44, characteristic 4F860003-…, write 01 00 03
 *  - DULT standard trackers:      service 15190001-…, characteristic 8E0C0001-…, write Sound_Start (0x0300, little-endian)
 * Tile and some older tags have no such command; for those, use the Find-it meter.
 */
object TrackerSound {
    private val AIRTAG_SVC = UUID.fromString("7DFC9000-7D1C-4951-86AA-8D9728F8D66C")
    private val AIRTAG_CHR = UUID.fromString("7DFC9001-7D1C-4951-86AA-8D9728F8D66C")
    private val FINDMY_SVC = UUID.fromString("0000FD44-0000-1000-8000-00805F9B34FB")
    private val FINDMY_CHR = UUID.fromString("4F860003-943B-49EF-BED4-2F730304427A")
    private val DULT_SVC = UUID.fromString("15190001-12F4-C226-88ED-2AC5579F2A85")
    private val DULT_CHR = UUID.fromString("8E0C0001-1D68-FB92-BF61-48377421680E")

    sealed class Result {
        object Played : Result()
        /** [retry]: the link failed (worth one more try); false when the tag answered and can't or won't beep. */
        data class Failed(val why: String, val retry: Boolean = false) : Result()
    }

    private const val NO_ANSWER = "The tag didn't answer. Tags only accept this from a few feet away, and Apple and Google tags only " +
        "while they're away from their owner. Move closer and try again, or use the Find-it meter."

    @SuppressLint("MissingPermission")
    suspend fun play(ctx: Context, mac: String): Result {
        val adapter: BluetoothAdapter = (ctx.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager).adapter
            ?: return Result.Failed("Bluetooth is not available.")
        if (!adapter.isEnabled) return Result.Failed("Turn Bluetooth on first.")
        // Two tries: Android's first connection to a tag that just changed its address often fails with a generic error.
        var last: Result = Result.Failed(NO_ANSWER)
        for (attempt in 1..2) {
            // Prefer the device object from the latest scan: it carries the tag's current (random) address and its address type,
            // which a bare address string does not, so the connection reaches the tag after it changed its address.
            val device = BluetoothTracker.bluetoothDeviceFor(mac)
                ?: runCatching { adapter.getRemoteDevice(mac) }.getOrNull() ?: return Result.Failed("This tag's address is not valid.")
            val r = attemptOnce(ctx, device)
            if (r is Result.Played || (r is Result.Failed && !r.retry)) return r
            last = r
            if (attempt == 1) delay(1_000)
        }
        return last
    }

    @SuppressLint("MissingPermission")
    private suspend fun attemptOnce(ctx: Context, device: android.bluetooth.BluetoothDevice): Result {
        var gattRef: BluetoothGatt? = null
        val main = Handler(Looper.getMainLooper())
        val r = withTimeoutOrNull(15_000) {
            suspendCancellableCoroutine<Result> { cont ->
                fun done(x: Result) { if (cont.isActive) cont.resume(x); runCatching { gattRef?.disconnect(); gattRef?.close() } }
                val cb = object : BluetoothGattCallback() {
                    override fun onConnectionStateChange(g: BluetoothGatt, status: Int, state: Int) {
                        if (state == BluetoothProfile.STATE_CONNECTED) {
                            // Some phones drop the link if services are requested in the same instant it comes up.
                            main.postDelayed({ if (!runCatching { g.discoverServices() }.getOrDefault(false)) done(Result.Failed("Couldn't talk to the tag.", retry = true)) }, 400)
                        } else if (state == BluetoothProfile.STATE_DISCONNECTED) done(Result.Failed(NO_ANSWER, retry = true))
                    }
                    override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
                        val (chr, value) = g.getService(AIRTAG_SVC)?.getCharacteristic(AIRTAG_CHR)?.let { it to byteArrayOf(0xAF.toByte()) }
                            ?: g.getService(FINDMY_SVC)?.getCharacteristic(FINDMY_CHR)?.let { it to byteArrayOf(0x01, 0x00, 0x03) }
                            ?: g.getService(DULT_SVC)?.getCharacteristic(DULT_CHR)?.let { it to byteArrayOf(0x00, 0x03) }
                            ?: run { done(Result.Failed("This device answered but has no \"play sound\" for people nearby (Tile and some older tags don't). Use the Find-it meter instead.")); return }
                        val ok = runCatching {
                            if (Build.VERSION.SDK_INT >= 33) g.writeCharacteristic(chr, value, BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT) == android.bluetooth.BluetoothStatusCodes.SUCCESS
                            else @Suppress("DEPRECATION") run { chr.value = value; chr.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT; g.writeCharacteristic(chr) }
                        }.getOrDefault(false)
                        if (!ok) done(Result.Failed("The tag refused the request. Try again closer to it.", retry = true))
                    }
                    override fun onCharacteristicWrite(g: BluetoothGatt, c: BluetoothGattCharacteristic, status: Int) {
                        done(if (status == BluetoothGatt.GATT_SUCCESS) Result.Played
                             else Result.Failed("The tag refused to beep (code $status). Apple and Google tags only beep for people nearby while they're away from their owner."))
                    }
                }
                gattRef = runCatching { device.connectGatt(ctx, false, cb, android.bluetooth.BluetoothDevice.TRANSPORT_LE) }.getOrNull()
                if (gattRef == null) done(Result.Failed("Couldn't connect to the tag.", retry = true))
                cont.invokeOnCancellation { runCatching { gattRef?.disconnect(); gattRef?.close() } }
            }
        }
        if (r == null) runCatching { gattRef?.disconnect(); gattRef?.close() }
        return r ?: Result.Failed(NO_ANSWER, retry = true)
    }
}
