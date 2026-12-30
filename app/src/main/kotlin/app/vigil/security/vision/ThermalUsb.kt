package app.vigil.security.vision

import android.hardware.usb.*
import android.os.SystemClock
import kotlinx.coroutines.*

internal fun UsbDevice.thermalInputs():List<UsbInterface> = (0 until interfaceCount).map { getInterface(it) }
    .filter { it.interfaceClass==UsbConstants.USB_CLASS_CDC_DATA &&
        (0 until it.endpointCount).any {i-> it.getEndpoint(i).direction==UsbConstants.USB_DIR_IN && it.getEndpoint(i).type==UsbConstants.USB_ENDPOINT_XFER_BULK} }

/** Reads the last CDC data interface, matching the bridge's CircuitPython data port. */
internal suspend fun thermalFrames(manager:UsbManager,device:UsbDevice,show:(FloatArray)->Unit)=withContext(Dispatchers.IO){
    val port=device.thermalInputs().last()
    val control=(0 until device.interfaceCount).map{device.getInterface(it)}
        .last{it.id<port.id && it.interfaceClass==UsbConstants.USB_CLASS_COMM}
    val endpoint=(0 until port.endpointCount).map{port.getEndpoint(it)}
        .first{it.direction==UsbConstants.USB_DIR_IN && it.type==UsbConstants.USB_ENDPOINT_XFER_BULK}
    val connection=checkNotNull(manager.openDevice(device))
    try{
        check(connection.claimInterface(port,false))
        check(connection.controlTransfer(0x21,0x22,1,control.id,null,0,1000)>=0)
        val decoder=ThermalStream()
        val bytes=ByteArray(4096)
        var last=SystemClock.elapsedRealtime()
        while(isActive){
            val n=connection.bulkTransfer(endpoint,bytes,bytes.size,400)
            if(n<=0)delay(30)
            for(i in 0 until n){
                val temperatures=decoder.accept(bytes[i]) ?:continue
                last=SystemClock.elapsedRealtime()
                withContext(Dispatchers.Main){show(temperatures)}
            }
            check(SystemClock.elapsedRealtime()-last<5000)
        }
    }finally{
        runCatching {connection.controlTransfer(0x21,0x22,0,control.id,null,0,200)}
        runCatching {connection.releaseInterface(port)}
        connection.close()
    }
}
