package app.vigil.security.vision

import android.content.Context
import android.graphics.Bitmap
import android.graphics.ImageFormat
import android.hardware.camera2.*
import android.media.ImageReader
import android.os.*
import java.io.Closeable
import kotlin.math.*

/** [average] and [peak]: brightness from 0 to 255, or -1 when it was not measured. */
internal data class ViewFrame(val bitmap: Bitmap, val detail: String, val average: Int = -1, val peak: Int = -1)

@Suppress("DEPRECATION")
internal class OpticalFeed(ctx:Context,private val front:Boolean,private val rotation:Int,
    private val publish:(ViewFrame)->Unit, private val error:(String)->Unit):Closeable {
    private val manager=ctx.getSystemService(CameraManager::class.java)
    private val worker=HandlerThread("VigilOptics").apply { start() }
    private val handler=Handler(worker.looper)
    private val ui=Handler(Looper.getMainLooper())
    private var reader:ImageReader?=null
    private var device:CameraDevice?=null
    private var session:CameraCaptureSession?=null
    @Volatile private var closed=false
    @Volatile var band=Band.DARK
    @Volatile var gain=4f
    private var last=0L
    private val side=360
    private val stack=LightStack(side)
    private val raw=IntArray(side*side)
    private var boost="Standard exposure"
    private fun fail(why:String) { ui.post { if(!closed) error(why) } }
    private val timeout=Runnable { fail("Camera stalled. Close other camera apps and retry.") }
    @android.annotation.SuppressLint("MissingPermission")
    fun start() {
        handler.postDelayed(timeout,10000)
        handler.post {
            if(closed)return@post
            try {
                val facing=if(front)CameraCharacteristics.LENS_FACING_FRONT else CameraCharacteristics.LENS_FACING_BACK
                val id=manager.cameraIdList.firstOrNull {manager.getCameraCharacteristics(it)[CameraCharacteristics.LENS_FACING]==facing}
                    ?:return@post fail("No matching camera available.")
                val c=manager.getCameraCharacteristics(id)
                val size=c[CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP]?.getOutputSizes(ImageFormat.YUV_420_888)
                    ?.filter{min(it.width,it.height)>=360 && it.width*it.height<=2100000}
                    ?.minByOrNull{abs(it.width*it.height-640*480)} ?:return@post fail("No suitable camera stream.")
                val angle=((c[CameraCharacteristics.SENSOR_ORIENTATION]?:0)+(if(front)rotation else -rotation)+360)%360
                val source=ImageReader.newInstance(size.width,size.height,ImageFormat.YUV_420_888,3)
                reader=source
                source.setOnImageAvailableListener({r->
                    if(!closed)try{
                        r.acquireLatestImage()?.use { image ->
                            val now=SystemClock.elapsedRealtime()
                            if(now-last<80)return@use
                            last=now
                            handler.removeCallbacks(timeout)
                            handler.postDelayed(timeout,5000)
                            val crop=image.cropRect
                            val n=min(crop.width(),crop.height())
                            val plane=image.planes.first()
                            val buf=plane.buffer
                            for(y in 0 until side)for(x in 0 until side) {
                                val px=if(front)side-1-x else x
                                val u=when(angle){90->y;180->side-1-px;270->side-1-y;else->px}
                                val v=when(angle){90->side-1-px;180->side-1-y;270->px;else->y}
                                val col=crop.centerX()-n/2+(2*u+1)*n/(2*side)
                                val row=crop.centerY()-n/2+(2*v+1)*n/(2*side)
                                raw[y*side+x]=buf.get(buf.position()+row*plane.rowStride+col*plane.pixelStride).toInt() and 255
                            }
                            val mode=band
                            val result=stack.render(raw,mode,gain)
                            val bm=Bitmap.createBitmap(result.pixels,side,side,Bitmap.Config.ARGB_8888)
                            val detail="${mode.title} · $boost\nMean luma ${result.average}/255 · peak ${result.peak}/255"+
                                if(result.range<5)"\nVery little contrast. Add light or move to a textured scene." else ""
                            ui.post { if(!closed && mode==band)publish(ViewFrame(bm,detail,result.average,result.peak)) }
                        }
                    }catch(_:Exception){fail("Frame unavailable. Restart the camera.")}
                },handler)
                manager.openCamera(id,object:CameraDevice.StateCallback(){
                    override fun onDisconnected(camera:CameraDevice){camera.close();fail("Camera disconnected.")}
                    override fun onError(camera:CameraDevice,code:Int){camera.close();fail("Camera unavailable ($code).")}
                    override fun onOpened(camera:CameraDevice){
                        if(closed){camera.close();return}
                        device=camera
                        try{
                            camera.createCaptureSession(listOf(source.surface),object:CameraCaptureSession.StateCallback(){
                                override fun onConfigureFailed(s:CameraCaptureSession){s.close();fail("Camera configuration unavailable.")}
                                override fun onConfigured(s:CameraCaptureSession){
                                    if(closed){s.close();return}
                                    session=s
                                    fun preview(enable:Boolean){
                                        val request=camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW)
                                        request.addTarget(source.surface)
                                        if(Build.VERSION.SDK_INT>=35 && enable){
                                            request.set(CaptureRequest.CONTROL_AE_MODE,CameraMetadata.CONTROL_AE_MODE_ON_LOW_LIGHT_BOOST_BRIGHTNESS_PRIORITY)
                                            boost="Boost requested"
                                        }
                                        s.setRepeatingRequest(request.build(),object:CameraCaptureSession.CaptureCallback(){
                                            override fun onCaptureCompleted(session:CameraCaptureSession,request:CaptureRequest,result:TotalCaptureResult){
                                                if(Build.VERSION.SDK_INT>=35 && enable)
                                                    boost=when(result[CaptureResult.CONTROL_LOW_LIGHT_BOOST_STATE]){
                                                        CameraMetadata.CONTROL_LOW_LIGHT_BOOST_STATE_ACTIVE->"Hardware boost active"
                                                        CameraMetadata.CONTROL_LOW_LIGHT_BOOST_STATE_INACTIVE->"Hardware boost idle"
                                                        else->"Boost unconfirmed"
                                                    }
                                            }
                                        },handler)
                                    }
                                    val supported=Build.VERSION.SDK_INT>=35 &&
                                        c[CameraCharacteristics.CONTROL_AE_AVAILABLE_MODES]?.contains(CameraMetadata.CONTROL_AE_MODE_ON_LOW_LIGHT_BOOST_BRIGHTNESS_PRIORITY)==true
                                    try{preview(supported)}catch(_:Exception){
                                        boost="Standard exposure"
                                        try{preview(false)}catch(_:Exception){fail("Unable to start preview.")}
                                    }
                                }
                            },handler)
                        }catch(_:Exception){fail("Unable to configure preview.")}
                    }
                },handler)
            }catch(_:Exception){fail("Camera unavailable. Check camera access.")}
        }
    }
    override fun close(){
        closed=true
        handler.post {
            handler.removeCallbacks(timeout)
            runCatching{session?.close()}
            runCatching{device?.close()}
            runCatching{reader?.close()}
            worker.quitSafely()
        }
    }
}
