@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import android.Manifest
import android.app.PendingIntent
import android.content.*
import android.content.pm.PackageManager
import android.hardware.*
import android.hardware.usb.*
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.*
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.*
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.*
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.*
import app.vigil.security.vision.*
import app.vigil.security.ai.live.LiveAiCard
import app.vigil.security.ai.live.LiveFacts
import app.vigil.security.ai.live.LiveKind
import app.vigil.security.ui.EventNav
import app.vigil.security.license.Licensing
import android.os.SystemClock
import kotlinx.coroutines.*
import kotlin.math.*
import app.vigil.security.ui.spoken
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.picture
import androidx.compose.ui.semantics.*

private val glow=Color(0xff55efc4)   // a11y-on: #0D1922
private val darkPanel=Color(0xff0d1922)   // a11y-ok: dark panel with white or glow text

internal object SensorExcerpt {
    private var latest:Pair<Long,String>?=null
    fun select(text:String){latest=SystemClock.elapsedRealtime() to text}
    fun consume():String?{
        val (time,text)=latest?:return null
        latest=null
        return text.takeIf {SystemClock.elapsedRealtime()-time in 0..60000L}
    }
}
@Composable private fun DiscussReading(text:String){
    OutlinedButton({
        if(Licensing.has(Licensing.Feature.AI_ASSISTANT)){
            SensorExcerpt.select("Selected observation · "+java.util.Date()+"\n"+text)
            EventNav.request.value="assistant"
        }else EventNav.request.value="license"
    }){Text("Ask ShieldLark about this reading")}
}

@Composable fun VisionScreen(){
    var tab by remember { mutableIntStateOf(0) }
    Column(Modifier.fillMaxSize().padding(horizontal=16.dp)){
        Text("Sensor vision",Modifier.asHeading(),style=MaterialTheme.typography.headlineSmall,fontWeight=FontWeight.Bold)
        Row(Modifier.horizontalScroll(rememberScrollState()),horizontalArrangement=Arrangement.spacedBy(8.dp)){
            listOf("Camera","Magnetic","Thermal","Import").forEachIndexed{i,name->
                FilterChip(tab==i,{tab=i},{Text(name)})
            }
        }
        key(tab){
            Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(12.dp)){
                when(tab){
                    0->Optics()
                    1->FieldMeter()
                    2->ThermalViewer()
                    else->ImportedViewer()
                }
                Spacer(Modifier.height(24.dp))
            }
        }
    }
}

@Composable private fun Optics(){
    val context=LocalContext.current
    val view=LocalView.current
    var active by remember{mutableStateOf(false)}
    var front by remember{mutableStateOf(false)}
    var band by remember{mutableStateOf(Band.DARK)}
    var gain by remember{mutableFloatStateOf(4f)}
    var frame by remember{mutableStateOf<ViewFrame?>(null)}
    var status by remember{mutableStateOf("Use in an authorized space. No photos or audio are saved.")}
    var feed by remember{mutableStateOf<OpticalFeed?>(null)}
    val permission=rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()){ok->
        status=if(ok)"Access granted. Tap Start camera." else "Camera permission denied."
    }
    if(active){
        LifecycleResumeEffect(front){
            val camera=OpticalFeed(context,front,(view.display?.rotation?:0)*90,{frame=it},{status=it;active=false})
            feed=camera
            camera.band=band
            camera.gain=gain
            camera.start()
            onPauseOrDispose{ camera.close();feed=null;active=false;frame=null }
        }
    }
    Box(Modifier.fillMaxWidth().heightIn(max=420.dp).aspectRatio(1f).clip(RoundedCornerShape(22.dp)).background(darkPanel),
        contentAlignment=Alignment.Center){
        val current=frame
        if(current!=null && active){
            Image(current.bitmap.asImageBitmap(),tr("Live ${band.title} camera"),Modifier.fillMaxSize())
            Box(Modifier.align(Alignment.BottomStart).padding(14.dp)) { LiveMagneticBadge() }
            Text(if(front)"FRONT · LIVE" else "REAR · LIVE",Modifier.align(Alignment.TopStart).padding(14.dp)
                .background(darkPanel.copy(alpha=.88f),RoundedCornerShape(8.dp)).padding(8.dp),color=glow)
        }else Text(if(active)"Starting camera…" else status,Modifier.padding(24.dp),color=Color.White)
    }
    FlowRow(horizontalArrangement=Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)){
        Button({
            if(active){active=false;status="Camera stopped."}
            else if(ContextCompat.checkSelfPermission(context,Manifest.permission.CAMERA)==PackageManager.PERMISSION_GRANTED)active=true
            else permission.launch(Manifest.permission.CAMERA)
        }){Text(if(active)"Stop camera" else "Start camera")}
        OutlinedButton({front=!front},enabled=!active){Text(if(front)"Use rear lens" else "Use front lens")}
    }
    Row(Modifier.horizontalScroll(rememberScrollState()),horizontalArrangement=Arrangement.spacedBy(8.dp)){
        Band.entries.forEach{b->FilterChip(band==b,{band=b;feed?.band=b},{Text(b.title)})}
    }
    if(band!=Band.SOURCE){
        Text("Enhancement · %.1f".format(gain))
        Slider(gain,{gain=it;feed?.gain=it},Modifier.spoken("Enhancement","%.1f".format(gain)),valueRange=1f..8f)
    }
    frame?.let{
        Text(it.detail,style=MaterialTheme.typography.bodyMedium)
        DiscussReading(it.detail+"\nVisible camera luminance only. No measurement of heat, distance or wavelength.")
    }
    LiveAiCard(LiveKind.SENSOR_VISION,{LiveFacts.vision(active && frame!=null,band,front,frame?.average?:-1,frame?.peak?:-1)},
        // A copy: the AI never holds on to the picture that is on the screen.
        {frame?.bitmap?.copy(android.graphics.Bitmap.Config.ARGB_8888,false)})
    Text(when(band){
        Band.SOURCE->"Center crop of camera brightness. The phone may adjust exposure."
        Band.DARK->"Hold still. Frame averaging and contrast enhancement need some light. Noise can look like detail."
        Band.EDGES->"Highlights brightness boundaries. Stronger gain also emphasizes noise."
        Band.CHANGE->"Mint highlights changes relative to recent frames. Camera movement and automatic exposure also cause changes."
        Band.LIGHT->"Highlights bright pixels. Compare an ordinary remote control with its button pressed and released. Some lenses filter near-infrared. Visible reflections also light up. This cannot identify wavelengths or heat."
    },style=MaterialTheme.typography.bodySmall)
}

@Composable private fun LiveMagneticBadge(){
    val manager=LocalContext.current.getSystemService(SensorManager::class.java)
    val sensor=remember {manager.getDefaultSensor(Sensor.TYPE_MAGNETIC_FIELD)} ?:return
    var label by remember {mutableStateOf("")}
    var updated by remember {mutableLongStateOf(0L)}
    LifecycleResumeEffect(sensor){
        val listener=object:SensorEventListener{
            override fun onAccuracyChanged(sensor:Sensor?,accuracy:Int){}
            override fun onSensorChanged(event:SensorEvent){
                val now=SystemClock.elapsedRealtime()
                if(now-updated<180 || event.values.size<3)return
                val (x,y,z)=event.values
                val magnitude=sqrt(x*x+y*y+z*z)
                label=if(!magnitude.isFinite() || event.accuracy<SensorManager.SENSOR_STATUS_ACCURACY_MEDIUM)
                    "Field · low accuracy" else "Field at phone · %.1f µT".format(magnitude)
                updated=now
            }
        }
        manager.registerListener(listener,sensor,SensorManager.SENSOR_DELAY_UI)
        onPauseOrDispose{manager.unregisterListener(listener);label=""}
    }
    LaunchedEffect(Unit){
        while(isActive){
            delay(500)
            if(SystemClock.elapsedRealtime()-updated>1600)label=""
        }
    }
    if(label.isNotEmpty())Text(label,Modifier.background(darkPanel.copy(alpha=.88f),RoundedCornerShape(8.dp)).padding(8.dp),color=glow)
}

private data class MagneticPoint(val x:Float,val y:Float,val z:Float,val magnitude:Float,val quality:Int)
@Composable private fun FieldMeter(){
    val context=LocalContext.current
    val manager=remember{context.getSystemService(SensorManager::class.java)}
    val sensor=remember{manager.getDefaultSensor(Sensor.TYPE_MAGNETIC_FIELD)}
    var samples by remember{mutableStateOf(emptyList<MagneticPoint>())}
    var baseline by remember{mutableStateOf<Float?>(null)}
    var problem by remember{mutableStateOf("")}
    var updated by remember {mutableLongStateOf(0L)}
    LaunchedEffect(Unit){
        while(isActive){
            delay(500)
            if(SystemClock.elapsedRealtime()-updated>2000 && samples.isNotEmpty()){
                samples=emptyList()
                baseline=null
                problem="No recent magnetic measurements."
            }
        }
    }
    if(sensor==null){ Text("No accessible geomagnetic sensor.");return }
    LifecycleResumeEffect(sensor){
        var last=0L
        val listener=object:SensorEventListener{
            override fun onAccuracyChanged(s:Sensor?,accuracy:Int){}
            override fun onSensorChanged(e:SensorEvent){
                if(e.timestamp-last<90000000L || e.values.size<3)return
                last=e.timestamp
                val (x,y,z)=e.values
                val v=sqrt(x*x+y*y+z*z)
                if(v.isFinite()){
                    updated=SystemClock.elapsedRealtime()
                    samples=samples.takeLast(99)+MagneticPoint(x,y,z,v,e.accuracy)
                }
            }
        }
        if(!manager.registerListener(listener,sensor,SensorManager.SENSOR_DELAY_UI))problem="Sensor could not start."
        onPauseOrDispose{manager.unregisterListener(listener);samples=emptyList();baseline=null}
    }
    val now=samples.lastOrNull()
    Text(sensor.name)
    if(now==null){Text(problem.ifBlank{"Waiting for a measurement…"});return}
    val recent=samples.takeLast(20)
    val valid=recent.size==20 && recent.all{it.quality>=SensorManager.SENSOR_STATUS_ACCURACY_MEDIUM}
    val peak=samples.maxOf{it.magnitude}
    val low=samples.minOf{it.magnitude}
    Surface(color=darkPanel,shape=RoundedCornerShape(20.dp)){
        Column(Modifier.fillMaxWidth().padding(18.dp),verticalArrangement=Arrangement.spacedBy(8.dp)){
            Text("%.1f µT".format(now.magnitude),color=glow,style=MaterialTheme.typography.headlineLarge)
            Text("X %.1f   Y %.1f   Z %.1f µT".format(now.x,now.y,now.z),color=Color.White)
            Canvas(Modifier.fillMaxWidth().height(150.dp).picture("Graph of the magnetic field. Now %.1f, lowest %.1f, highest %.1f microtesla.".format(now.magnitude,low,peak))){
                fun point(i:Int)=Offset(size.width*i/99f,size.height*(.95f-.9f*(samples[i].magnitude-low)/max(1f,peak-low)))
                for(i in 1 until samples.size)drawLine(glow,point(i-1),point(i),3f)
            }
            Text("Range %.1f – %.1f µT".format(low,peak),color=Color.White)
        }
    }
    if(!valid)Text("Waiting for 20 reliable samples. Keep away from magnetic cases and chargers.")
    if(valid)baseline?.let{Text("Reference %.1f µT · change %+.1f µT".format(it,now.magnitude-it))}
    Button({baseline=recent.map{it.magnitude}.sorted()[10]},enabled=valid){Text("Set local reference")}
    if(valid)DiscussReading("Local magnetic field %.1f µT. ".format(now.magnitude)+
        (baseline?.let{"Reference %.1f µT. ".format(it)}?:"No reference. ")+
        "The sensor cannot identify the source or establish safety.")
    Text("This sensor measures the field at the phone. Move slowly while keeping the same orientation. Changes cannot establish what caused them or where an object is.")
}

@Composable private fun ThermalViewer(){
    val context=LocalContext.current
    val usb=remember{context.getSystemService(UsbManager::class.java)}
    val scope=rememberCoroutineScope()
    var devices by remember {mutableStateOf(emptyList<UsbDevice>())}
    var job by remember{mutableStateOf<Job?>(null)}
    var status by remember{mutableStateOf("No thermal data. Connect a compatible USB sensor or import a measured grid.")}
    var values by remember{mutableStateOf<FloatArray?>(null)}
    var selected by remember{mutableIntStateOf(12*32+16)}
    var locked by remember{mutableStateOf<Pair<Float,Float>?>(null)}
    var streaming by remember{mutableStateOf(false)}
    fun refresh(){
        devices=runCatching {usb?.deviceList?.values?.filter{it.thermalInputs().isNotEmpty()}.orEmpty()}.getOrDefault(emptyList())
    }
    fun stop(){
        job?.cancel()
        job=null
        if(streaming){values=null;status="Thermal stream stopped."}
        streaming=false
    }
    LifecycleResumeEffect(Unit){
        refresh()
        onPauseOrDispose{ stop() }
    }
    val pick=rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()){uri->
        if(uri!=null){
            stop();values=null;locked=null
            job=scope.launch{
                try{
                    values=withContext(Dispatchers.IO){
                        val file=checkNotNull(context.contentResolver.openInputStream(uri))
                        file.bufferedReader().use{r->
                            val data=CharArray(32001)
                            var n=0
                            while(n<data.size){
                                val k=r.read(data,n,data.size-n)
                                if(k<0)break
                                n+=k
                            }
                            ThermalGrid.parse(String(data,0,n))
                        }
                    }
                    status="Imported grid · reported °C · source unverified"
                }catch(e:CancellationException){throw e}
                catch(_:Exception){status="Invalid grid. Use 24 rows of 32 comma-separated Celsius values."}
            }
        }
    }
    Text("Live USB thermal sensor",fontWeight=FontWeight.Bold)
    val grid=values
    if(grid==null)Box(Modifier.fillMaxWidth().aspectRatio(4/3f).background(darkPanel,RoundedCornerShape(20.dp)),contentAlignment=Alignment.Center){
        Text("Waiting for thermal data",color=Color.White)
    } else {
        val lo=grid.minOrNull()!!
        val hi=grid.maxOrNull()!!
        val floor=locked?.first?:lo
        val ceiling=locked?.second?:max(hi,lo+.1f)
        // Tapping a cell is a precise gesture, so a screen reader or switch user can move the selected cell with actions instead.
        fun move(cols:Int,rows:Int):Boolean{
            selected=(selected/32+rows).coerceIn(0,23)*32+(selected%32+cols).coerceIn(0,31)
            return true
        }
        Canvas(Modifier.fillMaxWidth().aspectRatio(4/3f).clip(RoundedCornerShape(16.dp)).semantics{
            role=Role.Image
            contentDescription=tr("Heat picture. Selected %.1f °C, coldest %.1f, hottest %.1f.".format(grid[selected],lo,hi))
            customActions=listOf(
                CustomAccessibilityAction("Move left"){move(-1,0)},CustomAccessibilityAction("Move right"){move(1,0)},
                CustomAccessibilityAction("Move up"){move(0,-1)},CustomAccessibilityAction("Move down"){move(0,1)})
        }.pointerInput(Unit){
            detectTapGestures{pos-> selected=(pos.y*24/size.height).toInt().coerceIn(0,23)*32+(pos.x*32/size.width).toInt().coerceIn(0,31)}
        }){
            val w=size.width/32;val h=size.height/24
            for(i in grid.indices)drawRect(Color(ThermalGrid.color((grid[i]-floor)/(ceiling-floor))),
                Offset(i%32*w,i/32*h),androidx.compose.ui.geometry.Size(w+1,h+1))
            val center=Offset((selected%32+.5f)*w,(selected/32+.5f)*h)
            drawCircle(Color.Black,9f,center)
            drawCircle(Color.White,5f,center)
        }
        Text("Selected %.1f °C · min %.1f · max %.1f".format(grid[selected],lo,hi))
        DiscussReading(status+"\nSelected %.1f °C · min %.1f °C · max %.1f °C. Calibration and emissivity unverified. No safety conclusions.".format(grid[selected],lo,hi))
        Text("Tap a cell · scale %.1f to %.1f °C".format(floor,ceiling))
        OutlinedButton({locked=if(locked==null)floor to ceiling else null}){Text(if(locked==null)"Lock color scale" else "Auto scale")}
    }
    Text(status)
    if(streaming) Button({stop()}){Text("Stop thermal stream")}
    else {
        FlowRow(horizontalArrangement=Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)){
            Button({refresh();status="Found ${devices.size} USB serial candidates. Only select your ShieldLark bridge."}){Text("Find USB")}
            OutlinedButton({pick.launch(arrayOf("text/*","application/csv","application/octet-stream"))}){Text("Import CSV")}
        }
        devices.forEach{device->
            OutlinedButton({
                try{
                    if(usb==null){status="USB host unavailable."}else if(!usb.hasPermission(device)){
                        val intent=Intent(context.packageName+".THERMAL_ACCESS").setPackage(context.packageName)
                        usb.requestPermission(device,PendingIntent.getBroadcast(context,device.deviceId,intent,PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
                        status="After granting USB permission, select this bridge again."
                    }else{
                        stop();values=null;locked=null;streaming=true;status="Waiting for a valid sensor packet…"
                        job=scope.launch{
                            try{
                                thermalFrames(usb,device){
                                    values=it
                                    status="USB · live 32 × 24 · tap a cell"
                                }
                            }catch(e:CancellationException){throw e}
                            catch(_:Exception){
                                values=null;streaming=false
                                status="No valid thermal stream. Check the bridge, sensor, cable and permissions."
                            }
                        }
                    }
                }catch(_:Exception){status="USB access unavailable."}
            }){Text("Connect bridge · %04x:%04x · #%d".format(device.vendorId,device.productId,device.deviceId))}
        }
    }
    Text("Requires the ShieldLark MLX90640 bridge for live heat imaging. A USB serial port alone does not establish compatibility. CSV accepts a 32 × 24 Celsius grid. Reflections and material properties affect readings. Do not use for medical or safety decisions.",style=MaterialTheme.typography.bodySmall)
}

@Composable private fun ImportedViewer() {
    val context = LocalContext.current
    var source by remember { mutableStateOf<android.net.Uri?>(null) }
    var video by remember { mutableStateOf(false) }
    var position by remember { mutableFloatStateOf(.5f) }
    var gain by remember { mutableFloatStateOf(4f) }
    var mode by remember { mutableStateOf(Band.DARK) }
    var attempt by remember { mutableIntStateOf(0) }
    fun select(uri:android.net.Uri?, movie:Boolean) {
        if (uri == null) return
        source = uri
        video = movie
        position = .5f
        mode = Band.DARK
        attempt++
    }
    val photo = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { select(it,false) }
    val movie = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { select(it,true) }
    FlowRow(horizontalArrangement=Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Button({photo.launch("image/*")}) { Text("Import photo") }
        OutlinedButton({movie.launch("video/*")}) { Text("Import video") }
    }
    Text("Local analysis · center crop. No upload. For measured heat grids, use Thermal → Import CSV.")
    val uri = source ?: return
    if (video) {
        Text("Video position · ${(position*100).roundToInt()}%")
        Slider(position, {position=it}, Modifier.spoken("Video position","${(position*100).roundToInt()}%"))
    }
    val choices = Band.entries.filter { it != Band.CHANGE || (video && position > 0f) }
    val selected = if (mode in choices) mode else Band.SOURCE
    Row(Modifier.horizontalScroll(rememberScrollState()),horizontalArrangement=Arrangement.spacedBy(8.dp)){
        choices.forEach { b -> FilterChip(selected==b,{mode=b},{Text(b.title)}) }
    }
    if (selected != Band.SOURCE) Slider(gain,{gain=it},Modifier.spoken("Enhancement","%.1f".format(gain)),valueRange=1f..8f)
    key(attempt,position) {
        var sample by remember { mutableStateOf<ImportedOptics?>(null) }
        var error by remember { mutableStateOf(false) }
        val seek = position
        val moving = video
        LaunchedEffect(Unit) {
            delay(180)
            try {
                sample = withContext(Dispatchers.IO) { readOptics(context,uri,moving,seek) }
            } catch (cancelled:CancellationException) {
                throw cancelled
            } catch (_:Exception) { error=true }
        }
        val data = sample
        if (data == null) Text(if(error) "Cannot decode this file. Try a local JPEG or MP4." else "Reading file…")
        else {
            val frame = remember(data,selected,gain) { data.render(selected,gain) }
            Text(frame.detail,color=MaterialTheme.colorScheme.primary)
            Image(frame.bitmap.asImageBitmap(),tr(frame.detail),Modifier.fillMaxWidth().aspectRatio(1f))
            if (selected == Band.CHANGE) Text("Compares nearby frames up to 0.2 seconds apart. Seeking and camera shake can affect results.")
            DiscussReading(frame.detail+" · File only. No live sensor readings or temperature data.")
        }
    }
    OutlinedButton({source=null}) { Text("Clear file") }
}
