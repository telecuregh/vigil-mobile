package app.vigil.security.workspace

import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import androidx.compose.foundation.*
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
internal fun PageReview(doc: Document, start: Int, busy: Boolean, export: (List<List<BoxMark>>) -> Unit) {
    val ctx = LocalContext.current
    val pages = doc.record.pages
    var index by remember { mutableIntStateOf(start) }
    var masks by remember { mutableStateOf(pages.map { it.marks }) }
    var reviewed by remember { mutableStateOf(setOf<Int>()) }
    val page = pages[index]
    val boxes = masks[index]
    fun change(next: List<BoxMark>) {
        masks = masks.mapIndexed { i, list -> if (i == index) next else list }
        reviewed = reviewed-index
    }
    key(index) {
        var first by remember { mutableStateOf<Offset?>(null) }
        var original by remember { mutableStateOf(false) }
        var bitmap by remember { mutableStateOf<android.graphics.Bitmap?>(null) }
        var failed by remember { mutableStateOf(false) }
        LaunchedEffect(index) {
            bitmap = withContext(Dispatchers.IO) { runCatching { ClientFiles.render(ctx,doc,index) }.getOrNull() }
            failed = bitmap == null
        }
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()),verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(raw(doc.record.name),style = MaterialTheme.typography.titleMedium)
            Row(Modifier.fillMaxWidth(),horizontalArrangement = Arrangement.SpaceBetween) {
                TextButton({ index-- },enabled = !busy && index > 0) { Text("Previous") }
                Text("Page ${index+1} of ${pages.size}")
                TextButton({ index++ },enabled = !busy && index < pages.lastIndex) { Text("Next") }
            }
            if (page.issue.isNotEmpty()) Text(page.issue,color = MaterialTheme.colorScheme.error)
            Text(if (original) "Original page" else if (first == null) "Tap two opposite corners to cover more." else "Tap the opposite corner.")
            val b = bitmap
            if (b != null) {
                Box(Modifier.fillMaxWidth().aspectRatio(b.width.toFloat()/b.height)) {
                    Image(b.asImageBitmap(),tr("Page ${index+1}"),Modifier.fillMaxSize())
                    if (!original) Canvas(Modifier.matchParentSize().semantics {
                        val count = when (boxes.size) {
                            0 -> "No redaction boxes"
                            1 -> "One redaction box"
                            else -> "${boxes.size} redaction boxes"
                        }
                        contentDescription = tr(count) + if (first == null) "" else ". " + tr("First corner selected.")
                    }.pointerInput(boxes,busy) {
                        if (!busy) detectTapGestures { point ->
                            val p = Offset((point.x/size.width).coerceIn(0f,1f),(point.y/size.height).coerceIn(0f,1f))
                            val a = first
                            if (a == null) first = p else {
                                first = null
                                val mark = BoxMark("Manual",minOf(a.x,p.x),minOf(a.y,p.y),maxOf(a.x,p.x),maxOf(a.y,p.y))
                                if (mark.right-mark.x > .005f && mark.bottom-mark.y > .005f) change(boxes+mark)
                            }
                        }
                    }) {
                        for (m in boxes) drawRect(Color.Black,Offset(m.x*size.width,m.y*size.height),
                            Size((m.right-m.x)*size.width,(m.bottom-m.y)*size.height))
                        first?.let { drawCircle(Color.Red,8.dp.toPx(),Offset(it.x*size.width,it.y*size.height)) }
                    }
                }
                Row(Modifier.horizontalScroll(rememberScrollState())) {
                    TextButton({ original = !original; first = null },enabled = !busy) { Text(if (original) "Preview boxes" else "View original") }
                    TextButton({ first = null; change(page.marks) },enabled = !busy) { Text("Reset boxes") }
                    if (first != null) TextButton({ first = null }) { Text("Cancel corner") }
                }
                Text("Check signatures, names and numbers. Text recognition can miss details.")
                for ((i,m) in boxes.withIndex()) TextButton({ change(boxes.filterIndexed { n,_ -> n != i }) },enabled = !busy) {
                    Text("Remove ${m.label} box ${i+1}")
                }
                OutlinedButton({ reviewed = reviewed+index },enabled = !busy && first == null && !original && page.issue.isEmpty()) {
                    Text(if (index in reviewed) "Page reviewed" else "Mark page reviewed")
                }
                Button({ export(masks) },enabled = !busy && !original && first == null && reviewed.size == pages.size && masks.any { it.isNotEmpty() }) {
                    Text("Save redacted PDF · ${reviewed.size}/${pages.size}")
                }
                Text("Boxes reset when you leave. Incomplete scans cannot be exported here.")
                Text("Extracted from original",style = MaterialTheme.typography.titleMedium)
                Text(raw(page.text))
            } else if (failed) Text("Could not render this page.") else CircularProgressIndicator()
        }
    }
}

@Composable
internal fun ExpenseEditor(doc: Document, busy: Boolean, view: () -> Unit, save: (Expense) -> Unit) {
    val text = remember(doc) { doc.record.pages.joinToString("\n") { it.text } }
    var row by remember(doc) { mutableStateOf(doc.record.expense ?: Expense.suggest(text)) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()),verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(raw(doc.record.name),style = MaterialTheme.typography.titleMedium)
        TextButton(view,enabled = !busy) { Text("View original · save edits first") }
        Text("Check each suggestion against the receipt. Use a minus sign for refunds. Leave tax empty if unknown.")
        @Composable fun field(label: String, value: String, edit: (String) -> Expense) {
            OutlinedTextField(value,{ row = edit(it.take(100)).copy(approved = false) },Modifier.fillMaxWidth(),
                label = { Text(label) },singleLine = true,enabled = !busy)
        }
        field("Supplier",row.supplier) { row.copy(supplier = it) }
        field("Date · YYYY-MM-DD",row.date) { row.copy(date = it) }
        field("Currency · GBP, GHS, USD…",row.currency) { row.copy(currency = it.uppercase().take(3)) }
        field("Total · 0.00",row.total) { row.copy(total = it) }
        field("Tax · 0.00",row.tax) { row.copy(tax = it) }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton({ save(row.copy(approved = false)) },enabled = !busy) { Text("Save draft") }
            Button({ save(row.copy(approved = true)) },enabled = !busy && row.valid()) { Text("Approve row") }
        }
        Text("Receipt text",style = MaterialTheme.typography.titleMedium)
        Text(raw(text.take(8000)))
    }
}
