@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class, androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import android.graphics.Bitmap
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.withLink
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.license.Licensing
import app.vigil.security.proof.CaseFile
import app.vigil.security.proof.Clue
import app.vigil.security.proof.Excerpt
import app.vigil.security.proof.Fit
import app.vigil.security.proof.Investigation
import app.vigil.security.proof.Mark
import app.vigil.security.proof.Place
import app.vigil.security.proof.ProofStore
import app.vigil.security.proof.Proofs
import app.vigil.security.proof.Row
import app.vigil.security.proof.Sure
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.EventNav
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.announced
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.decorative
import app.vigil.security.ui.theme.color
import androidx.compose.foundation.text.selection.SelectionContainer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

/** Which alert the proof screen shows. */
object ProofFocus { val id = mutableStateOf<Long?>(null) }

private val MESSAGES = setOf(EventKind.SMS, EventKind.MESSAGE, EventKind.EMAIL)

@Composable
fun ProofScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val id = ProofFocus.id.value
    var event by remember(id) { mutableStateOf<SecurityEvent?>(null) }
    var proof by remember(id) { mutableStateOf<CaseFile?>(null) }
    var ready by remember(id) { mutableStateOf(false) }
    LaunchedEffect(id) { withContext(Dispatchers.IO) {
        // Opened by name, by the assistant say: the newest warning about a message.
        val e = EventLog.events.value.let { all -> if (id != null) all.firstOrNull { it.id == id } else EventLog.current().filter { it.severity >= Severity.MEDIUM && it.kind in MESSAGES }.maxByOrNull { it.ts }?.let { match -> all.firstOrNull { it.id==match.id } } }
        val c = e?.let { ProofStore.read(ctx, it.id) ?: fromEvent(it) }
        withContext(Dispatchers.Main) { event = e; proof = c; ready = true }
    } }
    Scaffold(topBar = { TopAppBar(colors = app.vigil.security.ui.securityBarColors(), title = { Text("Why ShieldLark warned you", modifier = Modifier.asHeading(), fontWeight = FontWeight.Bold) },
        navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, contentDescription = "Back") } }) }) { pad ->
        Column(Modifier.fillMaxSize().padding(pad).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            val e = event; val c = proof
            if (!ready) LinearProgressIndicator(Modifier.fillMaxWidth())
            else if (e == null || c == null) Text("This alert is not in the history any more.")
            else {
                val review by app.vigil.security.core.UpdateReview.report.collectAsState()
                review?.prior(e)?.let { row ->
                    row.research?.let { DomainReviewNote(it) }
                    Text("Latest review · ${row.label}. Original warning below.",fontWeight=FontWeight.Bold)
                }
                Text(e.title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(raw(listOf(e.source, DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(e.ts))).filter { it.isNotBlank() }.joinToString(" · ")), style = MaterialTheme.typography.bodySmall)
                if (e.kind in MESSAGES && (app.vigil.security.screening.NoticePreview.placeholder(c.text) &&
                        (c.text.isNotBlank() || app.vigil.security.screening.NoticePreview.placeholder(e.detail)))) {
                    SectionCard("Message unavailable") {
                        Text("ShieldLark saved a notification label, but no readable message. That label alone cannot establish a scam. Open the original conversation and ask ShieldLark to check the screen.")
                        c.clues.filterNot { app.vigil.security.screening.NoticePreview.placeholder(it.what) }.take(3).forEach { clue ->
                            Text(raw(clue.what))
                        }
                    }
                    Around(e)
                } else {
                    ProofView(if (c.basis == null) c.copy(basis = e.basis) else c)
                    if (c.sure != Sure.NONE) QuickActions(e, c)
                    Around(e)
                    Answer(e, c, onBack)
                }
                Text("This proof is kept sealed on this phone only. It goes away when you dismiss the alert.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

/** An alert from a detector that keeps no text: its own findings, one by one. */
private fun fromEvent(e: SecurityEvent): CaseFile {
    if (e.kind in setOf(EventKind.MESSAGE,EventKind.SMS) && " flagged: " in e.title &&
        !app.vigil.security.screening.NoticePreview.placeholder(e.detail)) {
        return CaseFile(sure=Sure.POSSIBLE, text=e.detail,
            clues=listOf(Clue(Place.MESSAGE,e.title.substringAfter(" flagged: "))),
            note="Only the saved preview remains. It may be incomplete.")
    }
    return Proofs.plain(when (e.kind) { EventKind.CALL -> Place.CALL; EventKind.LINK -> Place.LINK; else -> Place.OTHER },
    e.detail.lines().ifEmpty { listOf(e.title) }.filter { it.isNotBlank() }.take(20), if (e.severity >= Severity.HIGH) Sure.STRONG else Sure.POSSIBLE, e.source)
}

@Composable
private fun Answer(e: SecurityEvent, c: CaseFile, done: () -> Unit) {
    val scope = rememberCoroutineScope()
    SectionCard("Was ShieldLark right?") {
        if (e.kind in MESSAGES) {
            app.vigil.security.ui.FeedbackActions(e, c.text.ifBlank { e.detail }, proof = true)
        } else if ((e.kind == EventKind.LINK || e.kind == EventKind.CALL) && e.severity >= Severity.MEDIUM && app.vigil.security.core.EventLog.TAG_READ_ON_SCREEN !in e.tags) {
            app.vigil.security.ui.CommunityReportButton(e.kind, e.source)
        }
        OutlinedButton({
            if (Licensing.has(Licensing.Feature.AI_ASSISTANT)) { SensorExcerpt.select(Proofs.told(c)); EventNav.request.value = "assistant" } else EventNav.request.value = "license"
        }) { Text("Ask ShieldLark about this") }
        if (app.vigil.security.ui.looksLikePhone(e.source)) {
            var blocked by remember(e.id) { mutableStateOf(app.vigil.security.screening.NumberIntel.normalize(e.source) in app.vigil.security.screening.NumberIntel.blocklist()) }
            OutlinedButton({ if (blocked) app.vigil.security.screening.NumberIntel.unblock(e.source) else app.vigil.security.screening.NumberIntel.block(e.source); blocked = !blocked }) { Text(if (blocked) "Unblock this number" else "Block this number") }
        }
        TextButton({ scope.launch(Dispatchers.IO) { runCatching { EventLog.dismiss(e.id) }; withContext(Dispatchers.Main) { done() } } }) { Text("Dismiss alert") }
    }
}

private val TOP = setOf("From", "Received in", "Date", "Subject")
/** Longer than this and the rest waits behind a button: one very long text makes scrolling slow. */
private const val FIRST = 8_000

/** The other things that belong to the same attack, when there are any. */
@Composable
private fun Around(e: SecurityEvent) {
    val stories by app.vigil.security.incident.IncidentCorrelationEngine.stories.collectAsState()
    val ids = remember(stories, e.id) { stories.firstOrNull { s -> s.signals.any { it.eventId == e.id } }?.signals.orEmpty().map { it.eventId }.toSet() - e.id }
    val others = remember(ids) { EventLog.events.value.filter { it.id in ids }.sortedBy { it.ts } }
    if (others.isEmpty()) return
    SectionCard("What else belongs to it") {
        Text("ShieldLark connected these. Together they look like one attack.", style = MaterialTheme.typography.bodySmall)
        others.takeLast(6).forEach { o -> Column(Modifier.padding(vertical = 4.dp)) {
            Text(o.title, fontWeight = FontWeight.SemiBold)
            Text(raw(listOf(o.source, DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(o.ts))).filter { it.isNotBlank() }.joinToString(" · ")), style = MaterialTheme.typography.bodySmall) } }
        OutlinedButton({ EventNav.request.value = "incidents" }) { Text("Open Attack stories") }
    }
}

/** Everything in a proof file. Also used under a check the person asked for. */
@Composable
fun ProofView(c: CaseFile, showActionScore: Boolean = true) {
    RiskCardView(c, showActionScore)
    if (c.verification.isNotEmpty()) SenderCenter(c.verification)
    var expandedEvidence by remember(c) { mutableStateOf(false) }
    TextButton({ expandedEvidence = !expandedEvidence }) {
        Text(if (expandedEvidence) "Hide evidence" else "View message and evidence")
    }
    if (!expandedEvidence) return
    if (c.smsContext.isNotEmpty()) SectionCard("What this text asks") {
        c.smsContext.forEach { DetailRow(it, false) }
    }
    val tone = when (c.sure) { Sure.PROVEN -> Severity.CRITICAL.color(); Sure.STRONG -> Severity.HIGH.color(); Sure.POSSIBLE -> Severity.MEDIUM.color(); Sure.NONE -> Severity.INFO.color() }
    SectionCard {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Box(Modifier.width(6.dp).height(44.dp).background(tone, RoundedCornerShape(3.dp)))
            Column {
                Text(when (c.sure) { Sure.PROVEN -> "High-risk evidence"; Sure.STRONG -> "Strong warning signs"; Sure.POSSIBLE -> "Needs verification"; Sure.NONE -> "No warning signs found" },
                    modifier = Modifier.asHeading().announced(c.sure >= Sure.STRONG), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                Text(when (c.sure) {
                    Sure.PROVEN -> "Review the evidence before you act. Confirm the request separately."
                    Sure.STRONG -> "Review the specific warning signs before acting."
                    Sure.POSSIBLE -> "This finding has more than one possible explanation."
                    Sure.NONE -> "That is not proof that it is safe."
                }, style = MaterialTheme.typography.bodySmall)
            }
        }
        if (c.claims.isNotBlank()) Pair2("Says it is", c.claims)
        if (c.really.isNotBlank()) Pair2(if (c.verification.isNotEmpty()) "From address" else if (c.claims.isBlank()) "Where it comes from" else "Really", c.really)
    }
    // The message itself, whole, so that nobody has to open the inbox to check.
    if (c.text.isNotBlank()) SectionCard("Saved message text") {
        val marks = remember(c) { (c.clues + c.tactics).flatMap { it.marks } }
        var short by remember(c) { mutableStateOf(false) }; var rest by remember(c) { mutableStateOf(false) }
        c.headers.filter { it.label in TOP }.forEach { DetailRow(it.copy(note = ""), false) }
        if (c.headers.any { it.label in TOP }) HorizontalDivider(Modifier.padding(vertical = 6.dp))
        val shown = remember(c, short, rest) { if (short) Excerpt.of(c.text, marks, false) else listOf(Excerpt.Part(0, if (rest) c.text.length else minOf(c.text.length, FIRST))) }
        var picked by remember(c) { mutableStateOf<Int?>(null) }
        SelectionContainer { Text(marked(shown, c) { picked = if (picked == it) null else it }, style = MaterialTheme.typography.bodyMedium) }
        picked?.let { n -> c.numbered.getOrNull(n)?.let { k ->
            Column(Modifier.fillMaxWidth().padding(top = 8.dp).background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(10.dp)).padding(10.dp).announced()) {
                ClueRow("${n + 1}", k, c.text)
                c.steps.firstOrNull { s -> s.fit == Fit.DIFFERS && (s.saw == k.what || s.place == k.place && s.marks.any { m -> k.marks.any { it.start < m.end && m.start < it.end } }) }?.let { s ->
                    Text(raw(tr("A genuine one") + ": " + tr(s.real)), style = MaterialTheme.typography.bodySmall) }
                TextButton({ picked = null }) { Text("Close") }
            }
        } }
        if (!short && !rest && c.text.length > FIRST) TextButton({ rest = true }) { Text("Show the rest of the message") }
        if (marks.isNotEmpty()) Text("Colored words are what ShieldLark found. Tap them to see why. The numbers match the list below. Underlined words show how it works on you.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text("Only the words are shown. Links here do not open, and pictures are left out.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (Excerpt.cut(c.text, marks)) TextButton({ short = !short }) { Text(if (short) "Show the whole message" else "Show only the marked parts") }
    }
    if (c.steps.isNotEmpty()) Compared(c)
    if (c.clues.isNotEmpty()) SectionCard("What ShieldLark found, and why it matters") {
        c.numbered.forEachIndexed { i, k -> ClueRow("${i + 1}", k, c.text) }
    }
    if (c.tactics.isNotEmpty()) SectionCard("How it works on you") { c.tactics.forEach { ClueRow("", it, c.text) } }
    if (c.links.isNotEmpty()) SectionCard("Where the links really go") {
        val bad = c.links.filter { it.bad }
        (bad.ifEmpty { c.links }).take(8).forEach { DetailRow(it, true) }
        if (bad.isNotEmpty() && bad.size < c.links.size) Text("Other links, nothing wrong found: ${c.links.size - bad.size}", style = MaterialTheme.typography.bodySmall)
    }
    if (c.headers.isNotEmpty()) SectionCard("Sender and headers") { c.headers.forEach { DetailRow(it, false) } }
    if (c.good.isNotEmpty()) SectionCard("What speaks for it") { c.good.forEach { Bullet(it) } }
    if (c.note.isNotBlank()) Text(c.note, style = MaterialTheme.typography.bodySmall)
    if ((c.check.isNotBlank() || c.way.isNotBlank()) && c.sure != Sure.NONE) SectionCard("How to verify") {
        if (c.check.isNotBlank()) Text(c.check, style = MaterialTheme.typography.bodyMedium)
        if (c.way.isNotBlank()) Text(c.way, style = MaterialTheme.typography.bodyMedium)
    }
}

/** The investigation: every part of the message next to a genuine one, with what does not fit first. */
@Composable
private fun Compared(c: CaseFile) = SectionCard("Compared with a genuine one") {
    val (off, fits, open) = remember(c) { Investigation.count(c) }
    Text(raw(tr("Does not fit") + ": $off · " + tr("Fits") + ": $fits · " + tr("Could not be checked") + ": $open"), fontWeight = FontWeight.SemiBold)
    if (c.about.isNotBlank()) {
        Pair2("What it appears to be", tr(c.about))
        Investigation.real(c.about)?.let { k ->
            Text(k.real, Modifier.padding(top = 4.dp), style = MaterialTheme.typography.bodySmall); Text(k.never, style = MaterialTheme.typography.bodySmall) }
    }
    HorizontalDivider(Modifier.padding(vertical = 6.dp))
    c.steps.sortedBy { when (it.fit) { Fit.DIFFERS -> 0; Fit.OPEN -> 1; Fit.FITS -> 2 } }.forEach { s ->
        val tone = when (s.fit) { Fit.DIFFERS -> Severity.HIGH.color(); Fit.FITS -> Severity.INFO.color(); Fit.OPEN -> MaterialTheme.colorScheme.outline }
        Row(Modifier.fillMaxWidth().padding(vertical = 6.dp).height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Box(Modifier.width(4.dp).fillMaxHeight().background(tone, RoundedCornerShape(2.dp)))
            Column(Modifier.weight(1f)) {
                Text(s.part, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(s.saw, fontWeight = FontWeight.SemiBold)
                Text(when (s.fit) { Fit.DIFFERS -> "Does not fit"; Fit.FITS -> "Fits"; Fit.OPEN -> "Could not be checked" }, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                val quote = s.marks.firstOrNull()?.let { m -> c.text.substring(m.start.coerceIn(0, c.text.length), m.end.coerceIn(0, c.text.length)).replace('\n', ' ').trim() }.orEmpty()
                if (quote.isNotBlank() && s.place == Place.MESSAGE) Text(raw("“${if (quote.length > 110) quote.take(107) + "..." else quote}”"), style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Serif)
                Text(s.real, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun Pair2(label: String, value: String) = Column(Modifier.padding(top = 6.dp)) {
    Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    Text(raw(value), fontWeight = FontWeight.SemiBold)
}

@Composable
private fun ClueRow(n: String, k: Clue, text: String) = Row(Modifier.fillMaxWidth().padding(vertical = 5.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
    if (n.isNotEmpty()) Text(raw(n), Modifier.background((if (k.strong) Severity.HIGH else Severity.MEDIUM).color().copy(alpha = .28f), RoundedCornerShape(6.dp)).padding(horizontal = 7.dp, vertical = 1.dp), fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.onBackground)
    Column(Modifier.weight(1f)) {
        Text(k.what, fontWeight = FontWeight.SemiBold)
        val quotes = k.marks.take(3).map { m -> text.substring(m.start.coerceIn(0, text.length), m.end.coerceIn(0, text.length)).replace('\n', ' ').trim().let { if (it.length > 110) it.take(107) + "..." else it } }.distinct()
        if (quotes.isNotEmpty()) Text(raw(quotes.joinToString("  ") { "“$it”" }), style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Serif)
        if (k.why.isNotBlank()) Text(k.why, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun DetailRow(r: Row, mono: Boolean) = Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)) {
    val tone = if (r.bad) Severity.HIGH.color() else Severity.INFO.color(); val ink = MaterialTheme.colorScheme.onBackground
    if (mono) Text(raw(r.label), fontWeight = FontWeight.SemiBold) else Text(r.label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    val state = if (r.bad) tr("Warning") + ": " else if (r.good) tr("Good") + ": " else ""
    Text(buildAnnotatedString {
        if (state.isNotEmpty()) withStyle(SpanStyle(fontWeight = FontWeight.Bold)) { append(state) }
        val v = if (mono || r.marks.isNotEmpty()) r.value else tr(r.value); var at = 0
        for (m in r.marks.sortedBy { it.start }) if (m.start >= at && m.end <= v.length) {
            append(v.substring(at, m.start)); withStyle(SpanStyle(background = tone.copy(alpha = .28f), color = ink, fontWeight = FontWeight.Bold)) { append(v.substring(m.start, m.end)) }; at = m.end }
        append(v.substring(at))
    }, style = MaterialTheme.typography.bodyMedium, fontFamily = if (mono) FontFamily.Monospace else null)
    if (r.note.isNotBlank()) Text(r.note, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

/** The text with numbers and color on the words the clues rest on, and a line under the tactics. */
@Composable
private fun marked(parts: List<Excerpt.Part>, c: CaseFile, pick: (Int) -> Unit): AnnotatedString {
    val chosen by rememberUpdatedState(pick)
    val strong = Severity.HIGH.color().copy(alpha = .30f); val weak = Severity.MEDIUM.color().copy(alpha = .30f); val ink = MaterialTheme.colorScheme.onBackground
    return remember(parts, c) { buildAnnotatedString {
        // How a message reads covers whole paragraphs. When other clues point to exact words, only those are colored.
        val clues = c.numbered.map { k -> if (k.what.startsWith("Its wording") && c.clues.any { it !== k && !it.what.startsWith("Its wording") && it.place != Place.LINK && it.marks.isNotEmpty() }) k.copy(marks = emptyList()) else k }
        for (p in parts) {
            if (p.gap) { append("\n…\n"); continue }
            var i = p.start
            while (i < p.end) {
                val on = clues.withIndex().filter { (_, k) -> k.marks.any { i >= it.start && i < it.end } }
                val soft = c.tactics.any { t -> t.marks.any { i >= it.start && i < it.end } }
                var j = i + 1
                fun edge(x: Int) = (clues + c.tactics).any { k -> k.marks.any { it.start == x || it.end == x } }
                while (j < p.end && !edge(j)) j++
                withStyle(SpanStyle(background = if (on.any { it.value.strong }) strong else if (on.isNotEmpty()) weak else androidx.compose.ui.graphics.Color.Unspecified,
                    fontWeight = if (on.isNotEmpty()) FontWeight.SemiBold else null, color = if (on.isNotEmpty()) ink else androidx.compose.ui.graphics.Color.Unspecified, textDecoration = if (soft) TextDecoration.Underline else null)) {
                    val first = on.firstOrNull()?.index
                    if (first == null) append(c.text, i, j) else withLink(androidx.compose.ui.text.LinkAnnotation.Clickable("clue-$first", null) { chosen(first) }) { append(c.text, i, j) }
                }
                val ends = on.filter { (_, k) -> k.marks.any { it.end == j } }.map { it.index + 1 }
                if (ends.isNotEmpty()) withStyle(SpanStyle(fontWeight = FontWeight.Bold)) { append(" [${ends.joinToString(",")}] ") }
                i = j
            }
        }
    } }
}

/** A picture with a frame around the lines the warning is about. */
@Composable
fun MarkedPicture(b: Bitmap, boxes: List<app.vigil.security.lookat.LookLine>) {
    val tone = Severity.HIGH.color()
    Box(Modifier.fillMaxWidth().aspectRatio(b.width.toFloat() / b.height.coerceAtLeast(1))) {
        Image(b.asImageBitmap(), tr("Your picture, with the suspicious lines framed"), Modifier.fillMaxSize())
        Canvas(Modifier.fillMaxSize().decorative()) {
            for (x in boxes) {
                val at = Offset(x.left * size.width - 4f, x.top * size.height - 4f); val s = Size((x.right - x.left) * size.width + 8f, (x.bottom - x.top) * size.height + 8f)
                drawRect(tone.copy(alpha = .22f), at, s); drawRect(tone, at, s, style = Stroke(3.dp.toPx()))
            }
        }
    }
}

@Composable
internal fun SenderCenter(rows: List<Row>) = SectionCard("Sender checks") {
    var expanded by remember(rows) { mutableStateOf(false) }
    rows.forEachIndexed { index, row ->
        if (expanded || row.label in setOf("From address","How it fits your history","Known brand domain","Published sender domain","Threat reports","How this message compares","ShieldLark website reports","Public phishing report","U.S. government domain","Listed government contact","Published contact","Company domain","Customer reviews") ||
            (row.bad && app.vigil.security.core.WarningBasis.entries.any { it.label == row.label }) ||
            (row.bad && row.label in setOf("Domain authentication","Replies go to","Link destinations","Attachments","QR images","AI manipulation"))) {
            if (expanded && index > 0) HorizontalDivider(Modifier.padding(vertical = 7.dp))
            val color = if (row.bad) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
            Text(tr(row.label), style = MaterialTheme.typography.labelMedium, color = color)
            Text(raw((if (row.bad) tr("Review") + " · " else "") + if (row.label in setOf("How this message compares","Published contact","Company domain","Customer reviews")) tr(row.value) else row.value), fontWeight = FontWeight.SemiBold,
                color = if (row.bad) color else MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.bodyMedium)
            if (row.note.isNotBlank()) Text(raw(if (row.label in setOf("Threat reports","Published sender domain","Known brand domain","ShieldLark website reports","Domain registration","Public phishing report","Customer reviews","U.S. government domain","Listed government contact") || app.vigil.security.core.WarningBasis.entries.any { it.label == row.label }) tr(row.note) else row.note), style = MaterialTheme.typography.bodySmall)
        }
    }
    TextButton({ expanded = !expanded }) { Text(if (expanded) "Show fewer checks" else "View all sender checks") }
}
