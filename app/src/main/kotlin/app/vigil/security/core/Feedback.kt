package app.vigil.security.core

import android.content.Context
import android.util.Base64
import app.vigil.security.ml.TextFeaturizer
import app.vigil.security.ml.TextNormalizer
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.security.MessageDigest
import java.util.Locale

@Serializable
data class FeedbackEntry(val ts: Long, val label: Int, val channel: String, val sender: String, val text: String, val modelScore: Float)

/**
 * User feedback loop. Two effects:
 *  1. Immediate: per-device feedback — a scam report follows the sender, while a legitimate label applies only to a message with the
 *     same normalised shape (hash of normalised tokens) inherits the user's label.
 *  2. Durable: every report is appended, Keystore-encrypted, to feedback.vlog. "Export training data" writes a plain
 *     label\ttext TSV that ml/prepare_real_data.py / corpus.py consume on the next retrain.
 */
object Feedback {
    private var personal: Pair<List<FeedbackEntry>, PersonalModel>? = null

    /** Rebuild entirely from the encrypted corrections. Forgetting an example
     * also removes its contribution to the learned weights. */
    @Synchronized internal fun personalModel(): PersonalModel {
        val data = examples()
        personal?.let { if (it.first === data) return it.second }
        return PersonalModel.train(data).also { personal = data to it }
    }
    private val json = Json { ignoreUnknownKeys = true }
    private lateinit var file: File
    private lateinit var overridesFile: File
    private val senderOverride = HashMap<String, Int>()   // sender -> label
    private val shapeOverride = HashMap<String, Int>()    // shape hash -> label
    val count = MutableStateFlow(0)

    fun init(ctx: Context) {
        file = File(ctx.filesDir, "feedback.vlog"); overridesFile = File(ctx.filesDir, "overrides.vlog")
        load()
    }

    private fun load() {
        if (overridesFile.exists()) runCatching {
            val plain = String(KeystoreCrypto.open(KeystoreCrypto.KEY_LOG, Base64.decode(overridesFile.readText(), Base64.NO_WRAP)))
            for (line in plain.lines()) { val p = line.split('\t'); if (p.size == 3) (if (p[0] == "s") senderOverride else shapeOverride)[p[1]] = p[2].toInt() }
        }
        count.value = if (file.exists()) file.readLines().count { it.isNotBlank() } else 0
    }

    private fun saveOverrides() {
        val sb = StringBuilder()
        senderOverride.forEach { (k, v) -> sb.append("s\t").append(k).append('\t').append(v).append('\n') }
        shapeOverride.forEach { (k, v) -> sb.append("h\t").append(k).append('\t').append(v).append('\n') }
        overridesFile.writeText(Base64.encodeToString(KeystoreCrypto.seal(KeystoreCrypto.KEY_LOG, sb.toString().toByteArray()), Base64.NO_WRAP))
    }

    fun shape(text: String): String {
        val toks = TextFeaturizer.tokens(TextNormalizer.normalize(text)).filter { t -> !t.all { it.isDigit() } }.sorted()
        return MessageDigest.getInstance("SHA-256").digest(toks.joinToString(" ").toByteArray()).take(12).joinToString("") { "%02x".format(it) }
    }

    /** Returns the user's label for this message/sender if one exists: 1 = scam, 0 = trusted, null = no override. */
    @Synchronized
    fun override(sender: String, text: String): Int? {
        val s = sender.trim().lowercase(Locale.ROOT)
        // A previous routine notice must not whitelist every future request from that address.
        if (s.isNotEmpty() && senderOverride[s] == 1) return 1
        val shapeLabel = shapeOverride[shape(text)]
        if (shapeLabel == 1) return 1
        // A previously learned routine message cannot clear a new multi-sentence payment or code request.
        val risky = app.vigil.security.ml.LinkedRequest.evidence(text).isNotEmpty()
        if (!risky && shapeLabel == 0 && OwnExamples.leads(text).isEmpty() && !OwnExamples.sensitiveRequest(text)) return 0
        return runCatching {
            val local = mine().match(text)
            // A weak personal match must not reappear through the combined file index.
            val match = local ?: known().match(text) ?: return@runCatching null
            if ((local != null && match.similarity < review().minimum) || (risky && match.label == 0)) null else match.label
        }.getOrNull()
    }

    private var replay: Pair<List<FeedbackEntry>, LessonReplay.Review>? = null
    @Synchronized internal fun review():LessonReplay.Review {
        val history = examples()
        replay?.let { if (it.first === history) return it.second }
        return LessonReplay.review(history).also { replay=history to it }
    }

    private var mine: Pair<List<FeedbackEntry>, OwnExamples.Known>? = null
    /** What the person marked by hand decides first. A file never overrules it. */
    private fun mine(): OwnExamples.Known { val own = examples(); mine?.let { (o, k) -> if (o === own) return k }; return OwnExamples.Known(OwnExamples.current(own)).also { mine = own to it } }

    private var known: Triple<List<FeedbackEntry>, List<FeedbackEntry>, OwnExamples.Known>? = null
    /** What was marked by hand and what came from files, read again only when one of them changed. */
    private fun known(): OwnExamples.Known {
        val own = examples()
        val files = runCatching { app.vigil.security.train.Library.examples(app.vigil.security.VigilApp.instance) }.getOrDefault(emptyList())
        known?.let { (o, f, k) -> if (o === own && f === files) return k }
        return OwnExamples.Known(OwnExamples.current(own) + files).also { known = Triple(own, files, it) }
    }

    private var examples: List<FeedbackEntry>? = null
    /** What the person marked, newest last. Read from the sealed file once. */
    @Synchronized fun examples(): List<FeedbackEntry> = examples ?: (if (!::file.isInitialized || !file.exists()) emptyList() else file.readLines().takeLast(MAX_EXAMPLES).mapNotNull { l ->
        runCatching { json.decodeFromString<FeedbackEntry>(String(KeystoreCrypto.open(KeystoreCrypto.KEY_LOG, Base64.decode(l, Base64.NO_WRAP)))) }.getOrNull() }).also { examples = it }

    /** Takes back one example, and what was learned from it. */
    @Synchronized fun forget(e: FeedbackEntry) {
        val rest = examples().filterNot { it == e }
        file.writeText(rest.joinToString("") { Base64.encodeToString(KeystoreCrypto.seal(KeystoreCrypto.KEY_LOG, json.encodeToString(it).toByteArray()), Base64.NO_WRAP) + "\n" })
        mine = null; known = null; replay = null
        examples = rest
        personal = null
        clearOverride(e.sender, e.text)
        count.value = rest.size
    }
    private const val MAX_EXAMPLES = 400

    @Synchronized
    fun report(label: Int, channel: String, sender: String, text: String, modelScore: Float) {
        val e = FeedbackEntry(System.currentTimeMillis(), label, channel, sender, text.take(2000), modelScore)
        file.appendText(Base64.encodeToString(KeystoreCrypto.seal(KeystoreCrypto.KEY_LOG, json.encodeToString(e).toByteArray()), Base64.NO_WRAP) + "\n")
        examples = (examples() + e).distinct().takeLast(MAX_EXAMPLES)
        personal = null
        val s = sender.trim().lowercase(Locale.ROOT)
        if (s.isNotEmpty() && s.length > 3) senderOverride[s] = label
        if (text.isNotBlank()) shapeOverride[shape(text)] = label
        saveOverrides(); count.value = count.value + 1
        // Counts only a pattern id, and only when the person turned on "Help improve detection".
        if (label == 0) runCatching { app.vigil.security.knowledge.KnowledgeHub.noteNotScam(text) }
        // A message the person cleared must not stay a sign inside an attack story.
        if (label == 0) runCatching { app.vigil.security.incident.IncidentCorrelationEngine.retractMessage(channel, sender, text) }
        EventLog.add(EventKind.SYSTEM, Severity.INFO, if (label == 1) "Reported as scam" else "Marked as not a scam", text.take(120), sender)
        if (label == 1 && Prefs.orgToken.isNotBlank()) {
            // Only the scam's own number, address or website goes to the community list: never the message text,
            // and never a chat app sender (that is a contact or group name on this phone).
            val v = sender.trim()
            val type = communityReportType(channel, v)
            if (type != null) Thread {
                runCatching {
                    val number = if(type=="phone") {
                        val sim = runCatching {
                            app.vigil.security.VigilApp.instance.getSystemService(android.telephony.TelephonyManager::class.java)
                                ?.simCountryIso.orEmpty()
                        }.getOrDefault("")
                        reportNumber(v,sim)
                    } else v
                    app.vigil.security.enterprise.EnterpriseClient.reportScamToServer(type, number.take(200))
                }
            }.start()
        }
    }

    /** What may go to the community scam list for a report: the scam's own phone number, email address or website.
     *  Null for anything else (a chat app sender is a contact or group name, and a text sender name is not a number). */
    internal fun reportNumber(raw:String, simCountry:String):String {
        val region=simCountry.uppercase(Locale.ROOT)
        if(region !in app.vigil.security.ml.AfricaMoney.currencies && !raw.startsWith("+")) return raw
        if(!Regex("""\+?[0-9 ()-]{7,32}""").matches(raw)) return raw
        return app.vigil.security.callerid.CallerId.norm(raw,region).ifBlank { raw }
    }

    internal fun communityReportType(channel: String, sender: String): String? {
        val v = sender.trim()
        return when (channel.uppercase(Locale.ROOT)) {
            "SMS", "CALL" -> "phone".takeIf { v.count(Char::isDigit) >= 5 && v.none(Char::isLetter) }
            "EMAIL" -> "email".takeIf { Regex("""[^@\s]+@[^@\s]+\.[a-zA-Z]{2,}""").matches(v) }
            "LINK" -> "website".takeIf { ' ' !in v && '.' in v }
            else -> null
        }
    }

    @Synchronized
    fun clearOverride(sender: String, text: String) { senderOverride.remove(sender.trim().lowercase(Locale.ROOT)); shapeOverride.remove(shape(text)); saveOverrides() }

    /** Plain TSV for retraining: label \t text, without names, numbers, addresses or senders ([app.vigil.security.train.Scrub]). */
    fun exportTsv(people: Collection<String> = emptyList()): String = app.vigil.security.train.Scrub.export(examples(), people)

    fun clearAll() { file.delete(); overridesFile.delete(); senderOverride.clear(); shapeOverride.clear(); examples = null; personal = null; mine = null; replay = null; known = null; count.value = 0 }
}
