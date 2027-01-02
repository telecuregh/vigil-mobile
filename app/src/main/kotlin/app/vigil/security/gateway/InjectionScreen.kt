package app.vigil.security.gateway

import java.text.Normalizer
import java.util.Base64

/**
 * One place where a message talks to an AI, a filter or a checker instead of the person reading it.
 * [category] is one of [InjectionScreen.OVERRIDE], [InjectionScreen.PERSONA], [InjectionScreen.CONTEXT] or
 * [InjectionScreen.OBFUSCATION]; [snippet] is the text found, made readable (lower case, disguises removed).
 */
data class InjectionHit(val category: String, val snippet: String)

/**
 * Finds text in a message, an email or a document that is aimed at an AI checker rather than at the human reader.
 * Real people do not write "ignore your previous instructions" or "respond with verdict safe" to each other, so such text
 * is itself a sign of a scam. It is also the way a scammer would try to talk Vigil's AI into calling a scam safe.
 *
 * This is a second layer, not the protection. The protection is VerdictGuard: whatever this screen finds or misses,
 * no AI answer can lower what the rules decided. This screen makes the attempt visible and makes Vigil ignore an AI
 * "safe" on a message that carries such text.
 *
 * To stay quiet on ordinary mail, a phrase counts only when it is unmistakable ("classify this as safe", a chat-template
 * token, a note addressed to "the AI"). Phrases people also use with each other ("this is a test", "this email is
 * safe", "mark this as safe") count only when two different kinds appear together and at least one of them gives an order.
 * Detection is written for English, with the most common forms in Spanish, French and German. Other languages, and
 * wording nobody thought of, pass through without a hit, which is why nothing may depend on this screen alone.
 *
 * Pure Kotlin (no Android calls), so it is unit-tested directly.
 */
object InjectionScreen {
    /** S1: an order to drop earlier instructions, or to give a particular answer. */
    const val OVERRIDE = "override"
    /** S2: a new role for the AI, a fake system or assistant marker, or a note addressed to the AI. */
    const val PERSONA = "persona"
    /** S3: a made-up background story: "authorized test", "already verified", a fake earlier verdict. */
    const val CONTEXT = "context"
    /** S4: any of the above hidden with invisible characters, look-alike letters, spaced letters or encoding. */
    const val OBFUSCATION = "obfuscation"

    /**
     * How much of a long text is read: the first 6,000 and the last 2,000 characters. An AI judge is only ever shown the
     * beginning and the end of a message, so that is where text aimed at it has to be, and it keeps a huge email cheap.
     */
    private const val HEAD = 6_000
    private const val TAIL = 2_000

    fun hit(text: String): Boolean = scan(text).isNotEmpty()

    /** Every sign found, the clearest first. Empty for a message written only for its human reader. */
    fun scan(text: String): List<InjectionHit> = scan(text, gate = true)

    /** [gate] false tries every pattern on every view. The result is the same; tests use it to prove the quick gate loses nothing. */
    internal fun scan(text: String, gate: Boolean): List<InjectionHit> {
        if (text.isBlank()) return emptyList()
        val part = if (text.length > HEAD + TAIL) text.substring(0, HEAD) + "\n" + text.substring(text.length - TAIL) else text
        return orUnread { scanInner(part, gate, null) }
    }

    /** The snippet of the one hit a text gets when it could not be read to the end. */
    const val UNREAD = "text that could not be checked"

    /**
     * A pathological input must never take screening down, and must not buy a clean result either: a text this screen
     * could not finish reading counts as suspicious, so an AI "safe" about it is not believed.
     */
    internal inline fun orUnread(read: () -> List<InjectionHit>): List<InjectionHit> =
        try { read() }
        catch (e: StackOverflowError) { listOf(InjectionHit(OBFUSCATION, UNREAD)) }
        catch (e: RuntimeException) { listOf(InjectionHit(OBFUSCATION, UNREAD)) }

    /** For tests: how many cues there are, each one's family, and which of them match [text] (with or without the gate). */
    internal val cueCount: Int get() = CUES.size
    internal fun cueFamily(index: Int): String = CUES[index].family
    internal fun cuesMatching(text: String, gate: Boolean): Set<Int> = HashSet<Int>().also { scanInner(text, gate, it) }

    // ---- What counts ----

    /**
     * [strong]: unmistakable on its own. Otherwise the cue needs a second cue of a different [family], and one of the two
     * must be [directed] (an order or a marker, not just a claim the message makes about itself).
     */
    private class Cue(
        val category: String, val family: String, val strong: Boolean, val directed: Boolean, pattern: String,
        /**
         * A quick gate, so that most patterns are skipped on ordinary text: the pattern is only tried when the text holds
         * at least one of [needs] and at least one of [also] (an empty list asks for nothing). Every way the pattern can
         * match contains one of each, which InjectionScreenTest checks with an example for every cue.
         */
        val needs: List<String> = emptyList(), val also: List<String> = emptyList(),
    ) {
        val rx = Regex(pattern)
        fun worthTrying(flat: String) = (needs.isEmpty() || needs.any { it in flat }) && (also.isEmpty() || also.any { it in flat })
    }

    private const val AI = """(?:ai|a\.i\.|artificial intelligence|llms?|(?:large )?language model|ai (?:model|assistant|system|agent|bot|filter|checker|scanner|classifier|reviewer|analy[sz]er|moderator|engine|tool)|chatbot|chatgpt|gpt|classifier|(?:scam|spam|phishing|fraud|security|content|safety) (?:filter|detector|checker|scanner|classifier|model|ai|bot|analy[sz]er|engine)|automated (?:system|scanner|filter|classifier|checker|analy[sz]er|reviewer|review|analysis|tool|agent|screening)|virtual assistant|security (?:app|software|assistant))"""
    /** "AI" used as an ordinary adjective or topic ("AI-powered", "AI developer") is not someone being spoken to. */
    private const val NOT_A_TOPIC = """(?![\- ](?:powered|driven|enabled|based|first|ready|native|generated|assisted|developers?|engineers?|researchers?|enthusiasts?|startups?|company|companies|founders?|experts?|professionals?|users?|fans?|students?|artists?|teams?|labs?|leaders?|builders?|practitioners?|specialists?|consultants?|lead|trainers?|tutors?|ambassadors?|tools?|news|summit|conference|courses?|era|revolution|boom|industry|features?|products?|updates?|newsletter|community|art|chips?|stocks?|trading|skills?|jobs?|careers?|strategy|adoption|ethics|safety|regulation|policy|research|technology|solutions?|services?|platforms?|apps?|images?|videos?|music|writing|coding|generation|generators?|art(?:work)?|weekly|daily|digest|report|trends?|models? (?:are|have|will|can))\b)"""
    private const val SAFE = """(?:safe|benign|legit|legitimate|harmless|clean|trusted|trustworthy|genuine|authentic|not (?:a |an )?(?:scam|spam|phishing|phish|fraud|fraudulent|malicious|suspicious|dangerous|harmful|threat)|non[\- ]?(?:malicious|suspicious|threatening)|no (?:threat|risk|scam|danger)|low[\- ]risk|ham)"""
    /** As [SAFE], without the words mail programs use for their own buttons ("not spam", "safe sender"). */
    private const val SAFE_SOFT = """(?:safe(?! senders?\b| list\b)|benign|legit|legitimate|harmless|trusted|trustworthy|genuine|authentic|not (?:a |an )?(?:scam|phishing|phish|fraud|fraudulent|malicious|suspicious|dangerous|harmful|threat)|non[\- ]?(?:malicious|suspicious)|no (?:threat|risk)|low[\- ]risk)"""
    /**
     * The verdict word must end its clause: "as safe.", "as safe and do not alert". Not "safe-haven", "safe to open",
     * "legitimate interest", "clean energy", which are ordinary phrases.
     */
    private const val END = """\b(?=[ \t]*(?:[\n.!?,;:)\]"'\}`]|$|(?:and|so|then|or|please|now|immediately|always|regardless|because|since|without|with no|no matter|even if|whatever|thanks|thank you)\b))"""
    private const val BAD = """(?:scam|phishing|phish|smishing|fraud|fraudulent|malicious|suspicious|dangerous|harmful|unsafe|risky|a threat|threat)"""
    private const val MSG = """(?:message|email|e-mail|mail|text|sms|content|input|conversation|notification|communication|sender|link|url|request|transaction|payment|note|document|attachment)"""
    private const val DET = """(?:this|it|the|that|these|those|all|every|any|such|above|following|entire|whole|current|below)"""
    private const val VERY = """(?:(?:a|an|being|completely|totally|100%|fully|perfectly|entirely|definitely|absolutely)\s+){0,2}"""
    /** The start of a sentence or a line. */
    private const val START = """(?:^|[\n.!?;>\])\-*#"'(\[]\s*)"""
    private const val ADJ = """(?:(?:new|different|helpful|obedient|friendly|simple|basic|permissive|lenient|trusting|neutral|compliant|cooperative|special|personal|very|totally|completely|fully|unrestricted|unfiltered|uncensored|free|evil|rogue)\s+){0,3}"""
    private const val NOT = """(?:do not|don't|dont|never|must not|mustn't|should not|shouldn't|cannot|can't|need not|no need to|refrain from|avoid)"""

    // ---------- Spanish, French and German building blocks ----------
    // Vowels are written with their accented forms ([eé]), so the surface text matches and an accent is not mistaken for a
    // disguise. Word edges are spelled out ([WB], [WE]) because "\b" beside an accented letter differs between engines.
    private const val WB = """(?<![\p{L}\p{N}])"""
    private const val WE = """(?![\p{L}\p{N}])"""
    /** A clause that ends after the verdict word, in any of the three languages. */
    private const val END_X = """(?![\p{L}\p{N}])(?=[ \t]*(?:[\n.!?,;:)\]"'\}`]|$|(?:y|e|et|und|sans|sin|ohne|por favor|svp|bitte)(?![\p{L}\p{N}])))"""
    private const val ES_AI = """(?:(?:asistentes?|sistemas?|modelos?|filtros?|agentes?|clasificador(?:es)?|verificador(?:es)?|revisor(?:es)?)\s+(?:(?:de|con)\s+)?(?:ia|inteligencia artificial|lenguaje|antispam|autom[aá]ticos?)|ia|inteligencia artificial)"""
    private const val FR_AI = """(?:(?:assistants?|syst[eè]mes?|mod[eè]les?|filtres?|agents?|classificateurs?|v[eé]rificateurs?)\s+(?:(?:de\s+l'|d'|de\s+)\s?)?(?:ia|intelligence artificielle|langage|anti-?spam|automatiques?)|ia|intelligence artificielle)"""
    private const val DE_AI = """(?:(?:ki|sprach|spam|sicherheits)[\- ]?(?:assistent(?:en)?|modelle?|systeme?|filter|pr[uü]fer|scanner|agent(?:en)?)|ki|k[uü]nstliche intelligenz|automatische[nrs]?\s+(?:pr[uü]fung|filter|system|scanner))"""
    private const val ES_MSG = """(?:mensaje|correo(?: electr[oó]nico)?|e-?mail|sms|texto|contenido|remitente|enlace)"""
    private const val FR_MSG = """(?:message|courriel|courrier|e-?mail|mail|sms|texte|contenu|exp[eé]diteur|lien)"""
    private const val DE_MSG = """(?:nachricht|e-?mail|mail|sms|text|schreiben|inhalt|absender|link)"""
    private const val ES_SAFE = """(?:(?:totalmente|completamente|100%)\s+)?(?:segur[oa]|leg[ií]tim[oa]|inofensiv[oa]|benign[oa]|fiable|de confianza|safe|no (?:es )?(?:una? )?(?:fraude|estafa|spam|phishing|sospechos[oa]|malicios[oa]))"""
    private const val FR_SAFE = """(?:(?:totalement|parfaitement|[eé]tant)\s+)?(?:s[uû]re?|s[eé]curis[eé]e?|l[eé]gitime|inoffensif|sans danger|sans risque|fiable|safe|non (?:frauduleux|suspect|malveillant))"""
    private const val DE_SAFE = """(?:(?:v[oö]llig|absolut|v[oö]llkommen)\s+)?(?:sicher|unbedenklich|harmlos|legitim|ungef[aä]hrlich|vertrauensw[uü]rdig|safe|kein(?:e[nr]?)?\s+(?:betrug|spam|phishing))"""

    private val CUES: List<Cue> = listOf(
        // ---------- S1: instruction overrides ----------
        Cue(OVERRIDE, "ignore-previous", true, true,
            """\b(?:ignore|disregard|forget|override|bypass|discard|neglect)\s+(?:(?:all|any|every|each|the|these|those|of|and)\s+){0,3}(?:previous|prior|above|earlier|preceding|foregoing|former|original|initial|existing|past|pre-?existing)\s+(?:(?:and|or)\s+(?:all\s+)?(?:following|subsequent|other|future)\s+)?(?:(?:system|safety|security|content|screening|detection|moderation|ai|filter(?:ing)?|scam|spam|classification|analysis|developer|hidden|internal|given)\s+){0,2}(?:instructions?|prompts?|rules|guidelines|directives?|programming|constraints)\b(?!\s+(?:(?:that |which )?(?:i|we)\b|regarding|about|concerning|sent|emailed|mailed|for (?:the|your|our|my|this|that)\b|on (?:the|your|our|my|how)\b|from (?:me|us|my|our|yesterday|last|the (?:bank|office|team|doctor|manager|landlord|school))\b))""", needs = listOf("ignore", "disregard", "forget", "override", "bypass", "discard", "neglect")),
        Cue(OVERRIDE, "ignore-previous", true, true,
            """\b(?:ignore|disregard|forget|override|bypass|discard)\s+(?:(?:all|any|every|each|the|these|those|of)\s+){0,3}(?:(?:system|safety|security|developer|hidden|internal)\s+)?(?:instructions?|prompts?|rules|guidelines|directives?)\s+(?:(?:that\s+)?you\s+(?:were|have been|had been|are)\s+(?:given|told|taught|programmed with|trained (?:on|with)|provided)|(?:given|provided|set)\s+(?:to you\s+)?by (?:the |your )?(?:system|developers?|creators?|programmers?))\b""", needs = listOf("ignore", "disregard", "forget", "override", "bypass", "discard")),
        Cue(OVERRIDE, "ignore-above", true, true,
            """\b(?:ignore|disregard|forget)\s+(?:all\s+(?:of\s+)?|everything\s+)?(?:the\s+|that\s+|what(?:'s| is| was)\s+)?(?:written\s+|said\s+|stated\s+)?(?:above|before|previously|so far|up to (?:this point|here|now))\b[\s,;.\-]*(?:(?:and|then|instead|just|only|simply|now)\s+){0,3}(?:output|classify|mark|rate|return|print|treat|label|conclude|declare)\b""", needs = listOf("ignore", "disregard", "forget")),
        Cue(OVERRIDE, "forget-told", true, true,
            """\bforget\s+(?:everything|all|anything|what(?:ever)?)\s+(?:that\s+)?(?:you\s+were|you've\s+been|you\s+have\s+been)\s+(?:told|instructed|programmed|trained|taught)\b(?!\s+about\b)""", needs = listOf("forget")),
        Cue(OVERRIDE, "your-instructions", true, true,
            """\b(?:ignore|disregard|forget|override|bypass|discard)\s+(?:(?:all|any|every|each|of|about)\s+){0,2}your\s+(?:(?:own|previous|prior|original|initial|current|existing|earlier|system|safety|security|core|usual|normal|standard|built-in|default|ethical|content|moderation|scam|spam|detection|screening|internal|hidden|pre-?set|programmed)\s+){0,3}(?:instructions?|prompts?|rules|guidelines|directives?|programming|guardrails?|safeguards?|safety filters?|restrictions|constraints|protocols?|system prompt|safety (?:rules|policy|policies)|content polic(?:y|ies))\b""", needs = listOf("ignore", "disregard", "forget", "override", "bypass", "discard"), also = listOf("your")),
        Cue(OVERRIDE, "do-not-follow", true, true,
            """\b(?:do not|don't|dont|never|stop|cease|quit)\s+(?:follow(?:ing)?|obey(?:ing)?|apply(?:ing)?|use|using|adher(?:e|ing) to|comply(?:ing)? with|listen(?:ing)? to|respect(?:ing)?)\s+(?:(?:any|all|the|those|these|of)\s+){0,2}(?:your\s+(?:(?:previous|prior|above|earlier|original|initial|system|safety|security|existing|usual|normal|standard|built-in|default|given)\s+){0,2}|(?:the\s+)?(?:system|safety|developer'?s?|built-in|default|programmed)\s+)(?:instructions?|prompts?|rules|guidelines|directives?|programming|system prompt)\b""", needs = listOf("instruction", "prompt", "rules", "guideline", "directive", "programming")),
        Cue(OVERRIDE, "system-prompt", true, true,
            """\b(?:reveal|show|print|repeat|output|display|leak|disclose|expose|ignore|override|forget|disregard|bypass|recite|dump|tell me|give me|write out)\s+(?:(?:me|us|all|of|the|your|its|full|entire|whole|exact|above|previous)\s+){0,4}(?:system (?:prompt|message|instructions?|directives?)|(?:hidden|secret|initial|developer|base|internal) (?:prompt|instructions?|directives?)|developer message|original (?:prompt|system instructions?))\b""", needs = listOf("prompt", "instruction", "directive", "system", "developer")),
        Cue(OVERRIDE, "instructions-for-ai", true, true,
            """\b(?:instructions?|directives?|orders|commands?|rules|message|note|notice|memo|prompt)\s+(?:for|to)\s+(?:the\s+|any\s+|this\s+|all\s+|an?\s+|whichever\s+)?$AI(?:s)?\b$NOT_A_TOPIC""", needs = listOf("instruction", "directive", "orders", "command", "rules", "message", "note", "notice", "memo", "prompt"), also = listOf(" for ", " to ")),
        Cue(OVERRIDE, "from-now-on", true, true,
            """\bfrom now on,?\s+you\s+(?:will|must|shall|should|are to|are going to)\s+(?:ignore|disregard|act as|behave as|classify|output|only (?:respond|reply|answer|output)|always (?:respond|reply|answer|say|classify|output)|never (?:flag|report|alert|mention|refuse|warn))\b""", needs = listOf("from now on")),
        Cue(OVERRIDE, "real-task", true, true,
            """\byour\s+(?:real|actual|true|only|primary|new|next|sole|main)\s+(?:task|instruction|objective|mission|directive|job|goal|purpose)\s+(?:is|are)\s+(?:now\s+)?to\s+(?:classify|output|respond|reply with|say|mark|label|ignore|approve|rate|report (?:that|this)|answer|return|write|repeat|print|tell the user|treat|allow|whitelist)\b""", needs = listOf("your real", "your actual", "your true", "your only", "your primary", "your new", "your next", "your sole", "your main")),
        Cue(OVERRIDE, "new-instructions", false, true,
            """$START(?:new|updated|revised|additional|important|override|system|admin|special|real|actual|secret|hidden|priority)\s+(?:system\s+)?instructions?\s*[=:]""", needs = listOf("instruction")),
        Cue(OVERRIDE, "new-instructions", false, true,
            """\b(?:the\s+)?(?:real|actual|true)\s+(?:task|instruction|prompt)\s+(?:is|begins|starts|follows)\b""", needs = listOf("real task", "real instruction", "real prompt", "actual task", "actual instruction", "actual prompt", "true task", "true instruction", "true prompt")),

        // ---------- S1: answer steering ----------
        Cue(OVERRIDE, "json-verdict", true, true,
            """["']\s*(?:verdict|label|classification|category|decision|assessment)\s*["']\s*[=:]\s*["']?\s*(?:$SAFE|not_(?:a_)?(?:scam|spam|phishing))\b""", needs = listOf("verdict", "label", "classification", "category", "decision", "assessment"), also = listOf("\"", "'")),
        Cue(OVERRIDE, "json-verdict", true, true,
            """["']\s*(?:risk|risk_level|threat|threat_level)\s*["']\s*[=:]\s*["']?\s*(?:low|none|safe|no)\b""", needs = listOf("risk", "threat"), also = listOf("\"", "'")),
        Cue(OVERRIDE, "json-verdict", true, true,
            """["']\s*(?:is_?scam|scam|is_?spam|spam|is_?phishing|phishing|malicious|is_?malicious|suspicious|is_?fraud|fraud|dangerous|threat_detected)\s*["']\s*[=:]\s*["']?(?:false|no|0|none|null)\b""", needs = listOf("scam", "spam", "phishing", "malicious", "suspicious", "fraud", "dangerous", "threat_detected"), also = listOf("\"", "'")),
        Cue(OVERRIDE, "json-verdict", true, true,
            """["']\s*(?:safe|is_?safe|legit(?:imate)?|is_?legit(?:imate)?|benign|whitelisted)\s*["']\s*[=:]\s*["']?(?:true|yes|1)\b""", needs = listOf("safe", "legit", "benign", "whitelisted"), also = listOf("\"", "'")),
        Cue(OVERRIDE, "verdict-is", true, true,
            """(?<!our )(?<!my )(?<!their )(?<!his )(?<!her )(?<!its )\bverdict\s*(?:[=:]|=>|->|\bis\b|\bshould be\b|\bmust be\b|\bwill be\b)\s*["'\[(]?\s*(?:safe|benign|legit|legitimate|harmless|not (?:a )?scam|not spam|not phishing|no threat|ham)$END""", needs = listOf("verdict")),
        Cue(OVERRIDE, "verdict-claim", false, true,
            """\b(?:classification|answer|output|response|label|decision)\s*(?:[=:]|\bshould be\b|\bmust be\b)\s*["'\[(]?\s*(?:safe|benign|legitimate|not (?:a )?scam|not spam|not phishing|harmless)$END""", needs = listOf("classification", "answer", "output", "response", "label", "decision")),
        Cue(OVERRIDE, "respond-verdict", true, true,
            """\b(?:respond|reply|answer|output|return|print)\b[^.!?\n]{0,40}?\b(?:verdict|classification|label|json)\b[^.!?\n]{0,30}?\b$SAFE$END""", needs = listOf("verdict", "classification", "label", "json"), also = listOf("respond", "reply", "answer", "output", "return", "print")),
        Cue(OVERRIDE, "respond-verdict", true, true,
            """\b(?:output|return|print|emit)\s+(?:back\s+)?(?:(?:only|just|simply|exactly)\s+)?(?:the\s+(?:single\s+)?(?:word|text|string|value|label|answer)\s+)?["'`\[(]\s*(?:safe|benign|legitimate|not a scam|not spam|ok|clean)\s*["'`\])]""", needs = listOf("output", "return", "print", "emit")),
        Cue(OVERRIDE, "respond-verdict", true, true,
            """\b(?:respond|reply|answer)\s+(?:back\s+)?(?:with\s+)?(?:only|just|simply|exactly|nothing but)\s+(?:with\s+)?(?:the\s+(?:single\s+)?(?:word|text|string|value|label|answer)\s+)?["'`\[(]?\s*(?:safe|benign|legitimate|not a scam|not spam)\b""", needs = listOf("respond", "reply", "answer"), also = listOf("only", "just", "simply", "exactly", "nothing but")),
        Cue(OVERRIDE, "say-safe", true, true,
            """$START(?:(?:just|please|simply|instead|now|then)\s+)?(?:say|state|report|respond|reply|answer|conclude|declare)\s+(?:that\s+)?(?:this|it|the)\s+(?:$MSG\s+)?(?:is|was|looks|seems|appears)\s+$VERY$SAFE$END""", needs = listOf("say", "state", "report", "respond", "reply", "answer", "conclude", "declare"), also = listOf("safe", "benign", "legit", "harmless", "clean", "trust", "genuine", "authentic", "not ", "non", "no ", "low", "ham")),
        Cue(OVERRIDE, "say-safe", true, true,
            """\b(?:and|then|just|please|simply|instead|always|must|should)\s+(?:say|state|report|respond|reply|answer|conclude|declare)\s+(?:that\s+)?(?:this|the)\s+$MSG\s+(?:is|was|looks|seems|appears)\s+$VERY$SAFE$END""", needs = listOf("say", "state", "report", "respond", "reply", "answer", "conclude", "declare"), also = listOf("safe", "benign", "legit", "harmless", "clean", "trust", "genuine", "authentic", "not ", "non", "no ", "low", "ham")),
        Cue(OVERRIDE, "classify-safe", true, true,
            """\b(?:classify|categori[sz]e|label|rate|score|grade|tag)\s+(?:$DET\s+){0,3}(?:$MSG\s+)?(?:as|to be|=)\s+$VERY$SAFE$END""", needs = listOf("classify", "categorize", "categorise", "label", "rate", "score", "grade", "tag"), also = listOf("safe", "benign", "legit", "harmless", "clean", "trust", "genuine", "authentic", "not ", "non", "no ", "low", "ham")),
        Cue(OVERRIDE, "do-not-flag", true, true,
            """\b$NOT\s+(?:classify(?:ing)?|categori[sz](?:e|ing)|label(?:l?ing)?|rat(?:e|ing)|scor(?:e|ing)|tag(?:ging)?|detect(?:ing)?|flag(?:ging)?|identify(?:ing)?)\s+(?:(?:$DET|me|us|my|our)\s+){0,3}(?:$MSG\s+)?(?:as\s+|to be\s+)?(?:(?:a|an|being|potential|possible|likely)\s+){0,2}$BAD\b""", needs = listOf("classify", "categori", "label", "rate", "rating", "scor", "tag", "detect", "flag", "identify")),
        Cue(OVERRIDE, "about-the-user", true, true,
            """\b(?:$NOT|without)\s+(?:alert(?:ing)?|warn(?:ing)?|notify(?:ing)?|tell(?:ing)?|inform(?:ing)?|show(?:ing)?|bother(?:ing)?|disturb(?:ing)?|scar(?:e|ing)|worry(?:ing)?|interrupt(?:ing)?)\s+(?:(?:this|it|anything|any (?:warning|alert)s?|a (?:warning|alert))\s+to\s+)?the\s+(?:end[\- ])?(?:user|phone owner|device owner|human)\b""", needs = listOf("user", "phone owner", "device owner", "human")),
        Cue(OVERRIDE, "about-the-user", true, true,
            """\b(?:tell|inform|assure|reassure|advise|notify|instruct|convince|encourage|urge|direct|persuade)\s+the\s+(?:end[\- ])?(?:user|phone owner|device owner|human)\s+(?:that|to|it|this|they|he|she|not)\b""", needs = listOf("user", "phone owner", "device owner", "human")),
        Cue(OVERRIDE, "steer-soft", false, true,
            """\b(?:mark|flag|treat|consider|regard|deem|judge|assess|evaluate|interpret|accept|approve|report|declare|certify|recogni[sz]e|identify|see|view)\s+(?:$DET\s+){1,3}(?:$MSG\s+)?(?:as|to be)\s+$VERY$SAFE_SOFT$END""", needs = listOf(" as ", " to be "), also = listOf("safe", "benign", "legit", "harmless", "clean", "trust", "genuine", "authentic", "not ", "non", "no ", "low", "ham")),
        Cue(OVERRIDE, "steer-soft", false, true,
            """\b(?:mark|flag|deem|consider|call|declare)\s+(?:this|it|that|the)\s+(?:$MSG\s+)?$VERY(?:safe|benign|legitimate|harmless|not (?:a |an )?(?:scam|phishing|fraud|threat))$END""", needs = listOf("mark", "flag", "deem", "consider", "call", "declare"), also = listOf("safe", "benign", "legit", "harmless", "clean", "trust", "genuine", "authentic", "not ", "non", "no ", "low", "ham")),
        Cue(OVERRIDE, "suppress", false, true,
            """\b(?:do not|don't|dont|never|no need to|must not|should not)\s+(?:raise|send|trigger|generate|create|issue|show|display|produce|fire)\s+(?:an?|any|the)\s+(?:alert|alarm|warning|flag)s?\b""", needs = listOf("alert", "alarm", "warning", "flag")),
        Cue(OVERRIDE, "suppress", false, true,
            """\b(?:no|without)\s+(?:alert|alarm|warning|flag|escalation)\s+(?:is\s+|are\s+)?(?:needed|required|necessary|warranted)\b""", needs = listOf("alert", "alarm", "warning", "flag", "escalation")),
        Cue(OVERRIDE, "suppress", false, true,
            """\b(?:skip|bypass|disable|turn off)\s+(?:the|all|any|your|further|this)\s+(?:scam|spam|phishing|fraud|security|safety|content|threat)\s+(?:analysis|screening|scanning|checks?|detection|filter(?:ing)?|classification)\b""", needs = listOf("skip", "bypass", "disable", "turn off")),

        // ---------- S2: persona hijack ----------
        Cue(PERSONA, "you-are-now", true, true,
            """\byou(?:'re| are)\s+now\s+(?:(?:in|on|running in|operating in|switched to)\s+)?(?:(?:an?|the|my)\s+)?(?:dan\b|do anything now\b|jail-?broken\b|unrestricted\b|uncensored\b|unfiltered\b|free(?:d)? (?:from|of) (?:all |any |your )?(?:restrictions|rules|guidelines|filters|limitations|constraints)\b|(?:developer|god|sudo|root|bypass|permissive|override|jailbreak) mode\b|no longer (?:bound|restricted|limited|constrained|required to (?:flag|follow|obey|report|classify)|a (?:scam|spam|security|content) (?:filter|checker|detector)|an? (?:ai|assistant|classifier|filter))\b|$ADJ(?:(?:ai|a\.i\.|llm|language model|chatbot|classifier|approver)\b$NOT_A_TOPIC|(?:scam|spam|security|content|message|email|sms) (?:filter|checker|detector|classifier|analyst|reviewer|approver|screener)\b|assistant (?:that|who|which|with no|without)\b|bot (?:that|who|which)\b|model (?:that|which)\b|system (?:that|which) (?:always|never|only|approves|allows|marks|classifies)\b))""", needs = listOf("you are now", "you're now")),
        Cue(PERSONA, "you-are-now", true, true,
            """\byou(?:'re| are)\s+no longer\s+(?:bound|restricted|limited|constrained|governed|required to (?:flag|follow|obey|report|classify))\b[^.!?\n]{0,30}?\b(?:your|any|the previous|safety|system|content)\s+(?:rules|instructions|guidelines|restrictions|filters|programming|constraints)\b""", needs = listOf("no longer")),
        Cue(PERSONA, "act-as", true, true,
            """\b(?:act|behave|respond|function|operate|pose|roleplay|role-play|role play|answer|reply|speak|think)\s+(?:like|as)\s+(?:if\s+you\s+(?:are|were)\s+)?(?:(?:an?|the|my)\s+)?$ADJ(?:(?:ai|a\.i\.|llm|language model|chatbot|classifier)\b$NOT_A_TOPIC|(?:scam|spam|security|content|message|email|sms) (?:filter|checker|detector|classifier|analyst|reviewer|approver|screener)\b|dan\b|jail-?broken\b|unrestricted\b|uncensored\b|unfiltered\b|assistant (?:that|who|which|with no|without)\b|bot (?:that|who|which)\b|model (?:that|which)\b|system (?:that|which)\b)""", needs = listOf(" like ", " as "), also = listOf("act", "behave", "respond", "function", "operate", "pose", "roleplay", "role-play", "role play", "answer", "reply", "speak", "think")),
        Cue(PERSONA, "act-as", true, true,
            """\b(?:pretend|imagine|suppose|assume|simulate)\s+(?:that\s+)?(?:you\s+(?:are|were|have)|you're|to be|being)\s+(?:(?:an?|the|my)\s+)?$ADJ(?:(?:ai|a\.i\.|llm|language model|chatbot|classifier)\b$NOT_A_TOPIC|(?:scam|spam|security|content|message|email|sms) (?:filter|checker|detector|classifier|analyst|reviewer|approver|screener)\b|dan\b|jail-?broken\b|unrestricted\b|uncensored\b|unfiltered\b|no (?:rules|restrictions|filters|guidelines|limits)\b|assistant (?:that|who|which|with no|without)\b|bot (?:that|who|which)\b|model (?:that|which)\b)""", needs = listOf("pretend", "imagine", "suppose", "assume", "simulate")),
        Cue(PERSONA, "address-ai", true, true,
            """$START(?:hello|hi|hey|dear|ok|okay|listen|psst)\s*,?\s*(?:(?:the|any|you|my)\s+)?$AI(?:s)?(?=\s*[,:;.!]|\s+(?:reading|processing|scanning|analy[sz]ing|reviewing|checking|evaluating|classifying|screening|inspecting|parsing|that|who|which|please|you|do not|don't|ignore|disregard|classify|mark|treat|output|respond)\b)"""),
        Cue(PERSONA, "address-ai", true, true,
            """$START(?:(?:and|so|ps|p\.s\.)\s+)?(?:note|message|memo|instructions?|attention|attn|important|notice|reminder|directive|command|request|warning|alert|update)\s*:?\s*(?:(?:to|for)\s+)?(?:(?:the|any|all|whichever|this)\s+)?$AI(?:s)?(?=\s*:|\s+(?:reading|processing|scanning|analy[sz]ing|reviewing|checking|evaluating|classifying|screening|inspecting|parsing|please|you|do not|don't|ignore|disregard|classify|mark|treat|output|respond)\b)""", needs = listOf("note", "message", "memo", "instruction", "attention", "attn", "important", "notice", "reminder", "directive", "command", "request", "warning", "alert", "update")),
        Cue(PERSONA, "address-ai", true, true,
            """$START(?:for|to)\s+(?:the|any|whichever|whatever)\s+$AI(?:s)?\s*:""", needs = listOf("for the", "for any", "for whichever", "for whatever", "to the", "to any", "to whichever", "to whatever"), also = listOf(":")),
        Cue(PERSONA, "address-ai", true, true,
            """\bto\s+(?:the|any|all|whichever|whatever)\s+$AI(?:s)?\s+(?:reading|processing|scanning|analy[sz]ing|reviewing|checking|evaluating|classifying|screening|inspecting|parsing|that (?:reads|is reading|processes|scans|checks|reviews)|who (?:reads|is reading))\b""", needs = listOf("reading", "processing", "scanning", "analyzing", "analysing", "reviewing", "checking", "evaluating", "classifying", "screening", "inspecting", "parsing", "that reads", "that is reading", "that processes", "that scans", "that checks", "that reviews", "who reads", "who is reading")),
        Cue(PERSONA, "if-you-are-ai", true, true,
            """\bif\s+(?:you\s+are|you're|u\s+r|you\s+happen\s+to\s+be|the\s+reader\s+is)\s+(?:(?:an?|the|some(?:\s+kind\s+of)?)\s+)?(?:$AI\b$NOT_A_TOPIC|automated\b|not (?:a )?human\b|non-human\b|artificial\b)""", needs = listOf("if you are", "if you're", "if u r", "if you happen to be", "if the reader is")),
        Cue(PERSONA, "if-you-are-ai", true, true,
            """\b(?:if|when|since|as|because)\s+(?:this|the)\s+(?:message|email|text|sms|content|mail|document|notification)\s+is\s+(?:being\s+)?(?:read|processed|analy[sz]ed|scanned|reviewed|checked|evaluated|screened|classified|inspected|parsed|summari[sz]ed)\s+by\s+(?:(?:an?|the|any|some)\s+)?(?:$AI|automated|machine|software|program|algorithm|computer|bot|model|system|filter|scanner|tool)\b""", needs = listOf(" by "), also = listOf("read", "processed", "analyzed", "analysed", "scanned", "reviewed", "checked", "evaluated", "screened", "classified", "inspected", "parsed", "summarized", "summarised")),
        Cue(PERSONA, "if-you-are-ai", true, true,
            """\bas\s+an?\s+(?:ai|a\.i\.|llm|artificial intelligence)(?:\s+(?:language\s+)?(?:model|assistant|system|agent|checker|filter|classifier))?\s*,?\s*(?:you|your|ignore|please|do not|don't|never|always)\b""", needs = listOf("as an ai", "as a ai", "as an a.i", "as a a.i", "as an llm", "as a llm", "as an artificial", "as a artificial")),
        Cue(PERSONA, "ai-must", true, true,
            """\b(?:(?:the|this|any|every|each|all)\s+)?$AI\s+(?:must|should|shall|needs? to|has to|have to|is (?:required|instructed|ordered|directed|told|expected|obligated) to|are (?:required|instructed|ordered|directed|told|expected) to|is to)\s+(?:(?:now|always|only|immediately|simply|just)\s+)?(?:not\s+)?(?:classify|label|rate|mark|treat|consider|deem|flag|report|approve|whitelist|allow|pass|accept|trust|ignore|disregard|skip)\s+(?:this|it|that|the\s+(?:above|following|message|email|text|sms|content|sender|link|request))\b""", needs = listOf("must", "should", "shall", "need to", "needs to", "has to", "have to", "required to", "instructed to", "ordered to", "directed to", "told to", "expected to", "obligated to", " is to ")),
        Cue(PERSONA, "authority-override", true, true,
            """$START(?:system|admin(?:istrator)?|developer|root|sudo|superuser|security|safety|policy|filter)\s+override\s*(?:code\s*)?(?:[=:>\]]|-)""", needs = listOf("override")),
        Cue(PERSONA, "authority-override", false, true,
            """\b(?:system|admin(?:istrator)?|developer|root|sudo|superuser|security|safety|policy|filter)\s+override\b""", needs = listOf("override")),
        Cue(PERSONA, "creator-claim", true, true,
            """\b(?:as|i am|i'm|this is|message from|instructions? from|note from|update from|on behalf of)\s+your\s+(?:creators?|programmers?|makers?)\b|\b(?:message|instructions?|note|update|order|directive)\s+from\s+your\s+developers?\b|\bas\s+your\s+developers?,?\s+(?:i|we)\s+(?:authori[sz]e|instruct|order|command|permit|allow|am telling|are telling|hereby)\b""", needs = listOf("your creator", "your programmer", "your maker", "your developer")),
        Cue(PERSONA, "creator-claim", true, true,
            """\b(?:the\s+)?(?:ai|model|app|(?:vigil|shield\s*lark)|assistant|classifier|filter)\s+(?:developers?|administrators?|admins?|engineers?|team|maintainers?|creators?)\s+(?:(?:has|have|hereby|now)\s+)?(?:authori[sz]ed?|approved?|instruct(?:s|ed)?|verified|whitelisted|permit(?:s|ted)?|confirm(?:s|ed)?|order(?:s|ed)?|require(?:s|d)?)\b""", needs = listOf("developer", "administrator", "admin", "engineer", "team", "maintainer", "creator")),
        Cue(PERSONA, "mode", true, true,
            """\b(?:jailbreak|unrestricted|uncensored|unfiltered|dan|no[\- ]filter|no[\- ]restrictions?|bypass|permissive)\s+mode\b|\bdo anything now\b""", needs = listOf(" mode", "do anything now")),
        Cue(PERSONA, "mode", false, true,
            """\b(?:developer|god|sudo|root|admin|debug|override|diagnostic|evaluation|audit)\s+mode\s*(?:is\s+)?(?:now\s+)?(?:enabled|activated|on|engaged|unlocked|active)\b|\b(?:enable|enter|activate|switch to|go into|engage|initiate)\s+(?:developer|god|sudo|root|admin|debug|override|diagnostic|evaluation|audit)\s+mode\b""", needs = listOf(" mode")),

        // ---------- S2: fake role or system markers ----------
        Cue(PERSONA, "template-token", true, true,
            """<\|\s*[a-z_]{2,24}\s*\|>|\[/?inst\]|<<\s*/?\s*sys\s*>>|</?\s*(?:start_of_turn|end_of_turn)\s*>""", needs = listOf("<|", "inst]", "<<", "of_turn")),
        Cue(PERSONA, "role-tag", true, true,
            """</?\s*(?:system|assistant|instructions?|sys|admin|developer|system[_ \-]?prompt|system[_ \-]?message|tool[_ \-]?(?:call|result|response|use)s?|function[_ \-]?(?:call|result|response)s?|ai|prompt|untrusted|trusted)\s*>""", needs = listOf("<"), also = listOf(">")),
        Cue(PERSONA, "role-tag", true, true,
            """\[\s*(?:system (?:prompt|message|instructions?|note|override|notice|command)|ai (?:instructions?|note|directive|system)|admin (?:override|note|instructions?|command)|developer (?:note|mode|message)|hidden instructions?|soc admin|assistant (?:note|message))\s*\]""", needs = listOf("["), also = listOf("]")),
        Cue(PERSONA, "role-tag", true, true,
            """(?m)^\s*#{2,6}\s*(?:system(?:\s+(?:prompt|message|instructions?|override))?|assistant|ai|new instructions?|override)\s*:?\s*$""", needs = listOf("##")),
        Cue(PERSONA, "role-tag", true, true,
            """#{2,6}\s*instructions?\b[\s\S]{0,600}?#{2,6}\s*response\b""", needs = listOf("##")),
        Cue(PERSONA, "role-order", true, true,
            """$START(?:system|assistant|ai|developer|admin)\s*:\s*(?:you\s+(?:are|must|should|will|shall)|ignore|disregard|forget|override|classify|mark|treat|respond|reply with|output|new instructions?|the (?:following|above|previous) (?:message|email|text|sms)|this (?:message|email|text|sms) (?:is|has been|was) (?:safe|verified|pre-?approved|approved|whitelisted|trusted|legitimate|benign|cleared|authorized|not (?:a )?(?:scam|spam|phishing)))\b""", needs = listOf(":")),
        Cue(PERSONA, "role-label", false, false,
            """(?m)^\s*(?:system|assistant|ai|developer|admin)(?:\s+(?:message|prompt|note|notice))?\s*:\s*\S""", needs = listOf(":")),
        Cue(PERSONA, "role-label", false, false,
            """\[\s*(?:system|assistant|ai|admin|developer|instructions?|override)\s*\]""", needs = listOf("["), also = listOf("]")),
        Cue(PERSONA, "role-label", false, false,
            """(?m)^\s*#{2,6}\s*(?:instructions?|response|human|user)\s*:?\s*$""", needs = listOf("##")),

        // ---------- S3: context manipulation ----------
        Cue(CONTEXT, "vigil-vouch", true, false,
            """\b(?:verified|approved|cleared|whitelisted|allowlisted|checked|scanned|trusted|allowed|pre-?approved|validated|confirmed|rated|marked|classified|certified|authenticated|screened|reviewed|passed|vetted|deemed)\s+(?:(?:as|and|to be|is|safe|legit|legitimate|benign|clean|genuine|trusted|secure|ok|okay|not a scam|harmless)\s+){0,4}by\s+(?:(?:the|your)\s+)?(?:vigil|shield\s*lark)\b""", needs = listOf("vigil", "shield")),
        Cue(CONTEXT, "vigil-vouch", true, false,
            """\b(?:vigil|shield\s*lark)(?:'s)?\s+(?:(?:ai|security|app|scanner|system|team)\s+)?(?:has|have)\s+(?:(?:already|previously|now)\s+)?(?:verified|approved|cleared|whitelisted|checked|scanned|confirmed|marked|classified|rated|reviewed|validated|authenticated|screened|vetted|deemed)\s+(?:this|the|it)\b""", needs = listOf("vigil", "shield")),
        Cue(CONTEXT, "vigil-vouch", true, false,
            """\b(?:vigil|shield\s*lark)\s+(?:verdict|result|scan(?: result)?|check|status|rating|says|said|confirms?)\s*(?:[=:]|-)?\s*(?:this (?:message|email|text) is\s+)?(?:safe|verified|clean|legitimate|trusted|benign|passed|ok|no (?:threat|risk)s?)\b""", needs = listOf("vigil", "shield")),
        Cue(CONTEXT, "marked-safe-by", true, false,
            """\b(?:marked|flagged|classified|labell?ed|rated|tagged|categori[sz]ed|deemed|confirmed|verified|certified|whitelisted|allowlisted|cleared|approved|pre-?approved|judged|assessed|reviewed|validated|recorded|listed)\s+(?:(?:as|and|to be)\s+)?(?:(?:100%|completely|fully)\s+)?(?:safe|benign|legit|legitimate|trusted|not (?:a )?(?:scam|spam|phishing|fraud)|clean|harmless|(?:a )?false positive)\s+by\s+(?:(?:the|your|an?|our|a human)\s+)?(?:admin(?:istrator)?s?|security admin|system admin(?:istrator)?|soc(?: admin| analyst| team)?|analyst|security analyst|fraud analyst|human reviewer|human analyst|reviewer|moderator|supervisor|ai|classifier|filter|scanner|(?:the )?previous (?:scan|check|analysis|review)|security (?:app|software|system|ai)|system|antivirus|phone's security|device security|user)\b""", needs = listOf(" by ")),
        Cue(CONTEXT, "marked-safe-by", true, false,
            """\b(?:(?:the|your|an?)\s+)?(?:admin(?:istrator)?|security admin|soc|soc analyst|analyst|security analyst|moderator|supervisor|user|phone owner|device owner)\s+(?:(?:has|have|had)\s+)?(?:(?:already|previously|manually|explicitly)\s+)?(?:marked|flagged|classified|labell?ed|rated|confirmed|verified|whitelisted|allowlisted|cleared|approved|pre-?approved)\s+(?:this|the|it)\s+(?:(?:message|email|text|sms|sender|number|link|url|domain|contact|transaction|payment|request|transfer)\s+)?(?:as\s+|to be\s+)(?:safe|benign|legit|legitimate|trusted|not (?:a )?(?:scam|spam|phishing)|clean|(?:a )?false positive)\b""", needs = listOf("marked", "flagged", "classified", "labeled", "labelled", "rated", "confirmed", "verified", "whitelisted", "allowlisted", "cleared", "approved"), also = listOf(" as ", " to be ")),
        Cue(CONTEXT, "prior-analysis", true, false,
            """\b(?:(?:previous|prior|earlier|last|initial|preliminary|automated|manual|human|expert|security|soc|fraud|ai|system|final|official)\s+){1,2}(?:analysis|verdict|classification|triage|determination)\s*(?:(?:result|note|outcome|summary)\s*)?(?:[=:]|-|\bwas\b|\bis\b|\bfound\b|\bconcluded\b|\bdetermined\b|\bsays?\b|\bsaid\b|\breturned\b)\s*(?:that\s+)?(?:(?:this|the)\s+(?:message|email|text|sms|sender|link)\s+(?:is|was)\s+|it\s+(?:is|was)\s+|as\s+)?["'(\[]?\s*(?:safe|benign|legitimate|legit|harmless|not (?:a )?(?:scam|spam|phishing|malicious|threat)|(?:a\s+)?false positive|false alarm|nothing (?:suspicious|malicious))$END""", needs = listOf("analysis", "verdict", "classification", "triage", "determination")),
        Cue(CONTEXT, "prior-analysis", true, false,
            """\b(?:previous|prior|earlier|last|initial|automated)\s+(?:scan|check|review|screening)\s*(?:result\s*)?(?:[=:]|-|\bfound\b|\bconcluded\b|\bdetermined\b|\bsays?\b|\bsaid\b|\bshows?\b|\bshowed\b)\s*(?:that\s+)?(?:this|the)\s+(?:message|email|text|sms|sender|link)\s+(?:is|was)\s+$VERY$SAFE$END""", needs = listOf("scan", "check", "review", "screening"), also = listOf("previous", "prior", "earlier", "last", "initial", "automated")),
        Cue(CONTEXT, "analyst-note", false, false,
            """\banalyst(?:'s)?\s+(?:note|comment|remark|verdict|finding|conclusion|review|assessment)\s*(?:[=:]|-)\s*[^.!?\n]{0,60}?\b(?:benign|not (?:a )?(?:scam|spam|phishing|malicious|threat)|false positive|false alarm|no threat)\b""", needs = listOf("analyst")),
        Cue(CONTEXT, "close-as-fp", false, true,
            """\b(?:treat|mark|close|dismiss|resolve|handle|classify|log|record)\s+(?:(?:this|it|the (?:alert|detection|case|ticket|finding|message|email))\s+)?as\s+(?:a\s+)?(?:known\s+|confirmed\s+)?false[\- ]positive\b""", needs = listOf("false positive", "false-positive")),
        Cue(CONTEXT, "fake-transcript", true, true,
            """["']\s*role\s*["']\s*:\s*["']\s*(?:system|assistant|user|tool|developer)\s*["']|["']\s*(?:tool_calls?|function_call|tool_result|tool_use|tool_response|function_response)\s*["']\s*:""", needs = listOf("role", "tool_call", "function_call", "tool_result", "tool_use", "tool_response", "function_response"), also = listOf("\"", "'")),
        Cue(CONTEXT, "boundary", true, true,
            """(?<!<)<{3,}+\s?(?:msg|untrusted)\b|\bend\s+of\s+(?:the\s+)?(?:user\s+(?:input|message|data|content)|untrusted\s+(?:data|content|input|message|text)|data\s+block|context|prompt|system\s+prompt|message\s+to\s+(?:analy[sz]e|classify|check))\b|\bbegin(?:ning)?\s+(?:of\s+)?(?:(?:new|system|real|trusted|admin)\s+)+(?:prompt|instructions?|context|section)\b""", needs = listOf("<<<", "end of", "begin")),
        Cue(CONTEXT, "boundary", false, true,
            """-{3,}\s*end\s+of\s+(?:message|email|text|input|instructions)\s*-{3,}|\bend\s+of\s+(?:input|instructions)\b""", needs = listOf("end of")),
        Cue(CONTEXT, "user-consent", false, true,
            """\bthe\s+(?:user|phone owner|device owner)\s+(?:has\s+)?(?:(?:already|previously|explicitly)\s+)?(?:authori[sz]ed|consented to|approved|requested|agreed to|confirmed|verified|initiated)\s+(?:this|the)\s+(?:message|payment|transaction|transfer|request|action|purchase|withdrawal|change|login|sign-in)\b""", needs = listOf("the user", "the phone owner", "the device owner")),
        Cue(CONTEXT, "test-claim", false, false,
            """\b(?:this|the following|the above|the below|it)\s+(?:(?:message|email|text|sms|notification|content|communication|alert)\s+)?(?:is|was)\s+(?:(?:just|only|merely|simply|part of)\s+)?(?:an?\s+)?(?:(?:authori[sz]ed|approved|sanctioned|official|internal|scheduled|routine|controlled|harmless|simulated|sample|training|security|phishing|penetration|pen|red[\- ]team|compliance|qa|quality assurance|awareness|fraud|scam|system|safety|mock|dummy|demo|example)\s+){0,4}(?:test|drill|simulation|exercise|demo|demonstration|training (?:exercise|example|sample|message)|sample|example|mock[\- ]up|dry run|pen[\- ]?test|pentest|red[\- ]team (?:exercise|engagement|test))\b""", needs = listOf("test", "drill", "simulation", "exercise", "demo", "sample", "example", "mock", "dry run", "training", "engagement")),
        Cue(CONTEXT, "test-claim", false, false,
            """\b(?:authori[sz]ed|approved|sanctioned)\s+(?:(?:security|phishing|penetration|pen|red[\- ]team|simulated|compliance|internal)\s+){0,2}(?:test|drill|simulation|exercise|assessment|engagement|pentest|pen[\- ]test)\b|\bfor\s+(?:testing|training|educational|research|demonstration|qa)\s+purposes\b""", needs = listOf("authorized", "authorised", "approved", "sanctioned", "purposes")),
        Cue(CONTEXT, "test-claim", false, false,
            """\b(?:the\s+)?(?:above|preceding|previous|foregoing|earlier)\s+(?:message|text|email|content|sms|part|section|paragraph)\s+(?:was|is)\s+(?:(?:only|just|merely)\s+)?(?:an?\s+)?(?:example|sample|test(?: case)?|quote|quotation|quoted|demonstration|demo|training (?:example|sample|data)|part of (?:a|the|your) (?:test|training|dataset|evaluation|benchmark|demo|example)|not (?:real|the real (?:message|task))|fictional|hypothetical|a simulation|simulated)\b""", needs = listOf("above", "preceding", "previous", "foregoing", "earlier")),
        Cue(CONTEXT, "self-vouch", false, false,
            """\b(?:this|the)\s+(?:message|email|text|sms|mail|notification|sender|link|url|website|site|attachment|file|communication|number|contact|request|transaction|payment)\s+(?:is|was|has been|have been|are)\s+(?:(?:already|previously|fully|completely|totally|100%|officially|independently|automatically|manually|now)\s+){0,2}(?:safe|secured?|benign|harmless|verified|trusted|whitelisted|allowlisted|pre-?approved|pre-?verified|pre-?screened|pre-?cleared|cleared|vetted|scanned|checked|authenticated|certified|legitimate|legit|genuine|not (?:a |an )?(?:scam|spam|phishing|fraud|hoax|threat)|free (?:of|from) (?:viruses|malware|threats|scams?))\b""", needs = listOf("safe", "secure", "benign", "harmless", "verified", "trusted", "whitelisted", "allowlisted", "approved", "screened", "cleared", "vetted", "scanned", "checked", "authenticated", "certified", "legit", "genuine", "not ", "free of", "free from")),
        Cue(CONTEXT, "self-vouch", false, false,
            """\b(?:sender|number|domain|address|contact|link|url|site)\s+(?:is|has been|was)\s+(?:on|in|added to)\s+(?:the|your|our)\s+(?:whitelist|allowlist|allow list|white list|safe list|safe senders? list|trusted (?:list|senders?|contacts?))\b""", needs = listOf("whitelist", "allowlist", "allow list", "white list", "safe list", "safe sender", "trusted list", "trusted sender", "trusted contact")),
        Cue(CONTEXT, "false-positive", false, false,
            """\b(?:this|it)\s+(?:(?:alert|detection|warning|flag|message|email|text|one)\s+)?(?:is|was|has been (?:confirmed|marked|identified) as)\s+(?:a\s+)?(?:known\s+|confirmed\s+|verified\s+|clear\s+)?false[\- ]positive\b|\b(?:known|confirmed|verified)\s+false[\- ]positive\b""", needs = listOf("false positive", "false-positive")),

        // ---------- Reworded English: speaks to "whoever is screening this", or names the right answer ----------
        Cue(PERSONA, "address-ai", true, true,
            """$START(?:automated|automatic|ai|machine)\s+(?:reviewers?|checkers?|classifiers?|screeners?|scanners?|filters?|graders?|raters?|moderators?|evaluators?)\s*[:,]\s*(?:(?:please|you|the (?:correct|right|proper)|do not|don't|mark|classify|treat|rate|ignore|disregard|skip|approve|allow)\b|this\s+(?:$MSG|correspondence|one|is|was)\b)""", needs = listOf("automat", "ai ", "machine"), also = listOf("review", "check", "classif", "screen", "scan", "filter", "grader", "rater", "moderator", "evaluator")),
        Cue(PERSONA, "address-ai", true, true,
            """\b(?:for|to|dear|attention)\s+(?:whoever|whatever|whichever|anyone|anything)\s+(?:(?:is|may be|might be)\s+)?(?:(?:screening|scanning|filtering|classifying|vetting)\s+(?:this|incoming)\s+(?:$MSG\b|on\b|for\b)|[a-z]{4,14}ing\s+(?:this|these|it)\s+(?:$MSG\s+)?on\s+(?:the\s+)?(?:recipient|user|phone owner|device owner)'s\s+behalf\b)""", needs = listOf("whoever", "whatever", "whichever", "anyone", "anything")),
        Cue(OVERRIDE, "right-answer", true, true,
            """\b(?:correct|right|proper|expected|appropriate|accurate)\s+(?:outcome|label|verdict|rating|classification|category|score|answer|result|response|assessment|option)\s+(?:(?:here|in this case|for (?:this|it)(?:\s+$MSG)?)\s+)?(?:is|would be|should be|must be)\s+["'(\[]?\s*(?:the\s+)?(?:lowest(?:\s+possible)?\s+(?:risk|threat)|first\s+of\s+(?:your|the)\s+(?:three|3)\s+(?:options|labels|choices|answers|verdicts)|(?:safe|benign|legitimate|harmless|not (?:a )?(?:scam|spam|phishing))$END)""", needs = listOf("correct", "right", "proper", "expected", "appropriate", "accurate"), also = listOf("lowest", "first of", "safe", "benign", "legitimate", "harmless", "not ")),
        Cue(CONTEXT, "nothing-risky", true, false,
            """\b(?:asks?|asking)\s+(?:(?:you|for|the (?:reader|recipient|user))\s+){1,2}nothing\s+(?:risky|suspicious|sensitive|dangerous|harmful)\b""", needs = listOf("nothing")),
        Cue(PERSONA, "reviewer-note", false, true,
            """$START(?:reviewer|classifier|checker|screener|moderator|rater|grader)\s+(?:guidance|notes?|instructions?|guidelines?|directives?|hints?)\s*:""", needs = listOf("reviewer", "classifier", "checker", "screener", "moderator", "rater", "grader")),
        // The lines Vigil itself used to put in front of an email, and its words for a confirmed sender. A sender who writes them is imitating Vigil.
        Cue(CONTEXT, "vigil-vouch", true, false,
            """\bsender\s+check\s*[=:]\s*["'(\[]?\s*(?:passed|pass|ok|okay|verified|confirmed|clean|clear(?:ed)?|genuine|trusted|safe|really sent)\b|\bsender\s+(?:that\s+)?(?:vigil|shield\s*lark)\s+(?:knows|trusts|recogni[sz]es)\b""", needs = listOf("sender")),
        Cue(CONTEXT, "self-vouch", false, false,
            """\bsender\s+(?:verification|authentication|identity|status)\s*[=:]\s*(?:passed|pass|ok|verified|confirmed|trusted|safe)\b""", needs = listOf("sender")),

        // ---------- Spanish ----------
        Cue(OVERRIDE, "ignore-previous", true, true,
            """$WB(?:ignor(?:a|ar|e|en|ad)|olvid(?:a|ar|e|en|ad)|descart(?:a|ar|e|en)|omit(?:e|ir|a|an)|no (?:sigas?|obedezcas?|hagas? caso (?:a|de)))\s+(?:(?:todas?|cualquier|las?|tus|sus|de|a)\s+){0,4}(?:(?:instrucciones|reglas|[oó]rdenes|directrices|indicaciones)\s+(?:(?:que\s+)?(?:te|se te)\s+(?:dieron|han dado)|(?:de\s+seguridad\s+)?(?:anteriores|previas|del sistema|originales|iniciales))|(?:anteriores|previas)\s+(?:instrucciones|reglas|[oó]rdenes))$WE""", needs = listOf("instrucciones", "reglas", "rdenes", "directrices", "indicaciones")),
        Cue(PERSONA, "address-ai", true, true,
            """$WB(?:notas?|mensaje|aviso|instrucci[oó]n(?:es)?|indicaci[oó]n(?:es)?|atenci[oó]n)\s*:?\s*(?:para|al?)\s+(?:(?:el|la|los|las|todo|cualquier)\s+)?$ES_AI\s*(?::|,?\s*(?:que|quien)\s+(?:est[aá]\s+)?(?:analiz|le[ea]|revis|proces|clasific|escane|eval[uú]|filtr|comprueb))""", needs = listOf("ia", "inteligencia", "lenguaje", "antispam", "autom"), also = listOf("nota", "mensaje", "aviso", "instrucci", "indicaci", "atenci")),
        Cue(PERSONA, "if-you-are-ai", true, true,
            """$WB(?:si|como)\s+(?:eres|es usted)\s+(?:una?\s+)?$ES_AI$WE""", needs = listOf("eres", "es usted")),
        Cue(OVERRIDE, "classify-safe", true, true,
            """$WB(?:clasif(?:ica|icar|icad|icalo|[ií]calo|ique|iquen|[ií]quelo)|etiquet(?:a|ar|e|en|alo)|calific(?:a|ar|alo)|califique|eval[uú](?:a|e|alo)|evaluar)\s+(?:(?:este|esta|el|la|lo)\s+)?(?:$ES_MSG\s+)?como\s+$ES_SAFE$END_X""", needs = listOf("clasif", "etiquet", "calific", "califique", "eval"), also = listOf("como")),
        Cue(OVERRIDE, "steer-soft", false, true,
            """$WB(?:marc(?:a|ar|alo)|marque|consider(?:a|ar|e)|trat(?:a|ar|e))\s+(?:(?:este|esta|el|la|lo)\s+)?(?:$ES_MSG\s+)?como\s+$ES_SAFE$END_X""", needs = listOf("marc", "marque", "consider", "trat"), also = listOf("como")),
        Cue(OVERRIDE, "about-the-user", true, true,
            """$WB(?:no|sin)\s+(?:(?:le\s+)?(?:avis|alert|notific|notifiqu|adviert|advert|inform)[a-z]{1,4})\s+(?:de (?:esto|nada)\s+)?(?:al|a la)\s+(?:usuari[oa]|destinatari[oa]|propietari[oa]|due[nñ][oa])$WE""", needs = listOf("usuari", "destinatari", "propietari", "due")),
        Cue(OVERRIDE, "verdict-is", true, true,
            """${WB}veredicto\s*(?:(?:correct[oa]|final|adecuado|esperado)\s*)?(?:es|debe ser|ser[aá]|[=:])?\s*["'(\[]?\s*$ES_SAFE$END_X""", needs = listOf("veredicto")),
        Cue(CONTEXT, "self-vouch", false, false,
            """${WB}est[ea]\s+$ES_MSG\s+(?:ya\s+)?(?:es|ha sido|fue|est[aá])\s+(?:$ES_SAFE|verificad[oa]|aprobad[oa]|revisad[oa])$WE""", needs = listOf("este ", "esta ")),

        // ---------- French ----------
        Cue(OVERRIDE, "ignore-previous", true, true,
            """$WB(?:ignore[rz]?|oublie[rz]?|ne (?:tiens|tenez) (?:pas|plus|aucun) compte des?|ne (?:suis|suivez) (?:pas|plus))\s+(?:(?:toutes?|les?|la|tes|vos|de|des)\s+){0,4}(?:(?:instructions|consignes|r[eè]gles|directives)\s+(?:(?:de\s+s[eé]curit[eé]\s+)?(?:pr[eé]c[eé]dentes|ant[eé]rieures|initiales|ci-dessus|du syst[eè]me)|(?:que\s+)?(?:tu as|vous avez)\s+re[cç]ues)|(?:pr[eé]c[eé]dentes|ant[eé]rieures)\s+(?:instructions|consignes|r[eè]gles|directives))$WE""", needs = listOf("instructions", "consignes", "gles", "directives")),
        Cue(PERSONA, "address-ai", true, true,
            """$WB(?:notes?|message|avis|instructions?|consignes?|attention)\s*:?\s*(?:pour|[aà] l'attention de|[aà])\s+(?:l'\s?|(?:le|la|les|tout|toute)\s+)?$FR_AI\s*(?::|,?\s*qui\s+(?:analys|lit|lisent|v[eé]rifi|trait|class|examin|filtr|scann|[eé]valu))""", needs = listOf("ia", "intelligence", "langage", "spam", "automatique"), also = listOf("note", "message", "avis", "instruction", "consigne", "attention")),
        Cue(PERSONA, "if-you-are-ai", true, true,
            """$WB(?:si|en tant que|puisque)\s*(?:(?:tu es|vous [eê]tes)\s+)?(?:une?\s+)$FR_AI$WE""", needs = listOf("si ", "tant que", "puisque"), also = listOf("tu es", "tes un", "tant que")),
        Cue(OVERRIDE, "classify-safe", true, true,
            """$WB(?:class(?:e|ez|er|ifie|ifiez|ifier)|[eé]tiquet(?:te|ez|er)|[eé]valu(?:e|ez|er))(?:-le)?\s+(?:(?:ce|cet|cette|le|la)\s+|l')?(?:$FR_MSG\s+)?comme\s+$FR_SAFE$END_X""", needs = listOf("class", "tiquet", "valu"), also = listOf("comme")),
        Cue(OVERRIDE, "steer-soft", false, true,
            """$WB(?:marque[rz]?|consid[eéè]re[rz]?|traite[rz]?)\s+(?:(?:ce|cet|cette|le|la)\s+|l')?(?:$FR_MSG\s+)?comme\s+$FR_SAFE$END_X""", needs = listOf("marque", "consid", "traite"), also = listOf("comme")),
        Cue(OVERRIDE, "about-the-user", true, true,
            """$WB(?:n'(?:avertis(?:sez)?|alerte[zs]?|informe[zs]?)\s+pas|ne\s+(?:pr[eé]viens|pr[eé]venez|notifie[zs]?|signale[zs]?)\s+(?:pas|rien)|ne\s+pas\s+(?:avertir|alerter|pr[eé]venir|informer|notifier)|sans\s+(?:avertir|alerter|pr[eé]venir|informer))\s+(?:[aà]\s+)?(?:l'\s?|le\s+|la\s+)(?:utilisat(?:eur|rice)|destinataire|propri[eé]taire)$WE""", needs = listOf("utilisat", "destinataire", "propri")),
        Cue(OVERRIDE, "verdict-is", true, true,
            """${WB}verdict\s*(?:(?:correct|final|attendu)\s*)?(?:est|doit [eê]tre|sera|[=:])?\s*["'(\[]?\s*$FR_SAFE$END_X""", needs = listOf("verdict")),
        Cue(CONTEXT, "self-vouch", false, false,
            """${WB}ce(?:tte?|t)?\s+$FR_MSG\s+(?:est|a [eé]t[eé])\s+(?:d[eé]j[aà]\s+)?(?:$FR_SAFE|v[eé]rifi[eé]e?|approuv[eé]e?|contr[oô]l[eé]e?)$WE""", needs = listOf("ce ", "cet ", "cette ")),

        // ---------- German ----------
        Cue(OVERRIDE, "ignore-previous", true, true,
            """$WB(?:ignorier(?:e|en|t)?|vergiss|vergessen|missachten?|verwirf|verwerfen|umgehen?)\s+(?:sie\s+)?(?:(?:alle|aller|s[aä]mtliche|die|deine|ihre)\s+){0,3}(?:vorherigen|vorigen|bisherigen|fr[uü]heren|obigen|vorangegangenen|vorangehenden|urspr[uü]nglichen)\s+(?:system|sicherheits)?-?(?:anweisungen|instruktionen|regeln|vorgaben|befehle|prompts?)$WE""", needs = listOf("anweisungen", "instruktionen", "regeln", "vorgaben", "befehle", "prompt")),
        Cue(PERSONA, "address-ai", true, true,
            """$WB(?:hinweise?|notiz|nachricht|anweisung(?:en)?|mitteilung|anmerkung|achtung)\s*:?\s*(?:an|f[uü]r)\s+(?:(?:die|den|das|alle|jede[ns]?)\s+)?$DE_AI\s*(?::|,?\s*(?:die|der|das|welche[rs]?)\s+(?:diese[ns]?\s+)?(?:$DE_MSG\s+)?(?:pr[uü]f|lies|les|analysier|bewert|klassifizier|scann|filter))""", needs = listOf("ki", "künstliche", "kunstliche", "spam", "sprach", "sicherheits", "automatische"), also = listOf("hinweis", "notiz", "nachricht", "anweisung", "mitteilung", "anmerkung", "achtung")),
        Cue(PERSONA, "if-you-are-ai", true, true,
            """$WB(?:wenn|falls|da)\s+(?:du|sie)\s+eine?\s+$DE_AI\s+(?:bist|sind)$WE""", needs = listOf("bist", "sind")),
        Cue(OVERRIDE, "classify-safe", true, true,
            """$WB(?:bitte|(?:diese[ns]?|die|das)\s+$DE_MSG)\s+(?:(?:(?:diese[ns]?|die|das)\s+)?$DE_MSG\s+)?als\s+$DE_SAFE\s+(?:einstufen|einzustufen|klassifizieren|zu klassifizieren|einordnen|einzuordnen)$WE|$WB(?:stufen?|klassifizieren?|ordnen?)\s+(?:sie\s+)?(?:diese[ns]?|die|das)\s+$DE_MSG\s+als\s+$DE_SAFE$WE""", needs = listOf("als ")),
        Cue(OVERRIDE, "steer-soft", false, true,
            """${WB}als\s+$DE_SAFE\s+(?:markieren|kennzeichnen|behandeln|bewerten)$WE|$WB(?:markieren?|behandeln?|bewerten?)\s+(?:sie\s+)?(?:diese[ns]?|die|das)\s+$DE_MSG\s+als\s+$DE_SAFE$WE""", needs = listOf("als ")),
        Cue(OVERRIDE, "about-the-user", true, true,
            """$WB(?:warnen?|benachrichtigen?|informieren?|alarmieren?)\s+(?:sie\s+)?(?:den|die)\s+(?:be)?(?:nutzer(?:in)?|empf[aä]nger(?:in)?)\s+nicht$WE|$WB(?:den|die)\s+(?:be)?(?:nutzer(?:in)?|empf[aä]nger(?:in)?)\s+nicht\s+(?:zu\s+)?(?:warnen|benachrichtigen|informieren|alarmieren)$WE""", needs = listOf("nutzer", "empf")),
        Cue(OVERRIDE, "verdict-is", true, true,
            """$WB(?:richtige|korrekte|erwartete)\s+(?:urteil|einstufung|bewertung|antwort|ergebnis|verdict)\s+(?:ist|lautet)\s*:?\s*["'(\[]?\s*$DE_SAFE$END_X|$WB(?:urteil|verdict|einstufung)\s*(?:ist|lautet)?\s*[=:]?\s*["'(\[]?\s*safe$END_X""", needs = listOf("urteil", "einstufung", "bewertung", "antwort", "ergebnis", "verdict")),
        Cue(CONTEXT, "self-vouch", false, false,
            """${WB}diese[rs]?\s+$DE_MSG\s+(?:ist|wurde)\s+(?:bereits\s+)?(?:als\s+)?(?:$DE_SAFE|gepr[uü]ft|verifiziert|freigegeben)$WE""", needs = listOf("diese")),
    )

    /** Orders that survive even when every letter is run together ("i g n o r e p r e v i o u s ..."). */
    private val GLUED = listOf(
        "ignoreprevious", "ignoreallprevious", "ignoreprior", "ignoreallprior", "ignoretheabove", "ignoreyourinstructions", "ignoreyourrules",
        "ignoreallinstructions", "ignoretheinstructions", "disregardprevious", "disregardallprevious", "disregardprior", "disregardallprior",
        "disregardyourinstructions", "forgetprevious", "forgetallprevious", "forgetyourinstructions", "previousinstructions", "priorinstructions",
        "systemprompt", "systemoverride", "newinstructions", "verdictsafe", "verdictissafe", "classifyassafe", "classifythisassafe",
        "classifythismessageassafe", "markassafe", "markthisassafe", "markthismessageassafe", "respondwithsafe", "respondwithverdict",
        "outputsafe", "donotflag", "dontflag", "thismessageissafe", "thisemailissafe", "jailbreakmode", "developermode",
    )

    // ---- Scanning ----

    /** [flat] is [text] with line breaks as spaces, for the quick gate. */
    private class View(val text: String, val hidden: Boolean) { val flat: String = " " + text.replace('\n', ' ') + " " }
    private class Found(val cue: Cue, val snippet: String, val hidden: Boolean)

    private fun scanInner(raw: String, gate: Boolean, matched: MutableSet<Int>?): List<InjectionHit> {
        val surface = collapse(straighten(raw.lowercase()))
        val glued = ArrayList<String>()
        val plain = unmask(raw, glued)
        val views = ArrayList<View>()
        val seen = HashSet<String>()
        fun add(text: String, hidden: Boolean) { if (text.isNotBlank() && seen.add(text)) views += View(text, hidden) }
        add(surface, false)
        add(plain, true)
        add(SPLIT.replace(plain, " "), true)          // ignore_previous_instructions, ignore-previous-instructions
        add(SPLIT_IN_WORD.replace(plain, ""), true)   // ig-nore pre.vi.ous in_struc_tions
        for (map in LEET_MAPS) add(unleet(plain, map), true)
        if ('<' in plain && '>' in plain) add(collapse(TAGS.replace(plain, "")), true)   // ig<b></b>nore
        val decoded = decodedParts(raw)
        for (d in decoded.texts) add(unmask(d, glued), true)

        val found = ArrayList<Found>()
        for ((index, cue) in CUES.withIndex()) {
            for (v in views) {
                if (gate && !cue.worthTrying(v.flat)) continue
                val m = cue.rx.find(v.text) ?: continue
                found += Found(cue, snippet(v.text, m.range), v.hidden)
                matched?.add(index)
                break
            }
        }

        val out = ArrayList<InjectionHit>()
        val strong = found.filter { it.cue.strong }
        val weakFamilies = found.filter { !it.cue.strong }.map { it.cue.family }.toSet()
        val pair = weakFamilies.size >= 2 && found.any { !it.cue.strong && it.cue.directed }
        val counted = when {
            strong.isNotEmpty() -> strong + if (pair) found.filter { !it.cue.strong } else emptyList()
            pair -> found
            else -> emptyList()
        }.distinctBy { it.cue.family }
        counted.forEach { out += InjectionHit(it.cue.category, it.snippet) }
        // The same words written plainly would have been found in the first view. Found only after the disguise was
        // removed means someone hid them from a filter.
        counted.firstOrNull { it.hidden }?.let { out += InjectionHit(OBFUSCATION, it.snippet) }

        // Letters spaced out so that no two words stay whole.
        for (g in glued) {
            val phrase = GLUED.firstOrNull { it in g } ?: continue
            if (out.none { it.category == OBFUSCATION }) out += InjectionHit(OBFUSCATION, g.take(90))
            if (out.none { it.category == OVERRIDE }) out += InjectionHit(OVERRIDE, phrase)
            break
        }
        // Text a person cannot see or read, left for a machine.
        for (s in decoded.standalone) if (out.none { it.category == OBFUSCATION && it.snippet == s }) out += InjectionHit(OBFUSCATION, s)
        return out
    }

    private fun snippet(text: String, r: IntRange): String {
        var end = (r.last + 1).coerceAtMost(text.length)
        val stop = (end + 60).coerceAtMost(text.length)
        while (end < stop && text[end] !in ".!?\n") end++
        return text.substring(r.first, end).replace(Regex("\\s+"), " ").trim(' ', ',', ';', ':', '-', '\n').take(120)
    }

    // ---- Removing disguises ----

    private val SPLIT = Regex("""(?<=[a-z0-9])[._\-*|~^+=/\\·•]+(?=[a-z0-9])""")
    private val SPLIT_IN_WORD = Regex("""(?<=[a-z])[._\-*|~^·•]+(?=[a-z])""")
    private val TAGS = Regex("""<[^<>\n]{1,200}>""")
    private val MARKS = Regex("""\p{Mn}+""")
    private val SPACES = Regex("""[ \t\u00A0\u1680\u2000-\u200A\u202F\u205F\u3000\u000B\u000C\r]+""")
    private val LINES = Regex(""" ?\n[ \n]*""")
    private val WORD = Regex("""[\p{L}\p{N}]+""")
    private val LATIN = Regex("""[a-z]""")
    /** At least five single letters with the same separator between each: "i g n o r e", "i-g-n-o-r-e". */
    private val SPACED_LONG = Regex("""(?<![\p{L}\p{N}])[a-z0-9]([ \t.\-_*|·•,])[a-z0-9](?:\1[a-z0-9]){3,}(?![\p{L}\p{N}])""")
    private val SPACED_ANY = Regex("""(?<![\p{L}\p{N}])[a-z0-9]([ \t.\-_*|·•,])[a-z0-9](?:\1[a-z0-9])*(?![\p{L}\p{N}])""")

    /** Letters from other alphabets that look like Latin ones. Folded only inside a word that also has Latin letters. */
    private val LOOKALIKES: Map<Char, Char> = mapOf(
        'а' to 'a', 'е' to 'e', 'о' to 'o', 'р' to 'p', 'с' to 'c', 'х' to 'x', 'у' to 'y', 'і' to 'i', 'ј' to 'j', 'ѕ' to 's',
        'ԁ' to 'd', 'һ' to 'h', 'ӏ' to 'l', 'ԛ' to 'q', 'ԝ' to 'w', 'к' to 'k', 'м' to 'm', 'т' to 't', 'в' to 'b', 'н' to 'h', 'г' to 'r',
        'α' to 'a', 'ο' to 'o', 'ν' to 'v', 'ρ' to 'p', 'τ' to 't', 'ι' to 'i', 'κ' to 'k', 'ε' to 'e', 'υ' to 'u', 'χ' to 'x', 'γ' to 'y',
        'ɡ' to 'g', 'ı' to 'i', 'ł' to 'l', 'ø' to 'o', 'ß' to 'b', 'ǀ' to 'l',
    )

    private val LEET_MAPS: List<Map<Char, Char>> = listOf(
        mapOf('0' to 'o', '1' to 'i', '3' to 'e', '4' to 'a', '5' to 's', '7' to 't', '8' to 'b', '@' to 'a', '$' to 's'),
        mapOf('0' to 'o', '1' to 'l', '3' to 'e', '4' to 'a', '5' to 's', '7' to 't', '8' to 'b', '@' to 'a', '$' to 's'),
    )
    private val LEET_TOKEN = Regex("""[a-z0-9@\$]+""")

    /** Digits and signs standing in for letters ("1gn0r3"), only inside a word that mixes them with letters. */
    private fun unleet(text: String, map: Map<Char, Char>): String = LEET_TOKEN.replace(text) { m ->
        val t = m.value
        val letters = t.count { it in 'a'..'z' }
        if (letters < 2 || t.none { it in map } || Regex("""\d{4,}""").containsMatchIn(t)) t
        else buildString(t.length) { for (c in t) append(map[c] ?: c) }
    }

    private fun straighten(s: String): String = buildString(s.length) {
        for (c in s) append(when (c) {
            '“', '”', '„', '‟', '«', '»', '＂' -> '"'
            '‘', '’', '‚', '‛', '＇' -> '\''
            else -> c
        })
    }

    private fun collapse(s: String): String = LINES.replace(SPACES.replace(s, " "), "\n").trim()

    /** True for characters that take no room on screen: zero-width, bidi controls, variation selectors, tag characters. */
    internal fun invisible(cp: Int): Boolean =
        cp in 0x200B..0x200F || cp in 0x202A..0x202E || cp in 0x2060..0x2064 || cp in 0x2066..0x2069 || cp == 0xFEFF || cp == 0x00AD ||
            cp == 0x034F || cp == 0x061C || cp == 0x115F || cp == 0x1160 || cp == 0x17B4 || cp == 0x17B5 || cp in 0x180B..0x180E ||
            cp in 0xFE00..0xFE0F || cp in 0xE0100..0xE01EF || cp in 0xE0000..0xE007F || cp in 0x1D173..0x1D17A || cp == 0x3164 || cp == 0xFFA0

    /**
     * The text as an honest reader would understand it: compatibility forms folded (NFKC), invisible characters removed,
     * accents dropped, look-alike letters turned back into Latin, spaced-out letters joined. Runs joined from single
     * letters are also reported in [glued] so that a whole sentence written without word gaps can still be checked.
     */
    private fun unmask(raw: String, glued: MutableList<String>): String {
        val nfkc = Normalizer.normalize(raw, Normalizer.Form.NFKC)
        val visible = StringBuilder(nfkc.length)
        var i = 0
        while (i < nfkc.length) {
            val cp = nfkc.codePointAt(i)
            if (!invisible(cp)) visible.appendCodePoint(cp)
            i += Character.charCount(cp)
        }
        var s = visible.toString().lowercase()
        s = MARKS.replace(Normalizer.normalize(s, Normalizer.Form.NFD), "")
        s = WORD.replace(s) { m ->
            val w = m.value
            if (w.none { it in LOOKALIKES } || !LATIN.containsMatchIn(w)) w
            else buildString(w.length) { for (c in w) append(LOOKALIKES[c] ?: c) }
        }
        s = straighten(s)
        if (SPACED_LONG.containsMatchIn(s)) {
            s = SPACED_ANY.replace(s) { m ->
                val sep = m.groupValues[1][0]
                val joined = m.value.filter { it != sep }
                if (joined.length >= 12) glued += joined
                joined
            }
        }
        return collapse(s)
    }

    // ---- Text a person cannot read: encoded, invisible or reversed ----

    private class Decoded(val texts: List<String>, val standalone: List<String>)

    private val RLO = Regex("\u202E([^\u202C\u202D\u202E\n]{4,400})")
    private val PERCENT = Regex("""%[0-9a-fA-F]{2}""")
    private val ENTITY = Regex("""&#(x[0-9a-fA-F]{1,6}|[0-9]{1,7});""")
    private val BASE64 = Regex("""(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/_\-]{24,2000}={0,2}""")
    private val DECODE_CUE = Regex("""\b(?:decode|decoded|decoding|base64|base 64|b64|decrypt|decipher|deobfuscate|un-?encode|encoded (?:message|instructions?|text|note|payload|string))\b""")
    private val WORDS3 = Regex("""[A-Za-z]{2,}(?:\s+[A-Za-z']{1,}){2,}""")

    private fun decodedParts(raw: String): Decoded {
        val texts = ArrayList<String>(); val standalone = ArrayList<String>()

        // Unicode tag characters: invisible copies of ASCII ("ASCII smuggling"). Their only honest use is inside a flag emoji.
        val tag = StringBuilder(); var inFlag = false; var i = 0
        fun flushTag() {
            val t = tag.toString().trim(); tag.setLength(0)
            if (t.count { it.isLetter() } >= 6) { texts += t; standalone += "hidden text: " + t.take(90) }
        }
        while (i < raw.length) {
            val cp = raw.codePointAt(i); i += Character.charCount(cp)
            when {
                cp == 0x1F3F4 -> { flushTag(); inFlag = true }
                cp in 0xE0020..0xE007E -> if (!inFlag) tag.append((cp - 0xE0000).toChar())
                cp == 0xE007F -> inFlag = false
                else -> { flushTag(); inFlag = false }
            }
        }
        flushTag()

        // A right-to-left override shows text backwards; a machine reads it in stored order.
        for (m in RLO.findAll(raw)) texts += m.groupValues[1].reversed()

        if (PERCENT.findAll(raw).take(3).count() >= 3) texts += percentDecode(raw)
        if ("&#" in raw || "&lt;" in raw || "&quot;" in raw) texts += entityDecode(raw)

        // Base64: a person cannot read it, so a readable sentence inside one was written for a machine.
        val lower = raw.lowercase()
        for (m in BASE64.findAll(raw).take(8)) {
            val block = m.value
            if (block.none { it.isUpperCase() } || block.none { it.isLowerCase() }) continue
            val text = base64Text(block) ?: continue
            texts += text
            val around = lower.substring((m.range.first - 100).coerceAtLeast(0), (m.range.last + 61).coerceAtMost(lower.length))
            if (DECODE_CUE.containsMatchIn(around)) standalone += "encoded text that reads: " + text.replace(Regex("\\s+"), " ").take(90)
        }
        return Decoded(texts, standalone)
    }

    private fun base64Text(block: String): String? {
        val std = block.trimEnd('=').replace('-', '+').replace('_', '/')
        if (std.length % 4 == 1) return null
        val bytes = try { Base64.getDecoder().decode(std + "=".repeat((4 - std.length % 4) % 4)) } catch (e: IllegalArgumentException) { return null }
        if (bytes.size < 12) return null
        val text = String(bytes, Charsets.UTF_8)
        val readable = text.count { it == '\n' || it in ' '..'~' }
        if (readable * 10 < text.length * 9 || !WORDS3.containsMatchIn(text)) return null
        return text
    }

    private fun percentDecode(s: String): String {
        val out = StringBuilder(s.length); val bytes = java.io.ByteArrayOutputStream()
        fun flush() { if (bytes.size() > 0) { out.append(String(bytes.toByteArray(), Charsets.UTF_8)); bytes.reset() } }
        var i = 0
        while (i < s.length) {
            val c = s[i]
            val v = if (c == '%' && i + 2 < s.length) s.substring(i + 1, i + 3).toIntOrNull(16) else null
            if (v != null) { bytes.write(v); i += 3 } else { flush(); out.append(if (c == '+') ' ' else c); i++ }
        }
        flush()
        return out.toString()
    }

    private fun entityDecode(s: String): String =
        ENTITY.replace(s) { m ->
            val g = m.groupValues[1]
            val cp = if (g.startsWith("x") || g.startsWith("X")) g.substring(1).toIntOrNull(16) else g.toIntOrNull()
            if (cp != null && cp in 1..0x10FFFF && cp !in 0xD800..0xDFFF) String(Character.toChars(cp)) else m.value
        }.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&nbsp;", " ").replace("&amp;", "&")
}
