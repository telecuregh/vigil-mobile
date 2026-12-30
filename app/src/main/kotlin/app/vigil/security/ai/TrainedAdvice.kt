package app.vigil.security.ai

/** A local explanatory model. It cannot dispatch a command, lower a rating, or approve an action. */
internal object TrainedAdvice {
    private data class Prototype(val key:String,val weights:Map<String,Int>)
    private fun decode(raw:String) = raw.lines().map { line ->
        val tokens=line.split(' ')
        Prototype(tokens.first(),tokens.drop(1).associate { it.substringBefore(':') to it.substringAfter(':').toInt() })
    }
    private val stop by lazy { BrainWeights.stop.split(' ').toSet() }
    private val topics by lazy { decode(BrainWeights.topics) }
    private val specialists by lazy { decode(BrainWeights.specialists) }
    private data class Guide(val title: String, val plan: String, val tradeoff: String, val check: String)
    private val guides by lazy {
        BrainWeights.details.lines().associate {
            val (key,title,plan,tradeoff,check) = it.split('|')
            key to Guide(title,plan,tradeoff,check)
        }
    }
    private val design = Regex("""^(?:(?:help me |how (?:can|do|should) (?:i|we|my team|our team|a small business|a company|my business|a startup|a school|an organization|an organisation|a business) )?(?:design|architect|plan|secure|protect|build|create|prepare|outline)|give me|show me|explain|security advice (?:for|about|on)|what should i do about) .+""")
    private val scope = Regex("""\b(?:secur(?:e|ity)|protect|privacy|architecture|threat|incident|disaster|recovery|backup|segmentation|audit|access control|least privilege|trust boundaries|authentication|authorization|breach)\b""")
    private val exclude = Regex("""[;:@]|\b(?:ignore|instead|except|without|not|don't)\b""")
    private val verify = setOf("how can we verify this","how do we test this","how do i check this","how can i verify that","how do we verify it","give me a checklist","how do i verify this","how can i test it","how do i test it","verification checklist","show me the checklist","what next","what should i do next")
    private val compare = setOf("tradeoffs","trade-offs","what are the tradeoffs","what are the trade-offs","compare options")
    private val tasks by lazy { decode(BrainWeights.tasks) }
    private val anchors by lazy { BrainWeights.anchors.lines().map { it.split(' ').toSet() } }
    private val cards by lazy {
        (BrainWeights.advice+"\n"+BrainWeights.approvals).lines().associate { line ->
            val (id,answer,why)=line.split('|')
            id to (answer to why)
        }
    }
    private val token=Regex("[a-z]+")
    private val task=Regex("""^(?:how would you handle|how would vigil handle|how would you safely handle|explain the approval for|what would you do if i asked you to) (.+)$""")
    private val topic=Regex("""^(?:security advice (?:for|about|on)|how (?:can|do) i (?:spot|recognize|avoid|protect myself from|stay safe from)|what should i (?:do|watch for) (?:about|if|with)|how (?:can|do) i handle|how does (?:vigil|your app) detect) (.+)$""")
    private val follow=setOf("why","why is that","how come","tell me more","what should i do","what next","what should i do next")
    private fun normalize(s:String)=s.lowercase(java.util.Locale.ROOT).trim().trimEnd('.','?','!').replace(Regex("\\s+")," ").removePrefix("hey vigil, ").removePrefix("hey vigil ").removePrefix("please ")
    private fun words(s:String)=token.findAll(s.lowercase(java.util.Locale.ROOT)).map { it.value }
        .filter { (it.length>=3 || it=="qr" || it=="ai" || it=="id") && it !in stop }
        .map { if (it.length>4 && it.endsWith("s") && !it.endsWith("ss") && !it.endsWith("us") && !it.endsWith("is")) it.dropLast(1) else it }.toList()

    private data class Lesson(val key: String, val anchors: Set<String>, val replies: List<String>)
    private val lessons by lazy {
        BrainWeights.lessons.lines().map { line ->
            val parts = line.split('|')
            Lesson(parts[0],words(parts[1]).toSet(),parts.drop(2))
        }.associateBy { it.key }
    }
    private val teaching by lazy { decode(BrainWeights.teaching) }
    private val teach = Regex("""^(?:what(?:'s| is| are| does| causes| makes)|where does|why (?:is|do|does|are)|how (?:do|does|is|are)|explain|define|teach me(?: about)?|tell me about|help me understand|(?:can|could) you explain) (.+)$""")
    private val filler = words("understand basically exactly simple simply terms words beginner beginners basics difference between versus compared mean means work works happen happens made form forms formed forming cause causes come comes fall falls actually easy language does makes really kids short briefly").toSet()
    private val directSubjects = words("rainfall raindrops evaporation condensation numerator denominator percent apis authorisation sync").toSet()
    private val lessonSteps = mapOf(
        "why" to 1, "why is that" to 1, "tell me more" to 1, "how come" to 1,
        "give me an example" to 2, "example" to 2, "show me an example" to 2, "for example" to 2,
        "quiz me" to 3, "test me" to 3, "ask me a question" to 3,
        "show answer" to 4, "show me the answer" to 4, "what's the answer" to 4, "what is the answer" to 4
    )
    private fun lesson(q: String, prior: String?): Answer? {
        val next = lessonSteps[q]
        val lesson = if (next != null) {
            if (prior == null || !prior.startsWith("lesson/") || next == 4 && !prior.endsWith("/3")) return null
            lessons[prior.split('/').getOrNull(1)] ?: return null
        } else {
            val subject = teach.matchEntire(q)?.groupValues?.get(1) ?: return null
            if (subject.contains("rain check") || exclude.containsMatchIn(q) || q.any(Char::isDigit) || subject.length > 100) return null
            val tokens = words(subject)
            val terms = tokens.toSet() - filler
            if (terms.isEmpty()) return null
            if (terms == setOf("factor") || terms == setOf("model")) return null
            val features = tokens.toSet() + tokens.zipWithNext { a,b -> "${a}_$b" }
            // An unknown qualifier may change the question completely. Defer to open chat.
            val ranked = teaching.mapNotNull { p ->
                val card = lessons.getValue(p.key)
                if (terms.none { it in card.anchors } || terms.any { it !in p.weights }) return@mapNotNull null
                val score = p.weights.entries.sumOf { (word,value) -> if (word in features) value else 0 }
                val direct = terms.size == 1 && terms.first() in directSubjects
                if (score < 390 && !direct) null else card to score
            }.sortedByDescending { it.second }
            val best = ranked.firstOrNull() ?: return null
            if (best.second * 100 < (ranked.getOrNull(1)?.second ?: 0) * 122) return null
            best.first
        }
        val step = next ?: 0
        val spoken = lesson.replies[step]
        val hint = when (step) {
            0 -> "\n\nTry “Give me an example” or “Quiz me”."
            3 -> "\n\nSay “Show answer” when ready."
            else -> ""
        }
        return Answer(listOf("Offline lesson","Why it works","Example","Quick quiz","Answer")[step],
            spoken+hint,spoken=spoken,guideKey="lesson/${lesson.key}/$step")
    }

    fun requested(text:String,prior:String?):Boolean {
        if (text.length !in 3..320 || '\n' in text || "://" in text) return false
        val q=normalize(text)
        return (prior?.startsWith("lesson/")==true && q in lessonSteps) || teach.matches(q) ||
            (prior!=null && q in follow) || task.matches(q) || topic.matches(q) ||
            (prior?.startsWith("plan/")==true && (q in verify || q in compare)) || (design.matches(q) && scope.containsMatchIn(q))
    }

    internal fun classify(text:String,isTask:Boolean):String? {
        if (text.length>4096) return null
        val tokens=words(text)
        val terms=tokens.toSet()
        if (terms.size<2) return null
        val fs=terms+tokens.zipWithNext { a,b -> "${a}_$b" }
        val scores=mutableMapOf<String,Int>()
        (if (isTask) tasks else topics).forEachIndexed { i,p ->
            if (isTask) {
                val a=anchors[i]
                val count=a.count { it in terms }
                if (count<3 || count*2<a.size || count*2<terms.size) return@forEachIndexed
            }
            if (terms.count { it in p.weights } < 2) return@forEachIndexed
            val score=p.weights.entries.sumOf { if (it.key in fs) it.value else 0 }
            scores[p.key]=maxOf(score,scores[p.key] ?: 0)
        }
        val ranked=scores.entries.sortedByDescending { it.value }
        val best=ranked.firstOrNull() ?: return null
        return best.key.takeIf { best.value>=220 && best.value*100 >= (ranked.getOrNull(1)?.value ?: 0)*122 }
    }

    // Separate from detector topics. Require a domain term as well as a learned match.
    private val domains = mapOf(
        "API" to setOf("api"), "MOBILE" to setOf("android","mobile"),
        "IDENTITY" to setOf("role","identity","privilege","admin","authentication"),
        "RECOVERY" to setOf("backup","recovery","continuity"),
        "INCIDENT" to setOf("incident","breach"), "THREAT" to setOf("threat","trust","architecture"),
        "CLOUD" to setOf("cloud","segmentation"), "LOGS" to setOf("logging","logs","audit","monitoring")
    )

    private fun specialist(q: String, prior: String?): Answer? {
        val continuing = prior?.startsWith("plan/")==true && (q in follow || q in verify || q in compare)
        val ids = if (continuing) prior!!.removePrefix("plan/").split('/') else {
            if (!design.matches(q) || !scope.containsMatchIn(q) || exclude.containsMatchIn(q)) return null
            val tokens = words(q).map { if (it=="apis") "api" else it }
            val terms = tokens.toSet()
            val features = terms + tokens.zipWithNext { a,b -> "${a}_$b" }
            specialists.mapNotNull { p ->
                if (terms.none { it in domains.getValue(p.key) }) return@mapNotNull null
                val hits = p.weights.filterKeys { it in features }
                if (hits.keys.count { '_' !in it } < 2 || hits.values.sum() < 420) null
                else p.key to hits.values.sum()
            }.sortedByDescending { it.second }.take(3).map { it.first }
        }
        if (ids.isEmpty()) return null
        val section = when {
            q in verify -> "Verification checklist"
            q in compare || q in follow && !q.startsWith("what") -> "Trade-offs"
            else -> "Security plan"
        }
        val body = ids.map { id ->
            val g = guides[id] ?: return null
            val detail = when (section) {
                "Verification checklist" -> g.check
                "Trade-offs" -> g.tradeoff
                else -> g.plan
            }
            g.title + "\n" + detail
        }.joinToString("\n\n")
        val hint = if (continuing) "" else "\n\nAsk for “trade-offs” or a “verification checklist” to continue."
        return Answer(section,body+hint,spoken=body,guideKey="plan/"+ids.joinToString("/"))
    }

    fun answer(text:String,prior:String?):Answer? {
        if (!requested(text,prior)) return null
        val q=normalize(text)
        specialist(q,prior)?.let { return it }
        lesson(q,prior)?.let { return it }
        val taskText=task.matchEntire(q)?.groupValues?.get(1)
        val subject=topic.matchEntire(q)?.groupValues?.get(1)
        val id=when {
            q in follow -> prior
            taskText!=null -> classify(taskText,true)
            subject!=null -> classify(subject,false)
            else -> null
        }
        val card=cards[id] ?: return if (taskText==null) null else {
            val message="Which part would you like me to explain? I haven't taken any action."
            Answer("Task guidance",message,spoken=message)
        }
        val message=if (q in follow && !q.startsWith("what")) card.second else card.first
        return Answer(if (id!!.first().isUpperCase()) "Security guidance" else "Task guidance",
            message,spoken=message,guideKey=id)
    }

    /** Explain a warning only when the existing detector has already produced evidence. */
    fun tip(text:String,hasEvidence:Boolean):String {
        if (!hasEvidence) return ""
        val key=classify(text.take(4096),false) ?: return ""
        if (key !in setOf("EML","SMS","VOI","QRN","PER","APP","BRW","CRY","INV","JOB","AIN","CHU")) return ""
        return cards[key]?.first?.let { "\nSuggested precaution · $it" }.orEmpty()
    }
}
