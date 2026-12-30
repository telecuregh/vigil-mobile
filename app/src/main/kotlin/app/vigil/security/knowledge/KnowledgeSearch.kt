package app.vigil.security.knowledge

import kotlin.math.ln
import kotlin.math.min

/** One playbook the search is confident about. [confidence] is 0 to 1; [otherRegion] means it was written for another country. */
data class SearchHit(
    val playbook: Playbook,
    val score: Double,
    val confidence: Double,
    val otherRegion: Boolean = false,
)

/**
 * Finds the playbook that answers a question, entirely on the phone.
 *
 * The ranking is BM25 over each playbook's title, keywords, summary and signs, with the title and keywords counting
 * most. Before ranking, the question and the playbooks go through the same clean-up: one normalization, a small
 * stemmer ("scammed", "scams" and "scamming" are one word), everyday synonyms and regional words ("parcel" and
 * "package", "cheque" and "check", "conned" and "scammed"), and a tolerance for typing mistakes.
 *
 * The important part is what it refuses to answer. A playbook is only returned when the question hits its title or one
 * of its keywords and most of the question's meaningful words are accounted for. An unrelated question gets nothing,
 * because showing the wrong security advice with confidence is worse than saying "I don't know".
 */
class KnowledgeSearch(playbooks: List<Playbook>) {
    private class Doc(
        val playbook: Playbook,
        /** Weighted count of each term across the fields, already adjusted for field length. */
        val weights: HashMap<String, Double>,
        val titleTerms: Set<String>,
        /** True when the title is nothing but its terms ("Phishing"), so a question made of the same terms names it exactly. */
        val plainTitle: Boolean,
        /** One-word keywords: a question that contains one is clearly about this playbook. */
        val singleKeywords: Set<String>,
        /** Keywords of several words, as cleaned-up text with a space on each side for whole-phrase matching. */
        val phraseKeywords: List<String>,
        /** Every keyword in cleaned-up form, for the questions that are nothing but one ("I got scammed"). */
        val wholeKeywords: Set<String>,
    )

    private val docs: List<Doc>
    private val idf: HashMap<String, Double> = HashMap()
    private val vocabularyByFirst: Map<Char, List<String>>
    private val averageIdf: Double
    private val rareIdf: Double
    private val byId: Map<String, Playbook> = playbooks.associateBy { it.id }

    val size: Int get() = docs.size

    init {
        val titles = playbooks.map { clean(it.title) }
        val fields = playbooks.mapIndexed { i, p ->
            listOf(
                titles[i].terms to TITLE_WEIGHT,
                p.keywords.flatMap { terms(it) } to KEYWORD_WEIGHT,
                terms(p.summary) to SUMMARY_WEIGHT,
                p.signs.flatMap { terms(it) } to SIGNS_WEIGHT,
            )
        }
        val averageLength = DoubleArray(4) { f -> fields.map { it[f].first.size }.average().takeIf { !it.isNaN() && it > 0 } ?: 1.0 }
        val df = HashMap<String, Int>()
        docs = playbooks.mapIndexed { i, p ->
            val weights = HashMap<String, Double>()
            fields[i].forEachIndexed { f, (tokens, weight) ->
                if (tokens.isEmpty()) return@forEachIndexed
                val lengthNorm = 1 - B + B * tokens.size / averageLength[f]
                for ((term, count) in tokens.groupingBy { it }.eachCount()) weights.merge(term, weight * count / lengthNorm, Double::plus)
            }
            for (term in weights.keys) df.merge(term, 1, Int::plus)
            // A one-word keyword ("phishing") marks the playbook's subject. A longer keyword only does so as a whole
            // phrase: "bank called me" must not make every question that mentions a bank look like a match.
            val keywordForms = p.keywords.map { clean(it) }.filter { it.terms.isNotEmpty() }
            Doc(p, weights, titles[i].terms.toSet(), titles[i].dropped == 0,
                keywordForms.filter { it.terms.size == 1 && it.dropped == 0 }.map { it.terms[0] }.toSet(),
                keywordForms.filter { it.terms.size > 1 }.map { " " + it.terms.joinToString(" ") + " " },
                keywordForms.map { it.terms.joinToString(" ") }.toSet())
        }
        val n = docs.size.toDouble()
        for ((term, count) in df) idf[term] = ln(1 + (n - count + 0.5) / (count + 0.5))
        averageIdf = if (idf.isEmpty()) 1.0 else idf.values.average()
        rareIdf = (idf.values.maxOrNull() ?: 0.0) * RARE_SHARE
        vocabularyByFirst = idf.keys.filter { it.length >= 3 }.groupBy { it[0] }
    }

    fun byId(id: String): Playbook? = byId[id]

    /**
     * The playbooks that confidently answer [query], best first, at most [limit]. Empty when nothing clears the bar.
     * [country] is the phone's two-letter country code: playbooks for that country rank first, then worldwide ones;
     * a playbook written only for other countries is returned last and marked, and only if it matches strongly.
     * A country named in the question itself ("report fraud in the UK") takes the place of [country].
     */
    fun search(query: String, country: String = "", limit: Int = 3): List<SearchHit> {
        if (docs.isEmpty() || query.isBlank()) return emptyList()
        val cleaned = clean(inGuideWords(query.take(MAX_QUERY_CHARS)))
        if (cleaned.terms.isEmpty()) return emptyList()
        val phraseText = " " + cleaned.terms.joinToString(" ") + " "

        // Each question word becomes the index term it stands for: itself, or the closest spelling within reach.
        val seen = HashSet<String>()
        val resolved = ArrayList<Triple<String, String?, Double>>()
        cleaned.terms.forEachIndexed { i, term ->
            if (!seen.add(term)) return@forEachIndexed
            resolved += when {
                idf.containsKey(term) -> Triple(term, term, 1.0)
                else -> closest(term, cleaned.rawLengths[i])?.let { Triple(term, it, FUZZY_FACTOR) } ?: Triple(term, null, 0.0)
            }
        }
        val form = questionForm(query)
        // "I got scammed" has no subject word of its own. Said about something that already happened, it still means
        // one thing, so it may match a playbook that lists exactly those words; "is this a scam?" names nothing.
        val general = resolved.none { it.first !in WEAK }
        if (general && form != QuestionForm.HAPPENED) return emptyList()
        val content = if (general) resolved else resolved.filter { it.first !in WEAK }
        val contentTerms = content.mapNotNull { it.second }.toSet()
        val wholeQuestion = cleaned.terms.distinct().joinToString(" ")
        // Does the question sound like a security question at all? If not, only a very specific match is accepted.
        val securityWording = general || resolved.any { (it.second ?: it.first) in CUES } || CONTACT.containsMatchIn(PackText.normalize(query))
        // What the whole question "weighs". Words the knowledge has never seen count as ordinary words would.
        // A number the guides do not know ("10 minutes ago", "$3,000") says how much or how long, not what about.
        val totalWeight = content.sumOf { (original, mapped, _) -> mapped?.let { idf.getValue(it) } ?: if (original.all(Char::isDigit)) 0.0 else averageIdf }
        val where = (countryIn(query) ?: country).trim().uppercase()

        val hits = ArrayList<SearchHit>()
        for (doc in docs) {
            var score = 0.0
            var covered = 0.0
            var subjectHit = false
            var specific = false
            for ((original, mapped, factor) in resolved) {
                val term = mapped ?: continue
                val weight = doc.weights[term] ?: continue
                val termIdf = idf.getValue(term)
                score += termIdf * weight * (K1 + 1) / (weight + K1) * factor
                if (general) covered += termIdf
                else if (original !in WEAK) {
                    covered += termIdf
                    if (term in doc.titleTerms || term in doc.singleKeywords) subjectHit = true
                    if (term in doc.singleKeywords && termIdf >= rareIdf) specific = true
                }
            }
            if (score == 0.0) continue
            var phraseHit = false
            for (phrase in doc.phraseKeywords) if (phrase in phraseText) { phraseHit = true; score += PHRASE_BONUS * (phrase.count { it == ' ' } - 1) }
            val exactTitle = doc.plainTitle && doc.titleTerms == contentTerms
            if (general) { if (wholeQuestion !in doc.wholeKeywords) continue }
            else if (!phraseHit && !subjectHit) continue
            // A word that merely appears in a title ("gold", "bank") is not enough for a question with no security
            // wording in it: "what is the price of gold" is not about gold scams.
            else if (!securityWording && !phraseHit && !specific && !exactTitle) continue
            // A whole keyword phrase found in the question is strong evidence, so fewer of the other words must agree.
            val coverage = min(1.0, covered / totalWeight)
            if (coverage < (if (phraseHit) PHRASE_COVERAGE else MIN_COVERAGE)) continue
            if (exactTitle) score *= EXACT_TITLE_BOOST
            score *= form.weight(doc.playbook.category)

            val regions = doc.playbook.regions.map { it.uppercase() }
            val worldwide = "*" in regions
            val local = where.isNotEmpty() && where in regions
            val otherRegion = !worldwide && !local
            if (otherRegion && coverage < OTHER_REGION_COVERAGE) continue
            val regionFactor = when { local -> LOCAL_BOOST; worldwide -> 1.0; where.isEmpty() -> UNKNOWN_COUNTRY_FACTOR; else -> OTHER_REGION_FACTOR }
            hits += SearchHit(doc.playbook, score * regionFactor, coverage, otherRegion)
        }
        if (hits.isEmpty()) return emptyList()
        hits.sortWith(compareByDescending<SearchHit> { it.score }.thenBy { it.playbook.id })
        val best = hits[0].score
        return hits.takeWhile { it.score >= best * RELATED_FRACTION }.take(limit.coerceAtLeast(1))
    }

    /**
     * Guides worth showing to a language model as reading material, best first, at most [limit]. This is deliberately
     * less strict than [search]: a card on the screen must be right, but a model that is told "these may or may not
     * apply" can put a loosely related guide aside, and without it the model would answer from memory. The confident
     * hits come first. Guides written only for another country are left out.
     */
    fun candidates(query: String, country: String = "", limit: Int = 3): List<Playbook> {
        if (docs.isEmpty() || query.isBlank()) return emptyList()
        val sure = search(query, country, limit)
        val asked = inGuideWords(query.take(MAX_QUERY_CHARS))
        val cleaned = clean(asked)
        val words = cleaned.terms.withIndex().distinctBy { it.value }.filter { it.value !in WEAK }
            .mapNotNull { (i, t) -> if (idf.containsKey(t)) t to 1.0 else closest(t, cleaned.rawLengths[i])?.let { it to FUZZY_FACTOR } }
        val where = (countryIn(query) ?: country).trim().uppercase()
        val form = questionForm(query)
        val total = cleaned.terms.distinct().filter { it !in WEAK && !it.all(Char::isDigit) }.sumOf { idf[it] ?: averageIdf }
        // "Explain how rain forms" shares a word with some guide too. Only a question that sounds like one about safety gets loose hits.
        val security = words.any { it.first in CUES } || cleaned.terms.any { it in RISK } || CONTACT.containsMatchIn(PackText.normalize(asked))
        val phraseText = " " + cleaned.terms.joinToString(" ") + " "
        val loose = if (total <= 0.0 || !security) emptyList() else docs.mapNotNull { doc ->
            val regions = doc.playbook.regions.map { it.uppercase() }
            if ("*" !in regions && where !in regions) return@mapNotNull null
            var score = 0.0
            var covered = 0.0
            var subject = false
            for ((term, factor) in words) {
                val weight = doc.weights[term] ?: continue
                val termIdf = idf.getValue(term)
                score += termIdf * weight * (K1 + 1) / (weight + K1) * factor
                covered += termIdf
                if (term in doc.titleTerms || term in doc.singleKeywords) subject = true
            }
            for (phrase in doc.phraseKeywords) if (phrase in phraseText) { subject = true; score += PHRASE_BONUS * (phrase.count { it == ' ' } - 1) }
            if (score == 0.0 || !(subject || covered / total >= LOOSE_COVERAGE)) return@mapNotNull null
            if (doc.playbook.category == "term") score *= 0.7   // a one-line definition has little to answer from
            doc.playbook to score * form.weight(doc.playbook.category)
        }.sortedWith(compareByDescending<Pair<Playbook, Double>> { it.second }.thenBy { it.first.id })
        val best = loose.firstOrNull()?.second ?: 0.0
        return (sure.filter { !it.otherRegion }.map { it.playbook } + loose.takeWhile { it.second >= best * RELATED_FRACTION }.map { it.first }).distinctBy { it.id }.take(limit.coerceAtLeast(1))
    }

    /**
     * The nearest known word to a mistyped one: same first letter and one edit away (two for long words). Four-letter
     * words only get the benefit of the doubt for two swapped letters ("crad"), because short words have too many
     * neighbors.
     */
    private fun closest(term: String, rawLength: Int): String? {
        if (rawLength < 4 || term.length < 3 || term.any { it.isDigit() }) return null
        val candidates = vocabularyByFirst[term[0]] ?: return null
        val allowed = if (term.length >= LONG_WORD) 2 else 1
        var best: String? = null
        var bestDistance = allowed + 1
        for (candidate in candidates) {
            if (kotlin.math.abs(candidate.length - term.length) > allowed) continue
            if (rawLength < MIN_FUZZY_LENGTH && !swapped(term, candidate)) continue
            val d = editDistance(term, candidate, allowed)
            if (d < bestDistance || (d == bestDistance && best != null && idf.getValue(candidate) < idf.getValue(best))) {
                bestDistance = d
                best = candidate
            }
        }
        return best.takeIf { bestDistance <= allowed }
    }

    private fun swapped(a: String, b: String): Boolean {
        if (a.length != b.length) return false
        val at = a.indices.firstOrNull { a[it] != b[it] } ?: return false
        return at + 1 < a.length && a[at] == b[at + 1] && a[at + 1] == b[at] && a.substring(at + 2) == b.substring(at + 2)
    }

    companion object {
        private const val TITLE_WEIGHT = 3.0
        private const val KEYWORD_WEIGHT = 2.5
        private const val SUMMARY_WEIGHT = 1.0
        private const val SIGNS_WEIGHT = 0.8
        private const val K1 = 1.4
        private const val B = 0.6
        private const val PHRASE_BONUS = 2.0
        private const val FUZZY_FACTOR = 0.8
        private const val MIN_FUZZY_LENGTH = 5
        private const val LONG_WORD = 8
        /** At least this share of the question's meaningful words (weighted by rarity) must be found in the playbook. */
        const val MIN_COVERAGE = 0.6
        /** The lower bar when the question contains one of the playbook's keyword phrases word for word. */
        const val PHRASE_COVERAGE = 0.4
        /** How much of a question a guide must account for to be given to the model when it does not name the guide's subject. */
        private const val LOOSE_COVERAGE = 0.35
        private const val OTHER_REGION_COVERAGE = 0.8
        private const val EXACT_TITLE_BOOST = 1.5
        /** A one-word keyword counts as naming a playbook outright when it is at least this rare (share of the rarest word's weight). */
        private const val RARE_SHARE = 0.7
        private const val LOCAL_BOOST = 1.2
        private const val UNKNOWN_COUNTRY_FACTOR = 0.85
        private const val OTHER_REGION_FACTOR = 0.5
        /** Further results are only "related" if they score at least this share of the best one. */
        private const val RELATED_FRACTION = 0.55
        private const val MAX_QUERY_CHARS = 600

        /** How a question is asked says what kind of answer is wanted: a definition, a set of steps, or help after the fact. */
        internal enum class QuestionForm {
            DEFINITION, STEPS, HAPPENED, OTHER;

            fun weight(category: String): Double = when (this) {
                DEFINITION -> when (category) { "howto", "incident" -> 0.8; else -> 1.2 }
                STEPS -> when (category) { "howto" -> 1.3; "term" -> 0.8; else -> 1.0 }
                HAPPENED -> when (category) { "incident" -> 1.3; "term" -> 0.8; else -> 1.0 }
                OTHER -> 1.0
            }
        }

        private val DEFINITION = Regex("^(what is|what's|whats|what are|what does|what do you mean|define|explain|meaning of|tell me about|describe)\\b")
        private val STEPS = Regex("^(how to|how do i|how do you|how can i|how should i|how would i|steps to|guide to|ways to|best way to|show me how)\\b")
        private val HAPPENED = Regex("\\b(i was|i got|i have been|i've been|i just|i think i|i already|i accidentally|i gave|i sent|i paid|i clicked|i lost|" +
            "my [a-z' ]{2,30} (was|were|got|is|has been|have been)|someone (stole|took|hacked|logged|got into|is using)|what (do|should) i do|what now|help me)\\b")

        internal fun questionForm(query: String): QuestionForm {
            val q = PackText.normalize(query).replace('\u2019', '\'')
            return when {
                DEFINITION.containsMatchIn(q) -> QuestionForm.DEFINITION
                STEPS.containsMatchIn(q) -> QuestionForm.STEPS
                HAPPENED.containsMatchIn(q) -> QuestionForm.HAPPENED
                else -> QuestionForm.OTHER
            }
        }

        /** Country names people use in questions, mapped to the two-letter code playbooks and report links use. */
        private val COUNTRIES = mapOf(
            "usa" to "US", "america" to "US", "american" to "US", "ghana" to "GH", "ghanaian" to "GH", "kenya" to "KE", "kenyan" to "KE",
            "nigeria" to "NG", "nigerian" to "NG", "naija" to "NG", "uk" to "GB", "britain" to "GB", "british" to "GB", "england" to "GB",
            "wales" to "GB", "scotland" to "GB", "southafrica" to "ZA", "canada" to "CA", "canadian" to "CA", "australia" to "AU",
            "australian" to "AU", "aussie" to "AU",
        )
        private val COUNTRY_PHRASES = listOf("united states" to "usa", "united kingdom" to "uk", "great britain" to "uk", "northern ireland" to "uk",
            "south africa" to "southafrica", "south african" to "southafrica", "u.s." to "usa", "u.k." to "uk")

        /** The country a question names, if any. A named country says where, not what, so it is not a search word. */
        fun countryIn(query: String): String? {
            var t = PackText.normalize(query)
            for ((from, to) in COUNTRY_PHRASES) if (from in t) t = replaceWholePhrase(t, from, to)
            var word = StringBuilder()
            for (c in "$t ") {
                if (PackText.wordChar(c)) word.append(c)
                else { COUNTRIES[word.toString()]?.let { return it }; word = StringBuilder() }
            }
            return null
        }

        /** Words that carry no topic. They are dropped from questions and playbooks alike. */
        private val STOP = ("a an the and or but if then so than that this these those there here it its it's i me my mine myself we us our you your yours he " +
            "him his she her they them their what which who whom whose when where why how is am are was were be been being do does did doing done " +
            "have has had having can could will would shall should may might must to of in on at by for with from into onto about as up out off over " +
            "under again once not no nor only just also very too more most some any all both each few other such own same s t d ll re ve m o y " +
            "get got gets getting make makes made making go goes going went gone come comes came coming want wants wanted need needs needed " +
            "please thanks thank hi hello hey okay ok yes yeah tell told say says said saying ask asks asked asking keep keeps kept let lets " +
            "thing things something anything someone somebody anyone anybody everyone people person now today yesterday tomorrow ago still ever never always " +
            "really actually maybe probably like kind sort lot lots much many one two three first old good bad big small use used using uses " +
            "know knows knew think thinks thought see sees saw seen look looks looked looking seem seems way ways time times day days week " +
            "write writes wrote writing read reads reading find finds found finding learn show shows showed " +
            "put puts take takes took taken give gives gave given try tries tried trying work works worked working called call calls calling " +
            "explain define meaning mean means describe understand help helps helped vigil after before back while during until since because " +
            "leave leaves left leaving turn turns turned turning switch whether else every around through between without within").split(' ').toSet()

        /**
         * Words that appear in almost every security question and say nothing about which playbook is meant
         * ("is this a scam", "is it safe"). They still add to the ranking but are not required to be found.
         */
        private val WEAK: Set<String> = ("scam safe safely safety legit legitimate real genuine true trust trusted happen happened happens security secure " +
            "protect protection protected avoid stop prevent risk risky danger dangerous worried worry concern concerned problem issue question " +
            "advice tip tips guide info information").split(' ').flatMap { listOf(it, stem(it)) }.toSet()

        /** Words that make a question one about safety even though they do not say which guide is meant. */
        private val RISK: Set<String> = "scam danger dangerous risk risky spam".split(' ').flatMap { listOf(it, stem(it)) }.toSet()

        /**
         * How people tell what happened to them when it is urgent, and the words the guides use for it. People in trouble
         * do not name the topic ("a guy has naked pictures of me"), so the guide's own words are added to the question.
         * Each pattern has bounded gaps, so a long question costs no more than a short one.
         */
        private val SITUATIONS = listOf(
            Regex("\\b(stole|took|grabbed|snatched|robbed me of) my (cell ?phone|phone|mobile|cell|iphone|samsung|android)\\b") to "phone stolen stolen phone",
            Regex("\\b(naked|nude|intimate|private|explicit|sexual|compromising) (pictures?|photos?|pics?|images?|videos?)\\b") to "nudes intimate photos blackmail",
            Regex("\\b(weird|strange|odd|unknown|new) (file )?extensions?\\b|\\bfiles?\\b.{0,60}\\b(note|message) (asks?|asking|demands?|demanding|wants?)\\b.{0,20}\\b(bitcoin|money|payment|crypto)\\b") to "ransomware files locked ransom note",
            Regex("\\b(posting|sending|sent|posted|posts)\\b.{0,30}\\b(i|me) (didn't|did not|never|haven't) (write|wrote|send|sent|post|posted|make|made|do)\\b") to "account hacked compromised",
            Regex("\\b(sent|paid|gave|transferred|wired|zelled|venmoed)\\b.{0,60}\\b(scammer|fraudster|con artist|scam)s?\\b") to "paid a scammer got scammed get my money back",
            Regex("\\b(same|one|reuse|reusing|repeat) (strong )?passwords?\\b") to "reuse password password reuse",
            Regex("\\b(mom|mum|mother|dad|father|grandma|grandpa|grandmother|grandfather|parents?|grandparents?|aunt|uncle)\\b.{0,30}\\b([6-9]\\d|elderly|old(er)?|aging|getting scam)\\b") to "protect my parents elder senior",
        )

        /** [query] with the guides' words for the situation added, when it describes one of [SITUATIONS]. */
        internal fun inGuideWords(query: String): String {
            val q = PackText.normalize(query).replace('\u2019', '\'')
            val extra = SITUATIONS.filter { it.first.containsMatchIn(q) }.joinToString(" ") { it.second }
            return if (extra.isEmpty()) query else "$query $extra"
        }

        /** Phrases rewritten before words are split, so two-word names stay one idea. */
        private val PHRASES = listOf(
            "mobile money" to "momo", "m-pesa" to "mpesa", "m pesa" to "mpesa", "cash app" to "cashapp", "e-zpass" to "ezpass", "e zpass" to "ezpass",
            "one time password" to "otp", "one-time password" to "otp", "one time code" to "otp", "one-time code" to "otp", "one time pin" to "otp",
            "two factor" to "2fa", "two-factor" to "2fa", "2 factor" to "2fa", "two step" to "2fa", "two-step" to "2fa", "multi factor" to "2fa", "multi-factor" to "2fa",
            "wi-fi" to "wifi", "wi fi" to "wifi", "e-mail" to "email", "ripped off" to "scammed", "rip off" to "scam", "rip-off" to "scam",
            "text message" to "text", "whats app" to "whatsapp", "sim card" to "sim", "pass word" to "password", "log in" to "login", "sign in" to "login",
            "credit card" to "card", "debit card" to "card", "atm card" to "card", "bank card" to "card", "id card" to "id",
            "back up" to "backup", "backed up" to "backup", "backing up" to "backup", "back-up" to "backup",
            "logged into" to "login", "logged in to" to "login", "logged in" to "login", "log into" to "login", "logging into" to "login",
            "signed into" to "login", "signed in" to "login", "got into" to "login", "pop up" to "popup", "pop-up" to "popup",
            "united states" to "usa", "united kingdom" to "uk", "great britain" to "uk", "south africa" to "southafrica", "south african" to "southafrica",
            "hi mom" to "himom", "hi mum" to "himom", "hey mom" to "himom", "hey mum" to "himom", "hello mom" to "himom", "hello mum" to "himom",
            "hi dad" to "himom", "hey dad" to "himom", "hello dad" to "himom", "hi mama" to "himom", "hi grandma" to "himom", "hi grandpa" to "himom",
            "set up" to "setup", "set-up" to "setup", "setting up" to "setup",
            "zero day" to "zeroday", "zero-day" to "zeroday", "0day" to "zeroday", "0-day" to "zeroday", "dark net" to "darkweb", "dark web" to "darkweb", "darknet" to "darkweb",
        )

        /**
         * Everyday and regional words, grouped under the word the playbooks use. Both sides go through the stemmer when
         * the table is built, so an entry can be written the way people spell it.
         */
        private val SYNONYM_GROUPS = listOf(
            "scam" to "fraud fraudster fraudsters fraudulent defraud defrauded scammer scammers con conned conman swindle swindled swindler dupe duped hoax tricked 419",
            "text" to "sms msg message messages dm dms",
            "package" to "parcel parcels shipment courier delivery deliveries deliver delivered",
            "check" to "cheque cheques",
            "mom" to "mum mother mama mummy mommy",
            "dad" to "father papa daddy",
            "phone" to "cell cellphone mobile handset smartphone device",
            "money" to "cash funds dollars cedis naira shillings pounds rand bucks",
            "steal" to "stolen stole theft thief thieves robbed snatched nicked pinched mugged",
            "lose" to "lost missing",
            "pay" to "paid payment payments",
            "send" to "sent",
            "buy" to "bought purchase purchased",
            "win" to "won winner winning",
            "hack" to "hacker hackers compromised compromise breach breached",
            "pin" to "passcode",
            "password" to "passwd pwd passwords",
            "partner" to "spouse husband wife boyfriend girlfriend fiance",
            "child" to "kid kids children teen teens teenager teenagers",
            "elder" to "senior seniors elderly pensioner pensioners",
            "grandparent" to "grandma grandpa grandmother grandfather granny nana",
            "2fa" to "mfa",
            "wifi" to "wireless hotspot",
            "malware" to "virus viruses",
            "stalkerware" to "spyware",
            "sextortion" to "blackmail blackmailed blackmailing extort extorted extortion nude nudes",
            "rental" to "landlord tenant apartment",
            "invest" to "investment investments investor investing",
            "crypto" to "bitcoin btc cryptocurrency cryptocurrencies ethereum usdt",
            "lottery" to "lotto sweepstakes raffle jackpot",
            "job" to "vacancy vacancies employment recruit recruiter recruitment hiring hire",
        )
        private val SYNONYMS: Map<String, String> = HashMap<String, String>().apply {
            for ((target, variants) in SYNONYM_GROUPS) {
                val to = stem(target)
                for (v in variants.split(' ')) { put(stem(v), to); put(v, to) }
            }
        }

        /**
         * The vocabulary of security questions. A question that uses none of it, and does not describe someone
         * contacting the person ([CONTACT]), must name a playbook very specifically to get an answer.
         */
        private val CUES: Set<String> = ("scam fake phishing smishing vishing spoof spoofed hack hijack hijacked malware trojan stalkerware ransomware ransom " +
            "keylogger spy spying tracking tracked monitored tapped suspicious suspect legit legitimate genuine real safe unsafe secure security " +
            "insecure privacy private protect protection password pin otp code 2fa verification verify login encrypt encrypted encryption vpn firewall " +
            "leak leaked exposed steal lose sextortion threat threaten threatened threatening attack attacked impersonate impersonating impersonation " +
            "pretend pretending claiming identity report refund chargeback dispute reverse deepfake clone cloned update patch backup wifi bluetooth " +
            "router sim imei permission antivirus darkweb dox doxxed catfish guaranteed unknown stranger unsolicited unexpected arrest arrested warrant " +
            "blocked locked frozen suspended breach exploit vulnerability botnet rootkit").split(' ')
            .flatMap { w -> val st = stem(w); listOf(w, st, SYNONYMS[st] ?: st, SYNONYMS[w] ?: w) }.toSet()

        /** Someone getting in touch or asking for something: the way most scam questions begin. */
        private val CONTACT = Regex("\\b(someone|somebody|stranger|texted|called me|emailed|messaged|contacted|offered|offering|" +
            "(got|received|getting|receiving|keep getting) (a |an |this |another |these |strange |weird |many )?(text|call|email|message|sms|letter|dm|whatsapp|notification|invoice|link)|" +
            "(sent|send|sending|asked|asks|asking|told|tells|telling|wants?|wanted) (me|us)|" +
            "(wants?|asks?|asked|asking|demands?|demanding|demanded) (for |a |an |the |my |payment|money)|" +
            "(says|said|saying|claims|claimed) (i|he|she|they|it|my|that|there)|is this|is that|is it)\\b")

        /** The cleaned-up terms of a piece of text. Playbooks and questions both go through this, so they always agree. */
        internal fun terms(text: String): List<String> = clean(text).terms

        /**
         * [terms] in order, the length of the word each came from (so a typing mistake can be judged on the word as
         * typed), and how many ordinary words were dropped (so a keyword can be told from a sentence).
         */
        private class Cleaned(val terms: List<String>, val rawLengths: List<Int>, val dropped: Int)

        private fun clean(text: String): Cleaned {
            var t = PackText.normalize(text)
            if (t.isEmpty()) return Cleaned(emptyList(), emptyList(), 0)
            t = t.replace('\u2019', '\'')
            for ((from, to) in PHRASES) if (from in t) t = replaceWholePhrase(t, from, to)
            val out = ArrayList<String>()
            val lengths = ArrayList<Int>()
            var dropped = 0
            val word = StringBuilder()
            fun flush() {
                if (word.isEmpty()) return
                val raw = word.toString()
                word.setLength(0)
                if (raw in STOP || raw in COUNTRIES) { dropped++; return }
                val stemmed = stem(raw)
                val term = SYNONYMS[stemmed] ?: SYNONYMS[raw] ?: stemmed
                if (term.length >= 2 && term !in STOP) { out += term; lengths += raw.length } else dropped++
            }
            for (c in t) {
                if (PackText.unspaced(c)) { flush(); out += c.toString(); lengths += 1 }
                else if (PackText.wordChar(c)) word.append(c)
                else flush()
            }
            flush()
            return Cleaned(out, lengths, dropped)
        }

        private fun replaceWholePhrase(text: String, from: String, to: String): String {
            val sb = StringBuilder(text.length)
            var i = 0
            while (i < text.length) {
                val at = text.indexOf(from, i)
                if (at < 0) { sb.append(text, i, text.length); break }
                val end = at + from.length
                val wholeWord = (at == 0 || !PackText.wordChar(text[at - 1])) && (end == text.length || !PackText.wordChar(text[end]))
                sb.append(text, i, at).append(if (wholeWord) to else from)
                i = end
            }
            return sb.toString()
        }

        /**
         * A deliberately small English stemmer. It only has to be consistent, not correct: plurals, "-ing", "-ed" and a
         * final "e" are removed so the different forms of a word meet. Words with digits and short words are left alone.
         */
        internal fun stem(word: String): String {
            if (word.length <= 3 || word.any { it.isDigit() } || word.any { it.code > 0x24F }) return word
            var w = word
            // British spellings meet the American ones.
            if (w.endsWith("isation")) w = w.dropLast(7) + "ization"
            else if (w.endsWith("ise") && w.length > 5) w = w.dropLast(3) + "ize"
            else if (w.endsWith("ised") && w.length > 6) w = w.dropLast(4) + "ized"
            else if (w.endsWith("ising") && w.length > 7) w = w.dropLast(5) + "izing"
            when {
                w.endsWith("ies") && w.length > 4 -> w = w.dropLast(3) + "y"
                w.endsWith("sses") -> w = w.dropLast(2)
                w.endsWith("es") && w.length > 4 && (w.endsWith("ches") || w.endsWith("shes") || w.endsWith("xes") || w.endsWith("zes")) -> w = w.dropLast(2)
                w.endsWith("s") && !w.endsWith("ss") && !w.endsWith("us") && !w.endsWith("is") && w.length > 3 -> w = w.dropLast(1)
            }
            when {
                w.endsWith("ing") && w.length > 5 -> w = undouble(w.dropLast(3))
                w.endsWith("ed") && w.length > 4 -> w = undouble(w.dropLast(2))
            }
            if (w.endsWith("e") && w.length > 4) w = w.dropLast(1)
            if (w.endsWith("y") && w.length > 4) w = w.dropLast(1) + "i"
            return w
        }

        private fun undouble(w: String): String =
            if (w.length > 3 && w[w.length - 1] == w[w.length - 2] && w.last() !in "aeiouls") w.dropLast(1) else w

        /** Edit distance where swapping two neighboring letters counts as one mistake. Gives up early past [limit]. */
        internal fun editDistance(a: String, b: String, limit: Int): Int {
            if (a == b) return 0
            val rows = a.length + 1
            val cols = b.length + 1
            var twoBack = IntArray(cols)
            var previous = IntArray(cols) { it }
            var current = IntArray(cols)
            for (i in 1 until rows) {
                current[0] = i
                var rowMin = current[0]
                for (j in 1 until cols) {
                    val cost = if (a[i - 1] == b[j - 1]) 0 else 1
                    var v = minOf(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
                    if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1]) v = minOf(v, twoBack[j - 2] + 1)
                    current[j] = v
                    if (v < rowMin) rowMin = v
                }
                if (rowMin > limit) return limit + 1
                val spare = twoBack
                twoBack = previous
                previous = current
                current = spare
            }
            return previous[cols - 1]
        }
    }
}
