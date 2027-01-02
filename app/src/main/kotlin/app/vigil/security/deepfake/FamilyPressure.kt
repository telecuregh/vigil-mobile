package app.vigil.security.deepfake

import app.vigil.security.ml.Household

/**
 * Short, English family-emergency requests, including claims made across several speech segments.
 * Match the request separately from who is claimed and why verification is discouraged.
 * Only fixed descriptions leave the checker. No contact, audio or transcript is logged.
 */
internal object FamilyPressure {
    private val relative = Regex("""\b(mom|mum|mama|mommy|dad|daddy|papa|grandma|grandpa|grandmother|grandfather|granny|nana|auntie|uncle|sis|bro|your (son|daughter|sister|brother|grandson|granddaughter|child|kid|wife|husband|nephew|niece)|it'?s me|this is me)\b""")
    private val emergency = Regex("""\b(accident|crash|hospital|kidnapped|kidnapping|arrested|stranded|ransom|bail|in (jail|custody|prison|trouble|danger)|emergency|held hostage)\b""")
    private val changed = Regex("""\b(new (phone|number)|lost my (phone|mobile)|phone (was |is |got )?(stolen|broken|broke|died)|broke my phone|borrowed (a |this )?phone)\b""")
    private val isolate = Regex("""\b(don'?t|do not|can'?t|cannot) (call( me)?( back)?|tell|contact|hang up|let (them|anyone) know)\b|\b(keep (it|this) (quiet|private|secret|a secret|between us)|stay on the (phone|line)|tell (nobody|no one))\b""")
    private val rush = Regex("""\b(right now|immediately|urgent(ly)?|asap|hurry|straight away)\b""")
    private val payment = Regex("""\b(send|transfer|wire|withdraw|take out|mail|hand over|zelle|venmo|pay|give|lend|bring|need|buy|get me|pick up)(?: [a-z']+){0,5} (money|cash|bail|funds|gift cards?|bitcoin|crypto|dollars?|euros?|pounds?|rupees?|the bill|ransom|(?:\d+|hundred|thousand) (?:dollars?|euros?|pounds?|rupees?|usd|cash))\b""")
    // A quantity alone is ambiguous. Preserve currency marks or require a money-specific verb.
    private val transfer = Regex("""\b(transfer|wire|withdraw|zelle|venmo|pay)(?: [a-z']+){0,4} (\d+|hundred|thousand)\b""")
    private val currency = Regex("""[$£€₹] *(?=\d)""")
    private val household = Regex("""\b(wi fi|wifi|garage|door|gate|postal|zip|pickup|building|apartment|entry|discount|coupon|access to the house)\b""")
    // In the US DOJ's New Jersey grandparent case a separate caller took over the payment.
    // Require both an obedience instruction and banking context, not a mere referral to a bank.
    private val obedience = Regex("""\b(do (exactly |just )?(whatever|everything|anything|what) (he|she|they|the lawyer|the attorney|the officer) (tells?|asks?|says?)( you)?|follow (all )?(his|her|their|the lawyer'?s|the attorney'?s|the officer'?s) instructions (exactly|to the letter))\b""")
    private val banking = Regex("""\b((at|to|inside|from) (your|the|a) bank|cash withdrawal|wire transfer|withdraw (cash|the money))\b""")
    private val secret = Regex("""\b(read|send|give|share|tell|forward|repeat)(?: [a-z']+){0,5} (code|passcode|otp|pin|password|verification number|six digits)\b""")
    private val negative = Regex("""\b(don'?t|never|do not|shouldn'?t|mustn'?t|won'?t|no need to|not to|can'?t|do not have to|i will|we will|i can|i'll|we'll|i am going to)(?: (?:ever|just|please|also|try to|need to|have to))? $""")
    private val punctuation = Regex("""[^a-z0-9']+""")
    private val warning = Regex("""\b(scam(mers?|s)?|fraud(sters?)?|impersonat(ors?|ing)|beware|be careful|watch out|for example|if (someone|anyone) (asks|calls)|don'?t fall for)\b""")
    const val MONEY = "A family or emergency story comes with a payment request"
    const val CODE = "Someone claiming familiarity is asking for a private code"
    const val HANDOFF = "A familiar caller is directing you to follow someone else’s banking instructions"
    const val LIMIT = 64

    fun reason(text: String): String? {
        val line = text.takeLast(1400).lowercase().replace('’', '\'').replace(currency, " cash ").replace(punctuation, " ")
            .trim().split(' ').takeLast(LIMIT).joinToString(" ")
        if (!relative.containsMatchIn(line)) return null
        val crisis = emergency.containsMatchIn(line)
        val switched = changed.containsMatchIn(line)
        val isolated = isolate.containsMatchIn(line)
        if (warning.containsMatchIn(line) && !isolated) return null
        fun demanded(re: Regex) = re.findAll(line).any {
            val suffix = line.drop(it.range.last + 1).trimStart()
            val context = if (suffix.startsWith("for ")) it.value + " " + suffix.split(' ').take(4).joinToString(" ") else it.value
            (re !== secret || !household.containsMatchIn(context)) && !negative.containsMatchIn(line.substring(0, it.range.first).takeLast(60))
        }
        if (banking.containsMatchIn(line) && demanded(obedience)) return HANDOFF
        if (!crisis && !switched && !isolated && !rush.containsMatchIn(line)) return null
        return when {
            demanded(secret) -> CODE
            // Keeping a party secret and splitting its cost is ordinary family behaviour.
            // An emergency, changed number, coerced payment or private code takes priority.
            !crisis && !switched && Household.celebration(line) -> null
            (crisis || switched || isolated) && (demanded(payment) || demanded(transfer)) -> MONEY
            else -> null
        }
    }
}
