package app.vigil.security.ml

import android.content.Context
import app.vigil.security.email.MailIntent
import app.vigil.security.core.Severity
import java.util.Locale

/** A manipulation pattern we can explain to the user. Keyword lists are multilingual. */
data class Pattern(val id: String, val label: String, val weight: Float, val keywords: List<String>)

data class TextVerdict(
    val score: Float,              // model probability 0..1
    val severity: Severity,
    val patterns: List<Pattern>,   // matched manipulation patterns
    val urls: List<UrlVerdict>,    // every URL found, analysed
    val summary: String,
    val confidence: Float = 1.0f,  // NEW: 0..1, how confident we are in this verdict
    val verdictStage: String = "", // NEW: which pipeline stage drove the verdict
    /** Concrete proof found while investigating (risky link, asks for a code, gift-card payment, call-back scam...).
     *  Words alone ("urgent", "payment", a brand name) are never proof. Nothing is HIGH without at least one. */
    val evidence: List<String> = emptyList(),
    /** Machine-readable kind of each proof (same order as [evidence]): "gov", "callback", "brandlink", "code"... */
    val proofIds: List<String> = emptyList(),
    /** True when the proof is something a real company never does, so even mail from its own domain is flagged. */
    val overridesSender: Boolean = false,
    /** The same proofs with their strength, for showing them ([app.vigil.security.proof.Proofs]). */
    val proofs: List<Proof> = emptyList(),
    /** The reading model is all but sure that this is a scam and no check could prove it. Not a warning, and never "looks normal". */
    val lookTwice: Boolean = false,
    /** The text was so long that part of it was not read. */
    val unread: Boolean = false,
    val intent: IntentCue = IntentCue.UNCLEAR,
) {
    val isScam get() = severity >= Severity.MEDIUM
}

// -------------------------------------------------------------------------------------
// Enterprise multi-stage verdict pipeline
//
// Stage 1: SENDER REPUTATION  -- Is this from a known legitimate domain?
// Stage 2: STRUCTURAL ANALYSIS -- SPF/DKIM/DMARC, reply-to mismatch, bounce path
// Stage 3: CONTENT ANALYSIS    -- Scam pattern matching, weighted by sender tier
// Stage 4: LINK ANALYSIS       -- URL scoring, reputation-aware
// Stage 5: VERDICT FUSION      -- Combine all stages, require cross-stage evidence
//
// Design principle: a SINGLE stage match should NEVER trigger HIGH by itself for
// TRUSTED or KNOWN senders. Multiple independent signals from different stages are
// needed to escalate.
// -------------------------------------------------------------------------------------

object ScamAnalyzer {
    /** The [Proof] id of what [MessageModel] read. */
    const val WORDING = "wording"

    /**
     * Whole-word keyword match. Plain substring matching caused most false alarms
     * ("pin" in "shipping", "irs" in "first", "pix" in "pixel", "wire" in "wireless").
     * Latin keywords must start on a word boundary; short ones (5 chars or fewer) must also end on one.
     * Other scripts (CJK, Arabic, Devanagari...) have no spaces between words, so they still match anywhere.
     */
    private val kwCache = java.util.concurrent.ConcurrentHashMap<String, Regex>()
    private val ANYWHERE = Regex("")
    internal fun kwHit(low: String, kw: String): Boolean {
        val rx = kwCache.getOrPut(kw) {
            if (kw.any { it.code > 0x24F }) ANYWHERE else {
                val k = kw.trim()
                val right = if (k.length <= 5 || kw.endsWith(" ")) "(?![\\p{L}\\p{N}])" else ""
                Regex("(?<![\\p{L}\\p{N}])" + Regex.escape(k) + right)
            }
        }
        return if (rx === ANYWHERE) kw in low else rx.containsMatchIn(low)
    }

    val PATTERNS = listOf(
        Pattern("urgency", "Urgency / time pressure", 0.08f, listOf("urgent", "immediately", "right now", "within 24", "within 12", "today only", "expires", "last chance", "final notice", "act now", "asap", "hurry", "before it's too late", "limited time",
            "urgente", "inmediatamente", "ahora mismo", "último aviso", "d'urgence", "immédiatement", "dernier avis", "dringend", "sofort", "letzte mahnung", "urgência", "imediatamente", "último aviso", "तुरंत", "अभी", "jaldi", "turant", "立即", "马上", "紧急", "至急", "今すぐ", "긴급", "즉시", "срочно", "немедленно", "فوراً", "عاجل", "acil", "hemen", "segera", "sekarang", "agad", "ngay", "haraka", "sasa")),
        Pattern("fear", "Fear / threat", 0.10f, listOf("suspended", "locked", "blocked", "frozen", "arrest", "warrant", "lawsuit", "legal action", "prosecut", "deport", "disconnect", "terminated", "compromised", "unauthorized", "unusual activity", "suspicious activity", "hacked", "leak", "penalty", "fine ",
            "suspendid", "bloquead", "congelad", "arresto", "demanda", "suspendu", "bloqué", "gesperrt", "verhaftung", "bloqueado", "suspenso", "निलंबित", "ब्लॉक", "block ho", "冻结", "封锁", "逮捕", "凍結", "逮捕", "정지", "차단", "заблокирован", "арест", "موقوف", "اعتقال", "askıya", "bloke", "diblokir", "ditangkap", "na-block", "bị khóa", "imesimamishwa")),
        Pattern("authority", "Impersonating authority", 0.08f, listOf("fraud department", "security department", "security team", "tax office", "irs", "hmrc", "police", "interpol", "fbi", "customs", "immigration", "government", "ministry", "court", "officer", "social security", "medicare", "technical department", "microsoft support", "apple support", "amazon security",
            "hacienda", "policía", "aduana", "gendarmerie", "impôts", "douane", "finanzamt", "polizei", "zoll", "receita", "polícia", "पुलिस", "आयकर", "警察", "税务", "海关", "警察", "税務署", "경찰", "국세청", "полиция", "налоговая", "الشرطة", "الضرائب", "polis", "vergi", "polisi", "pajak", "pulis", "công an", "polisi", "ushuru")),
        Pattern("payment", "Unusual payment method", 0.14f, listOf("gift card", "giftcard", "itunes card", "google play card", "steam card", "bitcoin", "btc", "usdt", "crypto", "western union", "moneygram", "wire transfer", "prepaid", "voucher", "safe account", "processing fee", "release fee", "clearance fee", "insurance fee", "activation fee",
            "tarjeta regalo", "carte cadeau", "geschenkkarte", "cartão presente", "गिफ्ट कार्ड", "礼品卡", "ギフトカード", "기프트카드", "подарочн", "بطاقة هدايا", "hediye kartı", "kartu hadiah", "thẻ quà")),
        Pattern("credential", "Asks for codes, passwords or card details", 0.18f, listOf("otp", "one-time", "one time pass", "verification code", "security code", "the code we sent", "read me the code", "share the code", "send me the code", "pin", "password", "cvv", "card number", "full card", "seed phrase", "recovery phrase", "private key", "login details", "bank login", "account number and", "sort code", "routing number", "social security number", "ssn", "date of birth",
            "código", "contraseña", "clave", "mot de passe", "passwort", "senha", "पासवर्ड", "密码", "验证码", "パスワード", "認証コード", "비밀번호", "인증번호", "пароль", "код подтверждения", "كلمة المرور", "رمز", "şifre", "kata sandi", "kode otp", "mật khẩu", "nenosiri")),
        Pattern("secrecy", "Secrecy / isolation", 0.16f, listOf("don't tell", "do not tell", "dont tell", "keep this between", "don't call", "do not hang up", "don't hang up", "stay on the line", "can't talk", "mic is broken", "don't tell anyone", "confidential", "tell no one", "the staff may be involved", "don't contact the bank",
            "no le digas", "no llames", "ne dis", "ne raccrochez", "sag niemandem", "nicht auflegen", "não conte", "não ligue", "किसी को मत बताना", "别告诉", "先别打", "誰にも言わ", "말하지 마", "никому не говори", "не звони", "لا تخبر", "kimseye söyleme", "jangan bilang", "huwag sabihin", "đừng nói", "usimwambie")),
        Pattern("reward", "Too-good-to-be-true reward", 0.09f, listOf("you won", "you have won", "winner", "congratulations", "prize", "lottery", "giveaway", "jackpot", "free gift", "claim your", "selected", "lucky", "guaranteed return", "30% monthly", "double your", "airdrop", "free tokens", "pre-approved",
            "ganado", "premio", "felicidades", "gagné", "félicitations", "gewonnen", "glückwunsch", "ganhou", "parabéns", "prêmio", "जीता", "बधाई", "中奖", "恭喜", "当選", "おめでとう", "당첨", "축하", "выиграли", "поздравляем", "ربحت", "مبروك", "kazandınız", "tebrikler", "menang", "selamat", "nanalo", "trúng thưởng", "umeshinda", "hongera")),
        Pattern("family", "Family-emergency / new-number script", 0.20f, listOf("new number", "lost my phone", "phone broke", "broke my phone", "this is my new", "texting from a friend", "save this number", "it's me", "its me", "mom i", "dad i", "grandma", "in trouble", "accident", "bail",
            "nuevo número", "perdí mi", "nouveau numéro", "cassé mon", "neue nummer", "handy ist kaputt", "novo número", "perdi meu", "नया नंबर", "新号码", "手机丢了", "新しい番号", "새 번호", "новый номер", "потерял телефон", "رقمي الجديد", "yeni numaram", "nomor baru", "bagong number", "số mới", "namba yangu mpya")),
        Pattern("remote", "Remote-access / software install request", 0.22f, listOf("anydesk", "teamviewer", "quick support", "quicksupport", "remote access", "install this app", "download this app", "screen share", "share your screen", "type this address", "open your browser", ".apk")),
        Pattern("delivery", "Parcel / fee lure", 0.06f, listOf("package", "parcel", "customs fee", "redelivery", "shipping fee", "delivery fee", "could not be delivered", "unpaid", "on hold", "held at",
            "paquete", "aduana", "colis", "frais", "paket", "zollgebühr", "pacote", "taxa", "encomenda", "पैकेज", "शुल्क", "包裹", "手续费", "荷物", "再配達", "택배", "배송비", "посылк", "таможн", "طرد", "جمارك", "kargo", "gümrük", "biaya", "kifurushi")),
        Pattern("verify", "Verify / update account lure", 0.07f, listOf("verify your", "verify now", "confirm your identity", "update your details", "update your billing", "re-activate", "reactivate", "kyc", "validate your", "re-register", "restricted",
            "verifique", "verifica", "confirme", "actualice", "vérifiez", "confirmez", "mettez à jour", "bestätigen", "aktualisieren", "verifizieren", "atualize", "सत्यापित", "अपडेट", "验证", "更新", "本人確認", "確認", "인증", "확인", "подтвердите", "обновите", "تحقق", "تأكيد", "doğrulayın", "güncelleyin", "verifikasi", "i-verify", "xác minh", "thibitisha")),
        Pattern("bec", "Bank-details change / invoice redirection (BEC)", 0.18f, listOf("new account", "new bank", "updated bank", "update our bank", "new iban", "changed our bank", "changed bank", "remittance details", "beneficiary bank", "payment details have changed", "temporary account", "under audit", "vendor bank", "wire", "keep this confidential", "text only", "can't take calls", "w-2", "w2s", "payroll", "direct deposit",
            "nueva cuenta", "cambio de cuenta", "nouveau compte", "nouvelles coordonnées", "neue bankverbindung", "nova conta", "नया खाता", "新账户", "новый счет")),
        Pattern("gold", "Gold / commodity / inheritance lure", 0.12f, listOf("gold dust", "gold bars", "kg of gold", "kilos of gold", "refinery", "assay", "lbma", "diamonds", "consignment", "diplomat", "demurrage", "late client", "next of kin", "unclaimed", "barrister", "foreign partner", "atm card loaded", "compensation fund", "oro en polvo", "poudre d'or", "dhahabu", "سبائك")),
        Pattern("trading", "Fake trading / investment platform", 0.15f, listOf("trading platform", "trading bot", "forex", "mt4", "mt5", "signals", "win rate", "withdraw", "withdrawal", "vip level", "upgrade to vip", "liquidated", "margin call", "profit is", "guaranteed", "passive income", "weekly returns", "monthly returns", "fixed match", "sure win", "pump", "50x", "100x", "recovery service", "task", "commission", "top-up", "mentor", "copy trade", "usdt", "mining pool",
            "plataforma de trading", "ganancias", "retirar", "plateforme de trading", "retirer vos gains", "lucros", "sacar", "提现", "收益", "niveshak", "withdrawal रुका", "faida", "kutoa pesa", "kikita")),
        Pattern("mobilemoney", "Mobile-money reversal / PIN request", 0.14f, listOf("upi pin", "mpin", "sent by mistake", "sent to you by mistake", "by mistake", "kimakosa", "por error", "por engano", "par erreur", "reverse the", "reverse it", "send it back", "send back the", "rudisha", "your pin", "read me the pin", "share your pin")),
        Pattern("sextortion", "Extortion / blackmail", 0.25f, listOf("webcam", "recorded you", "your contacts", "i have your", "i know your password", "leak", "expose", "video of you", "pay in bitcoin", "48 hours")),
    )

    /** Patterns that are ONLY suspicious when combined with other signals.
     *  When from a TRUSTED sender, these are normal business language. */
    private val GENERIC_PATTERNS = setOf("urgency", "verify", "delivery", "fear")

    /** Patterns that represent a concrete scam action request. */
    private val ACTION_PATTERNS = setOf("credential", "payment", "remote", "secrecy", "mobilemoney", "sextortion")

    /** Patterns that are inherently suspicious regardless of sender reputation. */
    private val HIGH_CONFIDENCE_PATTERNS = setOf("sextortion", "remote", "gold", "family")

    // -------------------------------------------------------------------------------------
    // MULTI-STAGE PIPELINE
    // -------------------------------------------------------------------------------------

    /**
     * Analyze text through the enterprise multi-stage pipeline.
     *
     * @param ctx Android context
     * @param text The message/email body text
     * @param senderDomain Optional: the sender's registered domain (from email From: header).
     *                     Enables Stage 1 (sender reputation) for much better accuracy.
     * @param structuralFlags Optional: pre-computed structural findings from EmailScanner
     *                        (SPF fail, DKIM fail, reply-to mismatch, etc.)
     * @param wordingAt how sure [MessageModel] must be to call it a scam: lower for a sender nobody confirmed; above 1 it is not asked
     * @param stranger sent from a full phone number that is not in the contacts: answering it is enough to be drawn in
     * @param around something else suspicious happened on this phone in the last hours (a scam call, another alert)
     * @param contact a saved contact wrote it, as far as Android can tell. It only quiets bare everyday requests ([Household])
     * @param asRead Optional: the text laid out the way [MessageModel] learned it (an email with its subject line)
     */
    fun analyze(
        ctx: Context?,
        rawText: String,
        senderDomain: String? = null,
        structuralFlags: List<String> = emptyList(),
        forDocument: Boolean = false,
        tierFloor: UrlFeaturizer.ReputationTier? = null,
        asRead: String? = null,
        wordingAt: Float = MessageModel.SCAM,
        stranger: Boolean = false,
        around: Boolean = false,
        senderName: String = "",
        contact: Boolean = false,
        currentMessage: String? = null,
        confirmedPlainMail: Boolean = false,
    ): TextVerdict {
        // Bound the work: scam messages are short; this keeps regex scans linear even for pasted books.
        val text = if (rawText.length > MAX_TEXT_CHARS) rawText.substring(0, MAX_TEXT_CHARS) else rawText
        // If the text model asset is missing/corrupt we fall back to the pattern engine alone (neutral prior) instead of crashing.
        val model = runCatching { Models.text(ctx) }.onFailure { app.vigil.security.core.CrashReporter.recordCaught("ScamAnalyzer.model", it) }.getOrNull()
        Models.spanish(ctx)   // read once, for the Spanish checks below
        // The language model where it can read the text; the older word-counting model for other languages.
        val reading = if (forDocument || wordingAt > 1f) null else MessageModel.read(ctx, asRead ?: text)
        val message = currentMessage ?: asRead ?: rawText
        val sms = asRead == null && senderDomain == null
        val intent = if (forDocument) null else MessageIntentModel.read(ctx, message, sms)
        val cue = intent?.cue ?: IntentCue.UNCLEAR
        val read = reading?.score
        val unread = rawText.length > MAX_TEXT_CHARS || reading?.whole == false
        val base = if (read != null) read.coerceIn(0.02f, 0.98f) else if (model != null) model.scoreSparse(TextFeaturizer.features(text)) else 0.2f
        val low = text.lowercase(Locale.ROOT)
        // The same words however they are typed: look-alike letters, "I.R.S", "u owe", "fom", one-letter typos (see Canon).
        val canon = Canon.of(text)
        val matched = PATTERNS.filter { p -> p.keywords.any { kwHit(low, it) || kwHit(canon, it) } }

        // =====================================================================
        // STAGE 1: SENDER REPUTATION
        // =====================================================================
        val senderTier = (if (senderDomain != null && senderDomain.isNotBlank()) {
            UrlFeaturizer.reputationTier(senderDomain)
        } else {
            UrlFeaturizer.ReputationTier.UNKNOWN
        }).let { t -> if (tierFloor != null && t == UrlFeaturizer.ReputationTier.UNKNOWN) tierFloor else t }

        // =====================================================================
        // STAGE 2: STRUCTURAL ANALYSIS (passed in from EmailScanner)
        // =====================================================================
        val hasStructuralIssues = structuralFlags.isNotEmpty()
        val structuralWeight = structuralFlags.size.coerceAtMost(5) * 0.15f

        // =====================================================================
        // STAGE 3: CONTENT ANALYSIS (pattern matching, tier-adjusted)
        // =====================================================================

        // Classify matched patterns
        val genericMatches = matched.filter { it.id in GENERIC_PATTERNS }
        val actionMatches = matched.filter { it.id in ACTION_PATTERNS }
        val highConfMatches = matched.filter { it.id in HIGH_CONFIDENCE_PATTERNS }
        val otherMatches = matched.filter { it.id !in GENERIC_PATTERNS && it.id !in ACTION_PATTERNS && it.id !in HIGH_CONFIDENCE_PATTERNS }

        // =====================================================================
        // STAGE 4: LINK ANALYSIS
        // =====================================================================
        val urls = extractUrls(text).distinct().take(MAX_URLS).map { UrlAnalyzer.analyze(ctx, it) }
        val riskyUrls = urls.filter { !it.safe }
        val allUrlsTrusted = urls.all { it.reputationTier == "TRUSTED" || it.reputationTier == "KNOWN" || it.safe }

        // =====================================================================
        // STAGE 5: VERDICT FUSION
        // =====================================================================
        var z = logit(base)
        var verdictStage = "model"

        // --- Tier-aware pattern weighting ---
        when (senderTier) {
            UrlFeaturizer.ReputationTier.TRUSTED -> {
                // TRUSTED sender: generic patterns contribute NOTHING.
                // Action patterns contribute at 30% weight (could be a compromised account).
                // High-confidence patterns still contribute but at 50%.
                for (p in actionMatches) z += p.weight * 3f   // 30% of normal (10f * 0.3)
                for (p in highConfMatches) z += p.weight * 5f // 50% of normal
                // Generic + other: zero contribution for trusted senders
                verdictStage = "trusted-sender"
            }
            UrlFeaturizer.ReputationTier.KNOWN -> {
                // KNOWN sender: generic patterns at 25%, action at 60%, high-confidence at 80%
                for (p in genericMatches) z += p.weight * 2.5f
                for (p in actionMatches) z += p.weight * 6f
                for (p in highConfMatches) z += p.weight * 8f
                for (p in otherMatches) z += p.weight * 5f
                verdictStage = "known-sender"
            }
            UrlFeaturizer.ReputationTier.UNKNOWN -> {
                // UNKNOWN sender: full weight
                for (p in matched) z += p.weight * 10f
                verdictStage = "unknown-sender"
            }
        }

        // URL contribution (tier-aware)
        if (riskyUrls.isNotEmpty()) {
            val worstUrl = riskyUrls.maxByOrNull { it.score }!!
            if (worstUrl.score > 0.5f) {
                // Only boost score if URL is from UNKNOWN domain
                if (worstUrl.reputationTier == "UNKNOWN") {
                    z += (worstUrl.score - 0.5f) * 6f
                    verdictStage = "risky-url"
                }
            }
        }

        // Cross-stage amplification: multiple stages flagging = higher confidence
        val stagesTriggered = listOfNotNull(
            if (hasStructuralIssues) "structural" else null,
            if (actionMatches.isNotEmpty() || highConfMatches.isNotEmpty()) "content" else null,
            if (riskyUrls.any { it.reputationTier == "UNKNOWN" }) "url" else null,
            if (senderTier == UrlFeaturizer.ReputationTier.UNKNOWN) "sender" else null,
        )
        if (stagesTriggered.size >= 3) {
            z += 1.5f  // Multiple independent signals = strong evidence
            verdictStage = "multi-stage"
        } else if (stagesTriggered.size >= 2 && senderTier == UrlFeaturizer.ReputationTier.UNKNOWN) {
            z += 0.8f
        }

        // Structural evidence boost
        if (hasStructuralIssues) z += structuralWeight * 8f

        // --- FALSE-POSITIVE SUPPRESSION ---

        // 1. Legitimate OTP messages: "Your code is 123456. Do not share this code."
        if (LEGIT_OTP.containsMatchIn(low) && TextFeaturizer.OTP.containsMatchIn(text) && urls.isEmpty() && !ASKS_FOR_CODE.containsMatchIn(low)) {
            z -= 4.0f
            verdictStage = "legit-otp"
        }

        // 2. Standard notification language from known platforms
        if (LEGIT_NOTIFICATION.containsMatchIn(low) && senderTier != UrlFeaturizer.ReputationTier.UNKNOWN) {
            z -= 4.0f
            verdictStage = "legit-notification"
        } else if (LEGIT_NOTIFICATION.containsMatchIn(low)) {
            z -= 2.5f // Even without sender info, these patterns are very common in legit notifications
        }

        // 3. Short text with only generic pattern matches: almost always false positive
        //    "Verify your email" or "Your order has been shipped" = normal
        if (text.length < 100 && matched.size <= 1 && actionMatches.isEmpty() && highConfMatches.isEmpty()) {
            z -= 2.5f
        }

        // 4. No URLs, no action-requesting patterns, limited matches: not a scam
        if (urls.isEmpty() && actionMatches.isEmpty() && highConfMatches.isEmpty() && matched.size <= 2) {
            z -= 2.0f
        }

        // 5. Only generic patterns matched, all URLs trusted: not suspicious
        if (matched.isNotEmpty() && actionMatches.isEmpty() && highConfMatches.isEmpty() && otherMatches.isEmpty() && allUrlsTrusted) {
            z -= 2.0f
        }

        // 6. TRUSTED sender + no structural issues + no high-confidence patterns:
        //    aggressively suppress. This is the core FP fix.
        if (senderTier == UrlFeaturizer.ReputationTier.TRUSTED && !hasStructuralIssues && highConfMatches.isEmpty()) {
            z = minOf(z, -1.5f)  // Force to LOW or below
            verdictStage = "trusted-sender-clean"
        }

        // 7. KNOWN sender + no structural issues + only generic patterns:
        if (senderTier == UrlFeaturizer.ReputationTier.KNOWN && !hasStructuralIssues && actionMatches.isEmpty() && highConfMatches.isEmpty()) {
            z = minOf(z, -0.5f)
            verdictStage = "known-sender-clean"
        }

        val rawScore = LinearModel.sigmoid(z)

        // --- CONFIDENCE CALCULATION ---
        // Confidence tells the caller how sure we are, independent of severity.
        val confidence0 = computeConfidence(
            senderTier = senderTier,
            matchedPatterns = matched,
            actionMatches = actionMatches,
            highConfMatches = highConfMatches,
            genericMatches = genericMatches,
            riskyUrls = riskyUrls,
            hasStructuralIssues = hasStructuralIssues,
            stagesTriggered = stagesTriggered.size,
            score = rawScore,
        )

        // --- INVESTIGATE BEFORE ALERTING ---
        // A message is only called a scam when Vigil found proof in it: a dangerous link, a request for a code or card
        // details, payment by gift card or crypto, a remote-access install, a "sent by mistake, send it back" demand,
        // blackmail, a new-number story asking for money, changed bank details, or a call-back number about a charge.
        // Real receipts, bank alerts, deliveries and family chats use the same words as scams ("payment", "urgent",
        // "verify", "accident", "it's me"), so wording alone never makes a message Suspicious: it stays "looks normal".
        // Who sent it never exempts the content: a real company's mail system can carry a scammer's text (a PayPal invoice note),
        // and a contact's number can be spoofed. Proof that no real sender produces overrides the sender's good name.
        val reach = hasStructuralIssues || reaches(text, urls)
        // In a long text the reading is about one stretch of it, and so are the checks that need the reading and a request together.
        val said = reading?.passage?.takeIf { text.length > PASSAGE_AT && asRead == null } ?: text
        val saidUrls = if (said === text) urls else urls.filter { it.url in said }
        var eased = false
        val candidates = investigateAll(text, canon, urls,
            ReasonContext(senderDomain, senderTier != UrlFeaturizer.ReputationTier.UNKNOWN, forDocument)).let { rules ->
            // "If somebody says he sent money by mistake, don't send it back": a request that stands only in advice is none.
            val asked = if (rules.isEmpty() || forDocument) text else Genuine.asked(text)
            if (asked == text) rules else {
                val left = investigateAll(asked, Canon.of(asked), urls, ReasonContext(senderDomain, senderTier != UrlFeaturizer.ReputationTier.UNKNOWN, forDocument)).map { it.id }.toSet()
                rules.filter { it.id in left || it.id in LINK_PROOF }
            }
        }.let { rules ->
            // "This is my new number, save it" is what friends send too; the rules say it proves nothing, and the tone adds nothing.
            if (rules.isNotEmpty() && rules.all { it.id == "newnumber" }) rules else rules +
                listOfNotNull((if (resetNotice(text, urls, senderDomain) || (asRead == null && QuietRequest.everyday(text, reach))) null else wordingProof(read, wordingAt, text, urls, asRead != null)) ?: if (stranger && read != null && read >= 0.965f && urls.isEmpty())
                    Proof(WORDING, "Sounds like a scam, and it comes from a number you have not saved", false) else null)
        }.let { found ->
            // An email has its own way of adding weak signs up (EmailScanner), with the sender checks a text does not have.
            if (asRead != null || forDocument || senderDomain != null || wordingAt > 0.94f || found.any { it.strong }) found
            else found + listOfNotNull(Together.proof(said, read, saidUrls, found, stranger, around))
        }.let { found ->
            // It reads like a scam and asks for what no genuine sender of its kind asks for: two separate signs (see [Genuine]).
            if (asRead != null || forDocument || senderDomain != null || found.any { it.strong && it.id != WORDING }) found else found + listOfNotNull(Genuine.proof(said, read, saidUrls))
        }.let { found -> if (text.length > PASSAGE) onePassage(text, found, urls, ReasonContext(senderDomain, senderTier != UrlFeaturizer.ReputationTier.UNKNOWN, forDocument)) else found }
        .let { found -> if (forDocument) found else backed(found, Signs.read(text, urls, senderName, senderDomain.orEmpty(), asRead != null), structuralFlags.isNotEmpty(), asRead == null && read != null && read >= VERY_CLOSE, text.length > 900) }
            .let { found -> if (forDocument || asRead != null) found else toneOnly(found, text, urls, read ?: 0f) }
            .let { found ->
                val contextual = if (forDocument) null else MessageContext.evidence(text)
                if (contextual == null || found.any { it.id == contextual.id && (it.strong || !contextual.strong) }) found else found.filterNot { it.id == contextual.id } + contextual
            }
            .let { found ->
                if (forDocument) found else {
                    val linked = LinkedRequest.evidence(text).filterNot { new ->
                        (new.id == "billlink" && urls.none { !it.safe || it.reputationTier == "UNKNOWN" }) ||
                            (!new.strong && found.any { it.id == new.id && it.strong })
                    }
                    if (linked.isEmpty()) found else linked + found.filterNot { old -> linked.any { it.id == old.id } }
                }
            }
            .let { found ->
                if (forDocument) found else {
                    // What a polite message asks for. A finding of the same kind that is already there and as strong stays.
                    val quiet = QuietRequest.evidence(text).filter { q -> found.none { it.id == q.id && (it.strong || !q.strong) } }
                    if (quiet.isEmpty()) found else found.filterNot { old -> quiet.any { it.id == old.id } } + quiet
                }
            }
            .let { found -> if (forDocument || asRead != null || senderDomain != null || read == null || wordingAt > MessageModel.SCAM) found else asked(found, read, text, urls, reach) }
            .let { found ->
                // Teaching about a trick is not doing it, and a surprise party is a secret too.
                if (QuietRequest.lesson(text, reach)) emptyList()
                else if (QuietRequest.surprise(text, reach)) found.filterNot { it.id == "secret" } else found
            }
            .let { found -> if (forDocument || read == null || unread || hasStructuralIssues) found else calmed(found, read) }
            .let { found ->
                if (forDocument || asRead != null || senderDomain != null) found
                else Household.ease(found, text, contact, stranger, reach).also { eased = it.size < found.size }
            }
            .let { found -> if (reading?.passage == null || forDocument) found else drawn(found, read ?: 0f) }
            .let { found ->
                if (asRead != null || forDocument || senderDomain != null || hasStructuralIssues || around || unread) found
                else separateSiteEvidence(found, urls, text)
            }
            .let { found ->
                val claim = if (around) null else PrizeRequests.proof(message)
                if (claim == null) found else {
                    // The same fee or code can also match an older, less specific rule.
                    val overlap = if (claim.id == "prizecharge") setOf("prizefee", "advancefee", "never-fee", "fee")
                        else setOf("never-gift")
                    // Keep the established reason used by mixed invoice and payment reviews.
                    val primary = if (claim.id == "prizecharge")
                        found.firstOrNull { it.id == "advancefee" && it.strong } ?: claim
                    else claim
                    listOf(primary) + found.filterNot { it.id in overlap }
                }
            }
            .let { found ->
                // A request bound to the current paragraph is not evidence of sender identity.
                // Never count it as a second strong finding for the same disclosure.
                val directed = if (forDocument || around || found.any { it.strong && it.id != WORDING }) null
                    else DirectedRequest.evidence(message, urls)
                if (directed == null || directed.id == DirectedRequest.SECRET &&
                    asRead == null && senderDomain == null && !stranger && !reach && !hasStructuralIssues &&
                    Household.bareStreamingPassword(text)) found else found + directed
            }
        // This exception is only for tone. Keep every independent check, including sender and link evidence.
        val promotion = !forDocument && !around && !hasStructuralIssues && riskyUrls.isEmpty() &&
            PromotionContext.wordingOnly(candidates) && PromotionContext.ordinary(rawText)
        val expired = !forDocument && !around && !hasStructuralIssues && urls.isEmpty() &&
            PromotionContext.wordingOnly(candidates) && PromotionContext.expired(rawText)
        val mailText = asRead != null && !forDocument && !around && !hasStructuralIssues && !unread
        val discussion = mailText && (DiscussionMail.matches(rawText, urls, candidates) ||
            PublicationMail.matches(rawText, urls, candidates) ||
            MailContextModel.routine(ctx, rawText, urls, candidates))
        val informational = mailText &&
            candidates.any { it.id == WORDING } &&
            candidates.all { it.id == WORDING || (urls.isEmpty() && (it.id == "sign-who" || it.id == "sign-want")) } &&
            InformationalMail.matches(rawText, urls, candidates.any { it.id == "sign-want" })
        // Only a complete, corroborated status notice can discount language alone.
        // No URL, contact route, money instruction, pressure, authentication or file finding qualifies.
        val status = !around && wordingAt <= 1f && cue == IntentCue.STATEMENT && !unread && !hasStructuralIssues && !reach &&
            urls.isEmpty() && (sms || confirmedPlainMail) && candidates.isNotEmpty() &&
            candidates.all { it.id == WORDING || it.id == "sign-who" } &&
            statusWords.containsMatchIn(message) && !ScamJudge.requestCue(message) &&
            !QuietRequest.demands(message) && !MailIntent.consequential(message) &&
            MailIntent.read(message, sms = sms).let {
                it.action == MailIntent.NO_REQUEST && it.pressure.isEmpty() && it.verify.isEmpty()
            }
        val routineNotice = status || discussion || informational || !forDocument && !around && !hasStructuralIssues && urls.isEmpty() &&
            ((PromotionContext.wordingOnly(candidates) && RoutineNotice.matches(rawText)) ||
                (candidates.all { it.id == WORDING || it.id == "asks" } && RoutineNotice.onsiteOnly(rawText)))
        val proofs = when {
            promotion || expired || routineNotice -> emptyList()
            // SMS weights are not calibrated for email. The mail pipeline uses them for local
            // second-read selection only. Email evidence comes from sender, headers, links and requests.
            forDocument || asRead != null || senderDomain != null ||
                QuietRequest.lesson(text, reach) || QuietRequest.surprise(text, reach) -> candidates
            else -> {
                val supplemented = app.vigil.security.ai.VigilAutoReview.supplement(text, candidates)
                // The SMS model sees the presence of a URL, but cannot recognize its owner.
                // Discount only that extra signal when every destination is established and clean.
                val knownLinks = urls.isNotEmpty() && urls.all { it.safe && it.openHost == it.displayHost &&
                    (it.reputationTier == "TRUSTED" || it.reputationTier == "KNOWN") }
                // A phone number is common in genuine notices. Without a link, require agreement
                // from the message reader or another detector before listing a number-based concern.
                val numberOnly = urls.isEmpty() && (read == null || read < 0.5f)
                if (knownLinks || numberOnly) supplemented.filterNot { it.id == "smspriority" }
                else supplemented
            }
        }
        val evidence = proofs.map { it.text }
        // "This is my new number, save it" alone is what friends and offices send. It is listed as a finding but is not proof
        // by itself; with a money request the strong "family" proof fires instead.
        val decisive = proofs.filter { it.id != "newnumber" }
        val strong = proofs.count { it.strong }
        val absolute = proofs.any { it.strong && it.id in ScamReasoner.OVERRIDES_SENDER }
        val trustedClean = senderTier == UrlFeaturizer.ReputationTier.TRUSTED && !hasStructuralIssues && !absolute
        val knownClean = senderTier == UrlFeaturizer.ReputationTier.KNOWN && !hasStructuralIssues && !absolute
        val score = when {
            promotion || expired || routineNotice -> minOf(rawScore, 0.24f)
            trustedClean -> minOf(rawScore, 0.2f)                         // the real company's own mail
            decisive.isEmpty() && !hasStructuralIssues -> minOf(rawScore, 0.45f)
            knownClean -> rawScore.coerceIn(0.5f, 0.7f)                   // proof, but from a known sender: check it
            strong >= 2 -> maxOf(rawScore, 0.93f)
            strong == 1 -> maxOf(rawScore, 0.8f)
            else -> rawScore.coerceIn(0.5f, 0.74f)                        // weaker proof: Suspicious, not an alarm
        }
        verdictStage = when {
            status -> "intent-status"
            promotion -> PromotionContext.STAGE
            trustedClean -> "trusted-sender-clean"
            decisive.isEmpty() && !hasStructuralIssues -> if (rawScore > 0.45f) "no-evidence-capped" else verdictStage
            else -> "evidence"
        }
        val confidence = when {
            trustedClean -> 0.95f
            strong >= 1 && !knownClean -> maxOf(confidence0, 0.85f)
            decisive.isNotEmpty() -> confidence0.coerceIn(0.5f, 0.69f)
            else -> confidence0
        }

        val severity = when {
            score >= 0.92f -> Severity.CRITICAL
            score >= 0.75f -> Severity.HIGH
            score >= 0.5f -> Severity.MEDIUM
            score >= 0.25f -> Severity.LOW
            else -> Severity.INFO
        }

        // Nothing could be proven, and the model that read it is all but sure. That is no reason for an alarm and no reason to say "normal".
        // A learned SMS pattern can suggest a quiet second look at an observed request.
        // It cannot become independent proof, authenticate a sender or raise the alert severity.
        val reviewRequest = sms && !around && wordingAt <= 1f && !contact && !unread && cue == IntentCue.REQUEST &&
            (intent?.sms ?: 0f) >= .98f && reach && MailIntent.consequential(MailIntent.activeText(message))
        // Corroborate an observable request. No independent vote on severity or sender trust.
        val requestPattern = !around && !forDocument && !unread && !contact && !trustedClean && !knownClean &&
            severity < Severity.MEDIUM && reach && wordingAt <= 1f && cue != IntentCue.STATEMENT &&
            MailIntent.consequential(MailIntent.activeText(message)) && ThreatSignals.request(ctx, message)
        val lookTwice = !routineNotice && !expired && !promotion && !forDocument && severity < Severity.MEDIUM && (reviewRequest || requestPattern || read != null && read >= MessageModel.SCAM) && !trustedClean && !hasStructuralIssues &&
            // Only sites of known companies: how it reads is no sign there.
            (urls.isEmpty() || urls.any { !it.safe || it.reputationTier != "TRUSTED" && it.reputationTier != "KNOWN" }) &&
            !QuietRequest.lesson(text, reach) && !QuietRequest.aboutScams(text) && !QuietRequest.everyday(text, reach) && !QuietRequest.ownWay(text, reach) &&
            !NOTHING_TO_DO.containsMatchIn(text) && !(eased && !Household.hijacked(text))
        val summary = (if (discussion) "This looks like mailing list content. Check the sender before acting on it."
            else if (informational || status) "This looks like a status update. Check unfamiliar activity in the official app."
            else if (promotion) PromotionContext.SUMMARY else if (severity < Severity.MEDIUM && evidence.isEmpty() && urls.isEmpty() &&
            !hasStructuralIssues && MessageContext.familiar(text))
            "This reads like a routine notice. Check any activity you don't recognize in the official app."
            else if (lookTwice && requestPattern) "This request resembles reported scams. Check with the sender another way."
            else if (lookTwice) LOOK_TWICE
            else if (unread && severity < Severity.MEDIUM) UNREAD
            else buildSummary(severity, matched, urls, senderTier, confidence)) +
            if (model == null) " (text model unavailable: pattern checks only)" else ""

        val verdict = TextVerdict(score, severity, matched, urls, summary, confidence, verdictStage, evidence, proofs.map { it.id }.filterNot { it.startsWith("sign-") }, absolute, proofs, lookTwice, unread, cue)
        if (ctx == null || forDocument || around || hasStructuralIssues || unread || trustedClean ||
            app.vigil.security.core.Feedback.count.value < 10) return verdict
        return runCatching { app.vigil.security.core.Feedback.personalModel().apply(rawText, verdict) }.getOrDefault(verdict)
    }

    /** On an entry in the history: near-certain by its wording and not proven; too long to be read to the end. */
    const val TAG_TWICE = "look-twice"
    const val TAG_PART = "read-in-part"
    private const val PASSAGE_AT = 1_200
    const val LOOK_TWICE = "Look twice: it reads very much like known scams, but ShieldLark could not prove it. Check with the sender another way before you do what it asks"
    const val UNREAD = "This message is too long for ShieldLark to read all of it. No signs of a scam in the parts it read"

    private val unchangedBank = Regex("""\b(?:have not|haven't|has not|hasn't|never|did not|didn't) changed (?:our|my) bank (?:details|account|information)\b""")
    private val verifyChange = Regex("""\b(?:new|updated|changed|different) (?:bank|payment) details\?\s*(?:please )?(?:verify|check|confirm) (?:first|independently)\b""")
    private val BANK_CHANGE = Regex("(new|updated|changed|different|temporary) (bank|account|iban|banking|remittance|payment) (details|info|information|account)|(changed|updated) (our|my) bank|(send|wire|pay) (it |the payment |funds )?to (this|our|my) new account")

    private const val PAY_METHOD = "(gift ?cards?|itunes( cards?)?|google play (cards?|gift ?cards?)|apple (gift )?cards?|steam (cards?|wallet)|amazon gift ?cards?|ebay (gift )?cards?|bitcoin|btc|usdt|usdc|ethereum|\\beth\\b|crypto(currency)?|western union|moneygram|wire transfer|prepaid (visa|cards?)|vouchers?)"
    private val ASKS_FOR_SECRET = Regex("(send|share|give|tell|text|forward|read( out)?|reply with|provide|confirm)( it)?( to)?( me| us)?( back)?( the| this| that| your| ur| a| all)?( \\d+[- ]?digit)?( verification| security| login| one[- ]time| whatsapp| google| bank| sms)? (codes?|otp|pin|passcode|password|card number|card details|cvv|login details|bank login)")
    private val PAY_REQUEST = Regex("(?<!your )(?<!the )(?<!my )\\b(pay|send|buy|purchase|load|deposit|transfer|top[- ]?up|recharge|invest)\\b(\\s+(?:[^\\s.!?]|\\.\\d)+){0,5}?\\s+$PAY_METHOD|$PAY_METHOD(?:[^.\\n]|\\.\\d){0,40}(to (pay|unlock|release|clear|avoid|activate|reactivate|start|cancel)|(and|then) (send|scratch|read|text)( me| us)? (the|them))")
    // A request for paperwork, an ordinary birthday present or a warning is not a payment demand.
    private val paymentWarning = Regex("""\b(?:never|do not|don't|dont|avoid|should not|must not)\s+(?:ever\s+)?$""")
    private val giftPaperwork = Regex("""^(?:send|forward) (?:me |us )?(?:the |an? )?(?:invoice|receipt|order confirmation) for """)
    private val giftOccasion = Regex("""^\s+for (?:[\p{L}'’]+ ){0,3}(?:christmas|birthday|anniversary|graduation|wedding)\b""")
    private val giftPressure = Regex("""\b(?:urgent|immediately|secret|bail|codes?|pin|scratch|back of|send me|cashier|reimburse|meeting|tax|arrest|pay with|pay by|gift card numbers?)\b""")
    private fun paymentDemand(low:String) = PAY_REQUEST.findAll(low).any { match ->
        val before = low.substring(maxOf(0,match.range.first-32),match.range.first)
        val after = low.substring(match.range.last+1).take(120)
        when {
            paymentWarning.containsMatchIn(before) -> false
            giftPaperwork.containsMatchIn(match.value) -> false
            (match.value.startsWith("buy ") || match.value.startsWith("purchase ")) &&
                match.value.contains("gift") && giftOccasion.containsMatchIn(after) &&
                !giftPressure.containsMatchIn(before+match.value+after) -> false
            else -> true
        }
    }
    private val FEE = Regex("(processing|release|clearance|activation|insurance|customs|redelivery|re-delivery|unlock(ing)?|withdrawal|verification|shipping|delivery|late|toll|penalty) (fee|charge)|unpaid (toll|tolls|balance|invoice|fine)")
    private val REMOTE_REQUEST = Regex("(install|download|open|get|use)( the)?( app)? (anydesk|teamviewer|quick ?support|rustdesk|ultraviewer|airdroid|supremo|splashtop|screen ?connect|connect ?wise|log ?me ?in rescue|atera)|(anydesk|teamviewer|quick ?support|rustdesk|ultraviewer)(?:[^.\\n]|\\.\\d){0,50}(code|id|address|number)|share (your|the) screen with (me|us|our)|(install|download) (this|the) apk")
    private val REVERSAL = Regex("((sent|transferred|paid|deposited|credited)(?:[^.\\n]|\\.\\d){0,40}(by mistake|in error|by error|wrongly|mistakenly)|(by mistake|in error|wrongly|mistakenly) (sent|transferred|paid|credited))[^\\n]{0,120}\\b(send|return|reverse|refund|transfer)\\b|(please|kindly) (reverse|return|refund|send back) (the|my) (money|funds|transaction|payment|transfer)")
    private val EXTORTION = Regex("((recorded|filmed|watched) you|(a )?video of you|(photos|pictures) of you|(i|we) (have|hacked|got) (access to )?your (webcam|camera|device|phone|computer|contacts))")
    private val EXTORTION_DEMAND = Regex("(pay|send|transfer)(?:[^.\\n]|\\.\\d){0,40}(bitcoin|btc|crypto|usdt|\\$\\s?\\d)|\\b(bitcoin|btc|crypto|usdt)\\b[^\\n]{0,60}\\b(delete|erase|remove|gone)|or (i|we) (will )?(send|share|post|leak|release|expose|publish)")
    private val FAMILY_STORY = Regex("new number|new phone|lost my phone|phone (broke|is broken|died|got stolen|was stolen)|broke my phone|texting from (a|my) friend'?s? phone|in (jail|trouble|custody)|been arrested|need bail|(car |bad )?accident")
    private val MONEY_ASK = Regex("(send|transfer|wire|lend|give|pay|need|borrow|zelle|venmo|cash ?app)( me| us)?(?:[^.\\n?]|\\.\\d){0,40}(\\$\\s?\\d|\\d+\\s?(dollars|usd|ghs|cedis|naira|ksh|rand)\\b|money|cash|funds|bail|gift ?cards?|a bill|the bill|rent|payment)|(can|could) you (send|transfer|pay|lend)\\b")
    private val SECRET_REQUEST = Regex("(don'?t|do not|never) (tell|inform|call|contact|let) (anyone|anybody|your (bank|family|wife|husband|son|daughter|kids|parents|mom|dad|mum)|the bank|the police|mom|dad|mum)|keep (this|it) (between us|a secret|secret|private|quiet|to yourself)|tell no ?one|(don'?t|do not) hang up|stay on the line")
    private val TASK_SCAM = Regex("(top[- ]?up|deposit|recharge|invest|send|transfer)(?:[^.\\n]|\\.\\d){0,30}(usdt|usdc|crypto|btc|bitcoin|eth)(?:[^.\\n]|\\.\\d){0,60}(unlock|vip|level|withdraw|earn|profit|returns|start|commission)|guaranteed(?:[^.\\n]|\\.\\d){0,20}(\\d+ ?%|returns?|profits?|income)|\\d+ ?% (daily|weekly|monthly) (returns?|profits?)|\\d+ ?% win rate|(simple|easy) (online )?tasks?(?:[^.\\n]|\\.\\d){0,60}(earn|\\$\\d|per day|/day|daily)|(earn|make)(?:[^.\\n]|\\.\\d){0,30}(\\$\\s?\\d+|\\d+ ?(usd|dollars))(?:[^.\\n]|\\.\\d){0,20}(daily|per day|a day|/day|weekly|per hour)(?:[^.\\n]|\\.\\d){0,60}(tasks?|liking|likes|reviews|from home|part[- ]time|whatsapp|telegram)")
    private val GOLD_LURE = Regex("gold (bars|dust|nuggets)|kgs? of gold|kilos of gold|consignment box|diplomatic (bag|courier|agent)|next of kin|unclaimed (funds|inheritance|fortune)|atm card (loaded|worth)|compensation fund")


    // Extra proof rules (raw strings; "[$]" is a literal dollar sign).
    private const val GAP = """(?:[^.\n]|\.\d)"""
    private val PAY_THREAT = Regex("""(pay|settle|clear|resolve)$GAP{0,50}(within|before|by|or|immediately|today|now)$GAP{0,50}(fine|penalty|late fee|legal action|court|suspend|suspension|licen[sc]e|arrest|warrant|additional (charges|fees)|increase|referred|collections)|(fine|penalty|toll|parking|violation|citation|balance)$GAP{0,60}(pay|settle)$GAP{0,60}(within|before|today|immediately|now|or )""")
    private val BANK_CALL = Regex("""(call|contact|phone|ring)( us| our| the| fraud| security)?$GAP{0,40}(on|at|immediately|now|urgently|asap)?$GAP{0,20}\+?\d[\d ()-]{6,}""")
    private val BANK_ALERT = Regex("""(suspicious|unauthori[sz]ed|unusual|fraud(ulent)?|locked|suspended|declined|compromised)$GAP{0,60}(activity|transaction|charge|payment|purchase|sign-?in|login|account|card)|(payment|purchase|charge|transaction) of [$]?\d""")
    private val SEED_PHRASE = Regex("""(seed phrase|recovery phrase|secret recovery|(12|24)[- ]word|private key|mnemonic)""")
    private val SEED_ASK = Regex("""\b(send|share|enter|provide|verify|confirm|type|submit|reply|paste|sync|validate|upload|disclose|reveal)\b""")
    private val localSigning = Regex("""\bsign (?:it|the (?:file|document|message|release)) (?:using|with) your private key(?=[.!?](?:\s|$)|$)""")
    // Publishing a signature or contacting a key's owner does not disclose the key.
    private val signatureReference = Regex("""\b(?:signature of (?:the|your|that|this) key|(?:the|your|that|this) key(?:'s owner| server))\b""")
    private val secretDisclosure = Regex("""\b(?:send|share|enter|provide|submit|reply|paste|upload|disclose|reveal|forward|email|give)\b[^.!?]{0,36}\b(?:it|(?:the|your|that|this) key(?! (?:info|id|size|type|fingerprint)\b)|secret|phrase)\b""")
    private val OVERPAY = Regex("""(overpaid|over-paid|overpayment|sent (you )?too much|paid (you )?too much|extra [$]?\d)[^\n]{0,120}(refund|send back|return|difference|wire|zelle|cash ?app|venmo|gift ?card)|(refund|send back|return|wire)[^\n]{0,40}(the )?(difference|excess|extra)""")
    private val INCOME_BRAG = Regex("""\b(i|we|my (team|mentor|uncle|aunt|friend|teacher|analyst))( just)? (make|made|earn|earned|get|got|profit|profited|turned)$GAP{0,30}\d+ ?%$GAP{0,25}(daily|weekly|monthly|a week|per week|a day|per day|a month|per month|every week|every day)""")
    private val PRIZE = Regex("""(you('ve| have)? (won|been selected|are selected|were selected)|congratulations|you are a winner|reward(s)? (is |are )?waiting|exclusive (gift|reward|offer))$GAP{0,120}(survey|claim|gift|prize|iphone|reward|voucher|free)|(complete|take|answer)( a| the| our| this)? (short )?survey$GAP{0,80}(win|prize|gift|reward|iphone|voucher)""")
    private val TICKET_PAY = Regex("""(selling|for sale|extra|spare|available|i have|i've got|resale)$GAP{0,60}(tickets?|seats?)$GAP{0,120}((pay|send|deposit|transfer)$GAP{0,30}(first|upfront|up front|before|in advance|zelle|venmo|cash ?app|bank transfer|crypto)|zelle|venmo|cash ?app|bank transfer)""")
    private val QR_PAY = Regex("""(scan|use|open)$GAP{0,30}(qr|barcode)$GAP{0,100}(pay|fine|fee|payment|parking|toll|invoice|penalty|ticket)|(pay|fine|fee|payment|parking|toll|invoice|penalty)$GAP{0,80}(scan|via|using|with)$GAP{0,20}(the )?(qr|barcode)""")
    private val NEW_NUMBER = Regex("""\b(new|different|another|replacement) (whats ?app |telegram |mobile |cell |phone )?(number|phone|line)\b$GAP{0,80}(save|add|message|text|whatsapp|telegram|reach|contact)""")
    private val BRANDS = listOf("paypal","apple","icloud","netflix","amazon","microsoft","google","chase","wellsfargo","bankofamerica","usps","fedex","dhl","royalmail","hmrc","dvla","coinbase","binance","facebook","instagram","whatsapp","spotify","venmo","zelle","capitalone","citibank","barclays","hsbc","lloyds","natwest","santander","ups")
    private fun wrapsBrand(host: String): String? {
        val h = host.lowercase(Locale.ROOT).removePrefix("www.")
        val flat = h.replace("-", "")
        return BRANDS.firstOrNull { b -> (if (b.length >= 9) b in flat else BrandNames.named(b, h)) && !(h == "$b.com" || h.endsWith(".$b.com") || h == "$b.co.uk" || h.endsWith(".$b.co.uk")) }
    }
    /**
     * What Vigil found that proves a scam, each with whether it is strong proof on its own.
     * Every check looks for a demand plus its target (send + the code, pay + gift cards, sent by mistake + send it
     * back), never a single word, so receipts, bank alerts, deliveries and family chats are left alone.
     */
    internal fun investigate(text: String, urls: List<UrlVerdict>): List<Pair<String, Boolean>> =
        investigateAll(text, Canon.of(text), urls, ReasonContext()).map { it.text to it.strong }

    /**
     * What the language model's reading is worth. Tone alone is not proof: "I owe the IRS $1500, ugh" sounds like the scam it is
     * not. A scam needs a way to get at the person, so there must be one: a link to a site that is not the company's own, a number
     * or address to write to, or a request to answer.
     */
    internal fun wordingProof(read: Float?, at: Float, text: String, urls: List<UrlVerdict>, email: Boolean = false): Proof? {
        if (read == null || read < minOf(MessageModel.DOUBT, at)) return null
        val strange = urls.any { u -> !UrlAnalyzer.isPrivateHost(u.host) && !(u.severity < Severity.MEDIUM && (u.reputationTier == "TRUSTED" || u.reputationTier == "KNOWN") && (!email || UrlFeaturizer.reputationTier(UrlFeaturizer.registeredDomain(u.host)) != UrlFeaturizer.ReputationTier.UNKNOWN) &&
            UrlFeaturizer.registeredDomain(u.host) !in ANYONES_PAGES) && !official(u.host) }
        val low = text.lowercase(Locale.ROOT)
        // An email can always be answered, so the sender is the way.
        val reach = strange || (urls.isEmpty() && (email || ScamReasoner.unofficialPhones(low).isNotEmpty() || MAIL_ADDRESS.containsMatchIn(low)))
        val need = if (reach) at else if (urls.isEmpty() && ANSWER.containsMatchIn(low)) maxOf(at, 0.98f) else return null
        return if (read >= need) Proof(WORDING, "Its wording closely matches real scams", true)
            else if (reach && read >= MessageModel.DOUBT) Proof(WORDING, "Some of its wording matches real scams", false) else null
    }
    /**
     * A warning needs two separate signs. Most rules hold two in themselves: who it claims to be and what it wants. The ones that do not
     * ([vague]) are only worth a look with nothing beside them; the AI on the phone reads such a message next, and what it finds is a second sign. Sounding like a scam is the vaguest proof, so it needs two others. In a
     * text message, which is short and has no sender to check, one is enough when it reads very closely like one.
     */
    // The wording proof and Genuine.ASKS use the same model score. With a lone
    // plain host, no risky URL and no independent request or pressure, counting
    // them twice turned an ordinary mention into a critical scam verdict.
    private val plainSite = Regex("""(?i)[a-z]+\.[a-z]{2,}""")
    internal fun separateSiteEvidence(found: List<Proof>, urls: List<UrlVerdict>, text: String): List<Proof> {
        if (found.none { it.id == "asks" && it.text == Genuine.ASKS } || found.none { it.id == WORDING } ||
            found.any { it.id != "asks" && it.id != WORDING && it.id != "sign-link" }) return found
        val site = urls.singleOrNull() ?: return found
        if (!site.safe || site.reputationTier != "UNKNOWN" || !plainSite.matches(site.url) ||
            site.openHost != site.displayHost || text.any(Char::isDigit) || QuietRequest.demands(text) ||
            Household.hijacked(text) || ScamJudge.neverAsked(text)) return found
        return listOf(Proof("sitecheck", "The message mentions an unfamiliar site. Check the address before opening it.", false))
    }

    private val LINK_PROOF = setOf("link", "riskylink", "brandlink")
    private const val VERY_CLOSE = 0.97f
    /** How a text reads, and in a long text a charge and a phone number somewhere: shops and newsletters have both. */
    internal fun vague(p: Proof, long: Boolean) = p.id == WORDING && p.text.startsWith("Its wording closely") || p.id == "callback" && long
    internal fun backed(found: List<Proof>, signs: Set<Signs.Kind>, sender: Boolean, close: Boolean = false, long: Boolean = false): List<Proof> {
        if (found.isEmpty()) return found
        val others = found.map { it.id }.filter { it != WORDING && it != "secret" }.distinct().size + (if (sender) 1 else 0)
        val shown = found + Signs.proofs(signs)
        fun enough(p: Proof) = when {
            !vague(p, long) -> true
            p.id == WORDING -> others + signs.size >= if (close) 1 else 2
            else -> others + signs.size + (if (found.any { it.id == WORDING }) 1 else 0) >= 2
        }
        return shown.map { if (it.strong && !enough(it)) it.copy(strong = false) else it }
    }

    /**
     * A text that only sounds like a scam: "Here's the link to the church livestream", "Your car is due for an oil change". With at most one
     * weak sign beside the tone, it takes a link to a site nobody knows, or a very close match and one sign, to be worth a look.
     */
    private fun toneOnly(found: List<Proof>, text: String, urls: List<UrlVerdict>, read: Float): List<Proof> {
        if (found.isEmpty() || found.any { it.id != WORDING && !it.id.startsWith("sign-") }) return found
        if (urls.any { !UrlAnalyzer.isPrivateHost(it.host) && (it.severity >= Severity.MEDIUM || it.reputationTier != "TRUSTED" && it.reputationTier != "KNOWN" && !official(it.host)) }) return found
        val signs = found.count { it.id.startsWith("sign-") }
        val calm = NOTHING_TO_DO.containsMatchIn(text) && ScamReasoner.unofficialPhones(text.lowercase(Locale.ROOT)).isEmpty()
        return if (calm || signs == 0 || signs == 1 && read < 0.93f) found.filter { it.id != WORDING && !it.id.startsWith("sign-") } else found
    }
    /** Any way to reach somebody nobody vouches for. An unknown site counts even when its link looks clean, and so does a page anyone can make on a big one. */
    internal fun reaches(text: String, urls: List<UrlVerdict>): Boolean {
        val low = text.lowercase(Locale.ROOT)
        return urls.any { u -> !UrlAnalyzer.isPrivateHost(u.host) && !official(u.host) && (!u.safe || (u.reputationTier != "TRUSTED" && u.reputationTier != "KNOWN") || UrlFeaturizer.registeredDomain(u.host) in ANYONES_PAGES) } ||
            ScamReasoner.unofficialPhones(low).isNotEmpty() || MAIL_ADDRESS.containsMatchIn(low) || QuietRequest.reachable(text)
    }
    private val RESET = Regex("""(?i)\b(?:reset|password|sign[- ]?in|log[- ]?in|(?:confirm|verify) your e-?mail|one[- ]time code)\b""")
    private val NOT_RESET = Regex("""(?i)[$£€₦₵] ?\d|\b(?:suspend\w*|locked|clos(?:e|ed|ure)|refund|invoice|payment|charged?|wallet|call|phone|whats ?app|telegram)\b""")
    private val IGNORE_IT = Regex("(?i)\\bif (?:you|this) (?:did ?n[o'’]?t|did not|wasn[’']?t|was not)[^.\\n]{0,45}\\b(?:ignore|disregard)\\b")
    /** The mail every site sends when a password is asked for: it says to ignore it, and its only links go to the sender's own site. Reading alone is no proof there; every other check stays. */
    private fun resetNotice(text: String, urls: List<UrlVerdict>, senderDomain: String?): Boolean {
        val own = senderDomain?.let(UrlFeaturizer::registeredDomain) ?: return false
        return text.length <= 600 && urls.isNotEmpty() && urls.all { UrlFeaturizer.registeredDomain(it.host) == own } && IGNORE_IT.containsMatchIn(text) &&
            RESET.containsMatchIn(text) && !NOT_RESET.containsMatchIn(text) && urls.none { wrapsBrand(it.host) != null || UrlFeaturizer.registeredDomain(it.host) in ANYONES_PAGES } && !QuietRequest.demands(text)
    }

    /**
     * The other way round: one rule fired, and the model that read the whole message is as sure as it gets that it is ordinary. A weak
     * finding is then dropped and an alarm becomes "worth a look". Two rules, or a proof about the sender or a link, are never touched.
     */
    private val LINKS = setOf("billlink", "messageaccess", "link", "riskylink", "url", "brandlink", "shortlink", "badlink", "lookalike", "sender", "login", "wording")
    private fun calmed(found: List<Proof>, read: Float): List<Proof> {
        val rules = found.filter { !it.id.startsWith("sign-") && it.id != "newnumber" && it.id != "asks" }
        if (read >= CALM || rules.size != 1 || rules[0].id in ScamReasoner.OVERRIDES_SENDER || rules[0].id in LINKS) return found
        val only = rules[0]
        // A named wallet, an amount and a demand to ship immediately or pay to
        // withdraw earnings are independent of a routine-looking credit prefix.
        if (only.strong && (only.id == "walletgoods" || only.id == "walletfee")) return found
        return found.mapNotNull { if (it !== only) it else if (it.strong) it.copy(strong = false) else null }
    }

    private val statusWords = Regex("""(?i)\b(?:as (?:per )?(?:you |your )?request(?:ed)?|has been|have been|was completed|was delivered|is scheduled|is confirmed|appointment|extension|ext\.?\s*\d{2,5}|received (?:your|a) message)\b""")
    /**
     * A text, chat or call can be a scam without a link or a number in it: "read me the code you just got". Since 2.36.0 the reading
     * model is trained on pairs of messages about the same thing, where only the request differs, so a very sure reading counts by
     * itself as worth a second read. Listing an actual request needs supporting evidence. Email uses EmailScanner.
     */
    private fun asked(found: List<Proof>, read: Float, text: String, urls: List<UrlVerdict>, reach: Boolean): List<Proof> {
        val rule = found.any { it.id != WORDING && it.id != "newnumber" && it.id != "asks" && !it.id.startsWith("sign-") }
        if (read < ASKED || found.any { it.strong || it.id == "newnumber" }) return found
        // Only links of known companies, or a text that warns about scams: how it reads is no proof there.
        if (urls.isNotEmpty() && urls.all { it.safe || it.reputationTier == "TRUSTED" || it.reputationTier == "KNOWN" }) return found
        if (QuietRequest.aboutScams(text) || QuietRequest.everyday(text, reach) || QuietRequest.ownWay(text, reach)) return found
        // A high model score does not establish that the writer asked the recipient
        // to do anything. Keep the quiet second read below and any separate proof.
        if (!reach && found.isEmpty() && text.length <= 220 && statusWords.containsMatchIn(text) &&
            !ScamJudge.requestCue(text) && !ScamJudge.worthAsking(text) &&
            !QuietRequest.demands(text) && !Household.hijacked(text) &&
            Signs.read(text, urls, mail = false).isEmpty()) return found
        return found.filterNot { it.id == WORDING } + Proof(WORDING, "It asks for what scams ask for", rule)
    }
    /**
     * How one stretch of a long text reads. A long text has many stretches and so many chances to sound wrong, so this alone is an alarm
     * only when the reading is as sure as it gets and there are two signs beside it. Otherwise the message is listed, without a sound.
     */
    private fun drawn(found: List<Proof>, read: Float): List<Proof> {
        fun tone(p: Proof) = p.id == WORDING || p.id == "asks" || p.id == Together.ID || p.id.startsWith("never-")
        val sure = read >= STRETCH_SURE && (found.count { tone(it) && it.strong } >= 2 || found.count { it.id.startsWith("sign-") } >= 2)
        return if (sure || found.any { it.strong && !tone(it) }) found else found.map { if (tone(it)) it.copy(strong = false) else it }
    }
    private const val STRETCH_SURE = 0.982f
    internal const val ASKED = 0.979f
    private const val CALM = 0.015f

    private val NOTHING_TO_DO = Regex("""(?i)\byou (?:do not|don'?t) need to do anything\b|\bno (?:further )?action (?:is )?(?:needed|required|necessary)\b|\byou can (?:safely )?ignore this\b""")

    /** A government site, or the real site of a company people deal with every day. A link there leads to no scammer. */
    private fun official(host: String): Boolean {
        val h = host.lowercase(Locale.ROOT); val reg = UrlFeaturizer.registeredDomain(h)
        if (reg in ANYONES_PAGES) return false
        return h.endsWith(".gov") || h.endsWith(".mil") || h.endsWith(".gov.uk") || h.endsWith(".edu") || reg in EVERYDAY || ScamReasoner.BRANDS.any { reg in it.domains }
    }
    internal val EVERYDAY = ("experian.com equifax.com transunion.com annualcreditreport.com creditkarma.com intuit.com turbotax.com hrblock.com samsung.com starbucks.com target.com walmart.com costco.com " +
        "bestbuy.com homedepot.com lowes.com kroger.com publix.com walgreens.com cvs.com riteaid.com aetna.com cigna.com humana.com uhc.com kp.org anthem.com mychart.com labcorp.com questdiagnostics.com " +
        "macys.com kohls.com nordstrom.com gap.com nike.com adidas.com sephora.com ulta.com ikea.com wayfair.com chewy.com petco.com petsmart.com etsy.com ebay.com temu.com shein.com " +
        "delta.com united.com aa.com southwest.com jetblue.com alaskaair.com amtrak.com greyhound.com expedia.com booking.com airbnb.com vrbo.com hotels.com marriott.com hilton.com hyatt.com ihg.com " +
        "uber.com lyft.com doordash.com grubhub.com instacart.com opentable.com chipotle.com mcdonalds.com dominos.com pizzahut.com dunkindonuts.com subway.com chick-fil-a.com " +
        "verizon.com att.com t-mobile.com xfinity.com comcast.com spectrum.com cox.com mintmobile.com cricketwireless.com " +
        "chase.com bankofamerica.com wellsfargo.com citi.com usbank.com pnc.com truist.com capitalone.com ally.com discover.com americanexpress.com navyfederal.org usaa.com fidelity.com schwab.com vanguard.com " +
        "geico.com progressive.com statefarm.com allstate.com libertymutual.com zillow.com realtor.com redfin.com apartments.com indeed.com ziprecruiter.com " +
        "spotify.com hulu.com disneyplus.com hbomax.com max.com peacocktv.com paramountplus.com ticketmaster.com stubhub.com eventbrite.com amctheatres.com zoom.us slack.com " +
        "nytimes.com washingtonpost.com wsj.com cnn.com npr.org aarp.org redcross.org ymca.org").split(" ").toSet()
    private val MAIL_ADDRESS = Regex("""[\w.+-]+@[\w-]+\.[a-z]{2,}""")
    private val ANSWER = Regex("""\b(?:reply|respond|text (?:me|us|back)|press (?:\d|one|two)|whats ?app|telegram|signal app|click|tap|dm me|contact (?:me|us)|send (?:me|us|the|your))\b""")
    /** Big sites where anyone can put a page, a form or a file: their good name says nothing about it. */
    private val ANYONES_PAGES = setOf("google.com", "sharepoint.com", "dropbox.com", "github.io", "github.com", "wixsite.com", "weebly.com", "webflow.io", "canva.com", "notion.site", "notion.so",
        "docusign.net", "wetransfer.com", "onedrive.com", "live.com", "office.com", "forms.gle", "t.me", "wa.me", "telegram.me", "whatsapp.com", "blogspot.com", "wordpress.com", "medium.com",
        "facebook.com", "instagram.com", "youtube.com", "linkedin.com", "vercel.app", "netlify.app", "pages.dev", "web.app", "firebaseapp.com", "amazonaws.com", "windows.net", "cloudfront.net", "sendgrid.net", "adobe.com", "typeform.com", "jotform.com", "airtable.com")

    private val chequeMention = Regex("""\b(?:checks?|cheques?)\b""")
    /** The message as written and as normalized, read by the classic checks and by [ScamReasoner]; strongest proof of each kind kept. */
    internal fun investigateAll(text: String, canon: String, urls: List<UrlVerdict>, ctx: ReasonContext): List<Proof> {
        val plain = Canon.plain(text)
        // Links to the person's own network (a router, a home or work server) take no part in scam reasoning.
        val urls = urls.filter { !UrlAnalyzer.isPrivateHost(it.host) }
        val all = classic(text.replace('\u2019', '\''), urls, ctx) + classic(canon, urls, ctx) + ScamReasoner.reason(canon, urls, ctx, plain) +
            ScamWorld.reason(plain, urls, ctx) + ScamSpanish.reason(plain, urls, ctx)
        val best = LinkedHashMap<String, Proof>()
        for (p in all) { val cur = best[p.id]; if (cur == null || (!cur.strong && p.strong)) best[p.id] = p }
        // One wallet refund request can match older overpayment and cheque
        // patterns. Do not invent a cheque or count that request three times.
        if ("overpay" in best && "reversal" in best && !chequeMention.containsMatchIn(plain) &&
            ScamWorld.walletReturn(plain) != null) {
            best.remove("fakecheck")
            best.remove("overpay")
        }
        return best.values.sortedByDescending { it.strong }
    }

    private const val PASSAGE = 1_400
    /** Proof that is not made of words standing near each other. */
    private val ANYWHERE_PROOF = setOf("link", "riskylink", "brandlink", WORDING, Together.ID)
    /**
     * A demand is made in one place. In a long text, "share" in one paragraph and "private key" five paragraphs on are not a
     * request, so a proof that no single passage holds up is only worth a look.
     */
    private fun onePassage(text: String, found: List<Proof>, urls: List<UrlVerdict>, rc: ReasonContext): List<Proof> {
        if (found.none { it.id !in ANYWHERE_PROOF }) return found
        val held = HashMap<String, Boolean>()
        var at = 0
        while (true) {
            val part = text.substring(at, minOf(text.length, at + PASSAGE))
            investigateAll(part, Canon.of(part), urls.filter { it.url in part }, rc).forEach { held[it.id] = it.strong || held[it.id] == true }
            if (at + PASSAGE >= text.length) break
            at += PASSAGE / 2
        }
        return found.mapNotNull { p -> when { p.id in ANYWHERE_PROOF -> p; p.id !in held -> null; else -> p.copy(strong = p.strong && held[p.id] == true) } }
    }

    /** True when the message names phone numbers and every one is a published customer-service line (a real bank alert). */
    private fun onlyOfficialNumbers(low: String): Boolean =
        ScamReasoner.phones(low).isNotEmpty() && ScamReasoner.unofficialPhones(low).isEmpty()

    private fun classic(text: String, urls: List<UrlVerdict>, ctx: ReasonContext): List<Proof> {
        val low = text.lowercase(Locale.ROOT)
        val ev = ArrayList<Proof>()
        fun add(id: String, what: String, strong: Boolean) { ev += Proof(id, what, strong) }
        urls.filter { it.severity >= Severity.HIGH && it.reputationTier != "TRUSTED" && it.reputationTier != "KNOWN" }
            .forEach { add("link", "Link goes to a dangerous site (${it.displayHost}): ${it.reasons.firstOrNull() ?: "flagged"}", true) }
        val asks = Household.withoutOffers(Advice.without(low))   // "do not share your PIN" is no request for it, and neither is "I'll send the code"
        if (ASKS_FOR_SECRET.containsMatchIn(asks) && !LEGIT_OTP.containsMatchIn(asks)) add("code", "Asks you to send a code, PIN, password or card details", true)
        if (paymentDemand(low)) add("giftpay", "Asks you to pay with gift cards, crypto or a wire transfer", true)
        if (FEE.containsMatchIn(low) && urls.any { it.severity >= Severity.MEDIUM }) add("fee", "Asks for a fee through a link that doesn't belong to the company", true)
        if (REMOTE_REQUEST.containsMatchIn(low)) add("remote", "Asks you to install a remote-access app or share your screen", true)
        if (REVERSAL.containsMatchIn(low)) add("reversal", "Says money was \"sent by mistake\" and asks you to send it back", true)
        if (EXTORTION.containsMatchIn(low) && EXTORTION_DEMAND.containsMatchIn(low)) add("blackmail", "Blackmail: threatens to share something unless you pay", true)
        val familyRequest = app.vigil.security.deepfake.FamilyPressure.reason(asks)
        if (familyRequest != null) add("family", familyRequest, true)
        else if (FAMILY_STORY.containsMatchIn(low) && MONEY_ASK.containsMatchIn(asks)) add("family", "\"New number / emergency\" story asking for money", true)
        if (TASK_SCAM.containsMatchIn(low)) add("task", "Promises guaranteed profits or paid tasks for a crypto deposit", true)
        if (BANK_CHANGE.containsMatchIn(low) && BANK_CHANGE.containsMatchIn(verifyChange.replace(unchangedBank.replace(low, " "), " "))) add("bankchange", "Says bank or payment details have changed", true)
        if (GOLD_LURE.containsMatchIn(low) && (MONEY_ASK.containsMatchIn(low) || FEE.containsMatchIn(low))) add("gold", "Gold, inheritance or consignment story asking for money", true)
        val untrustedLinks = urls.filter { it.severity >= Severity.MEDIUM && it.reputationTier != "TRUSTED" && it.reputationTier != "KNOWN" }
        if (PAY_THREAT.containsMatchIn(low) && untrustedLinks.isNotEmpty()) add("paythreat", "Demands payment under a penalty threat through a link that doesn't belong to the company", true)
        urls.filter { it.reputationTier != "TRUSTED" && it.reputationTier != "KNOWN" }.firstNotNullOfOrNull { u -> wrapsBrand(u.host)?.let { u to it } }
            ?.let { (u, b) -> add("brandlink", "Link ${u.displayHost} imitates $b but isn't $b's real website", true) }
        if (BANK_CALL.containsMatchIn(low) && BANK_ALERT.containsMatchIn(low) && !onlyOfficialNumbers(low)) add("bankcall", "Fake bank alert telling you to call a number about a charge or locked account", true)
        if (SEED_PHRASE.containsMatchIn(low) && SEED_ASK.containsMatchIn(low) &&
            (SEED_PHRASE.containsMatchIn(localSigning.replace(low, " ")) || secretDisclosure.containsMatchIn(signatureReference.replace(low, " "))))
            add("seed", "Asks for your wallet seed phrase or private key", true)
        if (OVERPAY.containsMatchIn(low)) add("overpay", "Overpayment story asking you to send the difference back", true)
        if (INCOME_BRAG.containsMatchIn(low)) add("incomebrag", "Brags about huge weekly or daily returns (investment-scam opener)", true)
        if (PRIZE.containsMatchIn(low) && untrustedLinks.isNotEmpty()) add("prize", "Prize or survey reward pushed through a link that doesn't belong to a real company", true)
        if (TICKET_PAY.containsMatchIn(low)) add("ticketpay", "Ticket sale that asks you to pay first by transfer or app", false)
        if (QR_PAY.containsMatchIn(low)) add("qrpay", "Asks you to pay by scanning a QR code", false)
        if (NEW_NUMBER.containsMatchIn(low)) add("newnumber", "\"This is my new number\" message", false)
        if (SECRET_REQUEST.containsMatchIn(low)) add("secret", "Tells you to keep it secret or stay on the line", ev.isNotEmpty())
        urls.filter { it.severity == Severity.MEDIUM && it.reputationTier == "UNKNOWN" && ev.isNotEmpty() }
            .forEach { add("riskylink", "Risky link (${it.displayHost}): ${it.reasons.firstOrNull() ?: "unusual"}", false) }
        // A document can quote scam scripts (a scam-awareness flyer, a real IRS letter), so only demands count there.
        return if (ctx.forDocument) ev.filter { it.id in setOf("code", "giftpay", "fee", "remote", "bankchange", "gold", "task", "link") } else ev.distinctBy { it.id }
    }

    private fun computeConfidence(
        senderTier: UrlFeaturizer.ReputationTier,
        matchedPatterns: List<Pattern>,
        actionMatches: List<Pattern>,
        highConfMatches: List<Pattern>,
        genericMatches: List<Pattern>,
        riskyUrls: List<UrlVerdict>,
        hasStructuralIssues: Boolean,
        stagesTriggered: Int,
        score: Float,
    ): Float {
        // HIGH confidence cases:
        // - Trusted sender with no issues -> confident it's SAFE
        // - Multiple stages + unknown sender + action patterns -> confident it's SCAM
        // - High-confidence patterns (sextortion, remote access) -> confident
        if (senderTier == UrlFeaturizer.ReputationTier.TRUSTED && !hasStructuralIssues && highConfMatches.isEmpty()) {
            return 0.95f
        }
        if (stagesTriggered >= 3 && highConfMatches.isNotEmpty()) {
            return 0.92f
        }
        if (highConfMatches.isNotEmpty() && actionMatches.isNotEmpty()) {
            return 0.88f
        }
        if (stagesTriggered >= 3) {
            return 0.85f
        }

        // MEDIUM confidence:
        if (senderTier == UrlFeaturizer.ReputationTier.KNOWN && !hasStructuralIssues) {
            return 0.75f  // known sender, probably fine but not certain
        }
        if (stagesTriggered >= 2) {
            return 0.7f
        }
        if (actionMatches.isNotEmpty()) {
            return 0.65f
        }

        // LOW confidence:
        // - Only generic patterns, no structural issues, no URLs
        if (matchedPatterns.isNotEmpty() && genericMatches.size == matchedPatterns.size) {
            return 0.3f  // all matches are generic, could be FP
        }
        if (score in 0.3f..0.7f) {
            return 0.4f  // borderline score
        }

        return 0.5f  // default moderate confidence
    }

    private fun buildSummary(
        severity: Severity,
        matched: List<Pattern>,
        urls: List<UrlVerdict>,
        senderTier: UrlFeaturizer.ReputationTier,
        confidence: Float,
    ): String = buildString {
        append(when (severity) {
            Severity.CRITICAL -> "High risk · pause before acting"
            Severity.HIGH -> "Strong warning signs"
            Severity.MEDIUM -> "Suspicious"
            Severity.LOW -> "No clear scam signs found"
            Severity.INFO -> "No warning signs found"
        })
        if (confidence < 0.5f && severity >= Severity.MEDIUM) {
            append(" (low confidence)")
        }
        if (matched.isNotEmpty() && severity >= Severity.MEDIUM) {
            append(" — ").append(matched.joinToString(", ") { it.label.lowercase(Locale.ROOT) })
        }
        urls.firstOrNull { it.severity >= Severity.MEDIUM }?.let {
            append(". Contains a risky link (").append(it.host).append(")")
        }
        if (senderTier == UrlFeaturizer.ReputationTier.TRUSTED && severity >= Severity.MEDIUM) {
            append(". Note: sender appears to be from a trusted domain")
        }
    }

    /** Patterns that indicate a legitimate service notification, not a scam attempt. */
    private val LEGIT_NOTIFICATION = Regex(
        "(viewed your profile|liked your|commented on your|shared your|started following|" +
        "new connection|connection request|endorsed you|mentioned you|" +
        "order (confirmed|shipped|delivered|arriving)|delivery (update|notification)|" +
        "sign-?in (from|on|at|detected)|new sign-?in|security alert from|" +
        "payment (received|sent|confirmed)|direct deposit|statement is ready|" +
        "backup complete|sync complete|storage|" +
        "(weekly|daily|monthly) (digest|summary|report|recap)|" +
        "subscription (renew|confirm|active)|billing (statement|update)|" +
        "welcome to|thanks for (signing|joining|registering|subscribing)|" +
        "your (ticket|reservation|booking|appointment|flight) (is |has been )?(confirmed|booked|updated)|" +
        "reminder:|upcoming:|starts in \\d|" +
        "happy birthday|work anniversary|" +
        "new episode|new release|now available|" +
        "job (alert|match|recommendation)|someone applied|application (received|viewed))",
        RegexOption.IGNORE_CASE
    )
    private val LEGIT_OTP = Regex("(do not|don't|dont|never) (share|give|tell|disclose)|no lo compartas|ne le partagez|nicht weiter|nunca compartilhe|niemand|साझा न करें|请勿泄露|教えないで|알려주지|никому|لا تشاركه|jangan berikan|huwag ibahagi|không chia sẻ|usimpe|paylaşmayın|we will never (ask|call)|even if they say")
    private val ASKS_FOR_CODE = Regex("(send|share|give|reply|read|text|forward)( me| us| back)? (the|this|that|your|ur) (code|otp|pin)|reply with (the|this|your) code|code (we|i) (just )?sent")
    private const val TLD_ALL = "com|net|org|gov|xyz|top|ru|cn|info|link|click|site|online|shop|app|io|co|me|ly|gl|tk|ml|ga|cf|gq|buzz|club|icu|live|vip|work|cam|rest|zip|mov|uk|de|fr|es|it|nl|br|in|au|ca|ng|ke|za|ph|id|my|sg|jp|kr|mx|ar|tr|vn|pk|bd|eg|sa|ae|support|help|store|biz|cc|pw|today|fun|world|tech|services|center|cloud|bid|win|loan|date|review|download|monster|sbs|ink|pro|digital|network|email|finance|money|bank|city|page|one|xin|nu|eu|be|se|no|pt|gr|cz|ro|hu|dk|fi|ch|at|il|qa|kw|gh|tz|ug|th|hk|tw|cfd|cyou|bond|lat|lol|quest|beauty|mom|help|cash|ltd|su|cm|la|nz|ie|lk|np|et|zm|zw|rw|ma"
    // Two-part bare names ("netflix-billing-update.com") use only endings scammers favour, so ordinary words with a stray dot don't count.
    private const val TLD_BARE = "com|net|org|gov|xyz|top|info|link|click|site|online|shop|app|support|help|store|biz|cc|pw|today|fun|world|tech|services|center|cloud|bid|win|loan|date|review|download|monster|sbs|vip|live|club|icu|buzz|work|cam|rest|ly|gl|tk|ml|ga|cf|gq|ru|cn|finance|money|bank|email|page"
    private val URL_FIND = Regex("""((https?://|www\.)[^\s<>"']+|(?<![@\w.-])\b[a-z0-9-]+(\.[a-z0-9-]+)+\.($TLD_ALL)(?![\w@-])(/[^\s<>"']*)?|(?<![@\w.-])\b[a-z0-9-]{2,}\.($TLD_BARE)(?![\w@.-]|\.\w)(/[^\s<>"']*)?|(?<![@\w.-])\b[a-z0-9]{2,}(?:-[a-z0-9]+)+\.($TLD_ALL)(?![\w@.-]|\.\w)(/[^\s<>"']*)?|(?<![@\w.-])\b[a-z0-9-]{3,}\.($TLD_ALL)/[^\s<>"']+)""", RegexOption.IGNORE_CASE)
    /** Where a link in running text ends although no space follows: East Asian punctuation, "…", or a comma before the next link. */
    private val LINK_END = Regex("[，！？、；：（）「」『』【】《》“”‘’…]|。(?![a-z0-9])|,(?=https?://)", RegexOption.IGNORE_CASE)
    private const val MAX_TEXT_CHARS = 20_000
    private const val MAX_URLS = 20
    fun extractUrls(text: String): List<String> =
        mailUrls(text.take(MAX_TEXT_CHARS)).toList()

    /** Scan the complete bounded email body lazily. The mail scanner limits distinct destinations. */
    internal fun mailUrls(text: String): Sequence<String> =
        URL_FIND.findAll(text)
            .map { LINK_END.split(it.value, 2)[0].trimEnd('.', ',', ')', ']', '!', '?') }.filter { it.isNotEmpty() }
            // File names such as "photos.zip" or "clip.mov" are not links unless they have a scheme, www. or a path.
            .filter { u -> val l = u.lowercase(Locale.ROOT); l.startsWith("http") || l.startsWith("www.") || '/' in l || !(l.endsWith(".zip") || l.endsWith(".mov")) }

    private fun logit(p: Float): Float { val c = p.coerceIn(1e-5f, 1 - 1e-5f); return kotlin.math.ln(c / (1 - c)) }
}
