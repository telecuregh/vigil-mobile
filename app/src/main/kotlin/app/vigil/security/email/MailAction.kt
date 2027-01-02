package app.vigil.security.email

import app.vigil.security.ml.Canon
import app.vigil.security.ml.Proof
import app.vigil.security.ml.UrlFeaturizer
import app.vigil.security.ml.UrlVerdict

/**
 * Relate a current request to the destination supplied with it. A message may
 * have lost its headers in a preview. Missing headers alone never add risk.
 * Only a direct request to disclose a secret is independently high risk here.
 */
internal object MailAction {
    private val paragraph = Regex("""\n[ \t]*\n""")
    private val sentences = Regex("""[.!?;]+(?:\s+|$)|\n|,\s*(?:but|instead|however|pero|mais)\s+""")
    private val blank = Regex("""\s+""")
    private val address = Regex("""(?:https?://|www\.)[^\s<>"']+""")
    private val warning = Regex("""\b(?:never|do not|don't|must not|should not|do not need to|no need to|will not|won't|avoid (?:clicking|following|sending|calling|sharing)|beware|watch out|scammers?|fraudsters?|example of|phishing (?:example|exercise|simulation)|no (?:compartas|envíes|responda|haga|introduzca|facilites)|nunca|jamais|ne .{1,25} pas|não|usitume|usishiriki|لا ترسل|لا تشارك)\b""")
    private val usual = Regex("""\b(?:in (?:your |the )?(?:usual |official )?(?:app|portal)|through (?:your |the )?(?:official|usual)|independently|already (?:have|know)|number (?:printed|on)|type (?:the )?address|check with|using a bookmark)\b""")
    private val direct = Regex("""\b(?:reply (?:to (?:this |the )?(?:message|email) )?with|send (?:us|me)|forward (?:us|me)|email (?:us|me)|share (?:with (?:me|us)|by email)|respond with) (?:the |your |a |new |current |email |login |work |bank |wallet |account |temporary |six[ -]digit ){0,5}(?:otp|pin|passcode|password|security code|verification code|authenticator code|one[ -]time (?:passcode|password|code)|recovery phrase|seed (?:phrase|words)|private key|code (?:you (?:have )?(?:just )?(?:received?|were sent)|sent to your (?:phone|mobile|email)))\b""")
    private val international = Regex("""\b(?:(?:envíame|envíenos|mándame|responda con|responde con) (?:el |su |tu |la )?(?:contraseña|código de (?:verificación|seguridad)|clave de acceso)|(?:envoyez[- ](?:moi|nous)|répondez avec) (?:votre |le )?(?:mot de passe|code de (?:sécurité|vérification))|(?:envie[- ]me|envie para nós|responda com) (?:a |o |sua |seu )?(?:senha|código de verificação)|(?:nitumie|tutumie) (?:nambari ya uthibitisho|nenosiri|msimbo wa uthibitisho)|(?:أرسل|ارسل) (?:لنا |لي )?(?:رمز التحقق|كلمة المرور))\b""")
    private val speaker = Regex("""\b(?:(?:i|we|you|they|he|she) (?:will|would|can|might|may|did|should)|i'll|we'll|asked (?:me|us) to|told (?:me|us) to|(?:someone|anyone) asks you to|how to|you can)\s*$""")
    private val seed = Regex("""\b(?:enter|submit|provide|type|confirm|verify|validate|share) (?:the |your |wallet |secret |12[ -]word |24[ -]word ){0,4}(?:seed (?:phrase|words)|recovery phrase|private key)\b""")
    private val immediate = Regex("""\b(?:urgent\w*|right (?:now|away)|immediately|today|at once|without delay|within \d+ (?:hours?|minutes?)|before (?:midnight|it expires)|otherwise|to (?:prevent|avoid)|permanent(?:ly)?|final (?:reminder|notice)|last chance|ahora|inmediatamente|aujourd'hui|immédiatement|agora)\b""")
    private val callback = Regex("""\b(?:contact|call|phone|text|reach|speak to) (?:us|me|our|the|this|support|customer|an? agent|[+0-9])[^.!?\n]{0,45}\+?\d(?:[ ().-]{0,3}\d){6,14}""")
    private val respond = Regex("""\b(?:respond|reply|email (?:me|us))\b.{0,52}\b(?:with|immediately|now|right away|details|information|code)\b""")
    private val access = Regex("""\b(?:sign(?:ing)?[ -]?in|log(?:ging)?[ -]?in|authenticate|verify|validate|re-?validat\w*|confirm|complete|restore|recover|reactivate|re-enable|reset|unlock|update|secure your|increase (?:your )?(?:quota|storage)|keep (?:your )?access|verifica|confirma|actualiza|inicia sesión|vérifiez|confirmez|connectez-vous|atualize|confirme|verifique)\b""")
    private val service = Regex("""\b(?:password|account|profile|login credentials|mailbox|inbox|messages|storage|quota|authenticator|two[ -]factor|mfa|billing|payment|card|wallet|payroll|direct deposit|paycheck|salary|cuenta|contraseña|compte|messagerie|conta|senha)\b""")
    private val problem = Regex("""\b(?:fail(?:ed|ure)|suspend\w*|expir\w*|declined|losing access|lose access|could not charge|unable to charge|deactivat\w*|interrupt\w*|disable[ds]?|limited|locked|closure|restrict\w*|blocked|exceed\w*|(?:inbox|mailbox|storage|quota) (?:is |almost |nearly ){0,3}full|delayed|on hold|incomplete|out of date|quarantine|flagged|pending funds|reset the (?:authenticator|two[ -]factor)|unusual|unrecogni[sz]ed|paused|unblock|unauthori[sz]ed|suspicious|unsuccessful|suspendid[ao]|bloquead[ao]|caduca|bloqué|suspendu|suspensa)\b""")
    private val tax = Regex("""\b(?:tax refund|tax rebate|tax return|tax credit|refund|payroll|salary|direct deposit|paycheck|onboarding|job offer)\b""")
    private val identity = Regex("""\b(?:bank|banking|account|payment|deposit|personal|routing|identity|card) (?:number|details|information|data)|\b(?:your identity|your iban|your ssn)\b""")
    private val failure = Regex("""\b(?:fee|duty|charge|payment) (?:of [^\s]{1,20} )?(?:is |will be )?(?:needed|required|due)\b""")
    private val job = Regex("""\b(?:application|onboarding|welcome aboard|job|interview|hired|employment|recruiter|new role|position|your cv|your resume)\b""")
    private val equipment = Regex("""\b(?:buy|purchase|pay for|order)\b.{0,40}\b(?:equipment|supplies|uniform|laptop|software)\b""")
    private val reimburse = Regex("""\b(?:reimburs\w*|repay\w*|pay you back|refunded)\b""")
    private val recovery = Regex("""\b(?:wallet|exchange account|withdrawal request|private key|seed phrase|recovery phrase|crypto(?:currency)?|bitcoin)\b""")
    private val recoveryAction = Regex("""\b(?:credentials?|re-?verif\w*|confirm your|secure your|restore access|cancel the request|release the deposit)\b""")
    private val deadline = Regex("""\b(?:by (?:tomorrow|\w{3,9} \d{1,2})|within \d+ days?|(?:extra|additional|late) (?:charges?|penalt(?:y|ies)|fees?)|due (?:now|today|by))\b""")
    private val documents = Regex("""\b(?:id|passport|identity card|national id)\b""")
    private val ask = Regex("""\b(?:send|submit|give|provide|email|attach|upload)\b""")
    private val voice = Regex("""\b(?:voice ?mail|audio message|voice (?:recording|message)|missed call|incoming fax|fax (?:document|message|attachment)|mensaje de voz|messagerie vocale)\b""")
    private val media = Regex("""\b(?:listen|hear|retrieve|play|open|access|download)\b""")
    private val document = Regex("""\b(?:(?:shared|protected|confidential|encrypted) (?:file|folder|document)|shared (?:a |the )?(?:file|folder|document)|document (?:has been |was )?shared|file invitation)\b""")
    private val fileAsk = Regex("""\b(?:open|view|download|read|unlock|access|review|sign[ -]?in)\b""")
    private val packageHold = Regex("""\b(?:delivery|parcel|shipment|package|customs|courier|paquete|envío|colis|livraison|encomenda)\b""")
    private val deliveryAction = Regex("""\b(?:pay|settle|confirm|provide|update|verify|correct|pague|confirma|actualiza|payez|confirmez|atualize)\b.{0,42}\b(?:fee|tax|duty|duties|charge|postage|address|details|dirección|tasa|adresse|frais|taxa|endereço)\b""")
    private val charge = Regex("""\b(?:charged|debited|purchase|transaction|payment|charges?|order|subscription|renewal|renewed)\b""")
    private val dispute = Regex("""\b(?:dispute|reverse|cancel (?:the |this |a )?(?:payment|charge|purchase|order)|did not (?:make|authori[sz]e|order)|don't recogni[sz]e|unauthori[sz]ed)\b""")
    private val invoice = Regex("""\b(?:past due|unpaid|overdue|outstanding (?:invoice|balance|bill)|late (?:fees?|charges?)|collections?|penalt(?:y|ies))\b""")
    private val pay = Regex("""\b(?:pay|settle|remit|transfer|clear (?:your|the) balance|make (?:a |the |your )?payment)\b""")
    private val reward = Regex("""\b(?:prize|winner|winnings|jackpot|lottery|won|loyalty points|selected to receive|gift card|premio|gagné|prêmio)\b""")
    private val collect = Regex("""\b(?:claim|redeem|collect|confirm your details|receive (?:your|the) (?:prize|reward|gift)|reclama|réclamez|resgate)\b""")
    private val limited = Regex("""\b(?:limit(?:ed)?|expir\w*|deadline|lose|forfeit|remaining|last day|before .{1,32}(?:deleted|removed|revoked|withdrawn))\b""")
    private val qr = Regex("""\b(?:scan|escan[ée]\w*|scannez|escaneie)\b.{0,30}\bqr(?:[ -]?code)?\b""")

    private val credentials = Regex("""\b(?:sign[ -]?in|log[ -]?in|password|credentials?|mfa|2fa|one[ -]time (?:code|password)|verification code|security code|código de (?:seguridad|verificación)|code de vérification)\b""")
    private val authenticationChange = Regex("""\b(?:refresh\w*|reset|reinstate|re-?enable|restore|recover|re-?activate|confirm(?:ing)? your identity|validate your identity|confirma tu identidad|réactivez|réinitialisez)\b""")
    private val approval = Regex("""\b(?:approv\w*|confirm\w*|verify|validat\w*|release|cancel|reverse|autoriza|confirma)\b""")
    private val transaction = Regex("""\b(?:withdrawal|deposit|transfer|transaction|account activity|recent activity|retiro|depósito|transferencia|transacción)\b""")
    private val corrected = Regex("""\b(?:updat\w*|correct\w*|renew\w*|replac\w*)\b.{0,28}\b(?:payment|billing|card)\b|\b(?:payment|billing|card)\b.{0,28}\b(?:corrected|updated|replaced)\b""")
    private val form = Regex("""\b(?:complete|submit|fill (?:out|in)|return|sign)\b.{0,32}\b(?:form|application)\b""")
    private val refund = Regex("""\b(?:refund|tax rebate|tax credit|reembolso|remboursement)\b""")
    private val responseDeadline = Regex("""\b(?:before|by|until|within)\s+(?:\d{1,2}\b|[a-z]{3,10} \d{1,2}\b|tomorrow|one (?:hour|day)|midnight)""")
    // An instruction to bypass verification can look like a safety warning.
    // Keep it only when a second, nearby action contradicts the advice.
    private val codeMention = Regex("""\b(?:verification|login|security|sign[ -]?in|authenticator|one[ -]time) (?:code|passcode)|\botp\b""")
    private val conditionalShare = Regex("""\b(?:do not|don't|never) (?:share|send|provide|give)\b.{0,50}\b(?:unless|except)\b.{0,90}\b(?:confirm|send|provide|share|give|enter)\b""")
    private val veto = Regex("""\b(?:do not|don't|cannot|can't) (?:call|phone|contact)\b.{0,70}\b(?:reply|email|text|respond)\b""")
    private val assignment = Regex("""\b(?:urgent (?:task|favor|favour|assignment)|discreet\w*|confidential\w*|once (?:it|this) is done|after (?:it|this) is done|keep (?:it|this) private)\b""")
    private val disputeCondition = Regex("""\bif you (?:do not|don't|did not|didn't) (?:recogni[sz]e|authori[sz]e|make)\b.{0,90}\b(?:respond|reply|call|contact|click|follow)\b""")
    private val suspension = Regex("""\b(?:paused|stopped|suspended|terminated|deactivated|disabled|restricted|blocked)\b""")
    private val specificMedia = Regex("""\b(?:play|listen to|hear|retrieve|download|open|access|escucha|écoutez)\b.{0,38}\b(?:recording|voice ?mail|audio|fax|mensaje de voz|message vocal)\b""")

    fun check(subject: String, body: String, links: Map<String, UrlVerdict>,
              anchors: List<Pair<String,String>>, verified: Boolean, site: String): Proof? {
        val fresh = SenderVerification.currentText(body.take(40_000))
        val text = Canon.plain(subject.take(320) + ". " + fresh)
        val external = links.filterValues { v ->
            !verified || site.isBlank() || v.hosts.any { UrlFeaturizer.linkSite(it) != site } ||
                UrlFeaturizer.sharedHost(v.host) || !v.safe
        }.keys.mapTo(hashSetOf()) { it.lowercase(java.util.Locale.ROOT).trimEnd('.', ',', ';', ')') }
        // For HTML-only buttons the label may be all the text provider APIs returned.
        val buttons = anchors.take(30).filter { it.first.lowercase(java.util.Locale.ROOT) in external }
            .map { Canon.plain(it.second).trim() }.filter { it.length >= 5 }
        var review: Proof? = null
        for (block in paragraph.splitToSequence(text).take(64)) {
            val prior = ArrayDeque<String>()
            for (raw in sentences.splitToSequence(block).take(100)) {
                val line = blank.replace(raw, " ").trim()
                if (line.isEmpty()) continue
                if (line.length > 620 || usual.containsMatchIn(line) ||
                    warning.containsMatchIn(line) && !conditionalShare.containsMatchIn(line) &&
                    !veto.containsMatchIn(line) && !disputeCondition.containsMatchIn(line)) {
                    prior.clear()
                    continue
                }
                var link = false
                val clean = address.replace(line) { m ->
                    if (m.value.trimEnd('.', ',', ';', ')') in external) link = true
                    " "
                }
                if (listOf(direct, international).any { pattern -> pattern.findAll(clean).any {
                        !speaker.containsMatchIn(clean.take(it.range.first))
                    } }) return Proof("mailsecret", "Asks you to send a password, code or recovery secret by email. Keep it private.", true)
                val context = (prior + clean).joinToString(" ")
                if (prior.size == 3) prior.removeFirst()
                prior.addLast(clean)
                val routed = link || buttons.any { clean.contains(it) }
                val reply = respond.containsMatchIn(clean) || callback.containsMatchIn(clean)
                val scan = qr.containsMatchIn(clean)
                if (!routed && !reply && !scan) continue
                val urgent = immediate.containsMatchIn(context)
                if (seed.findAll(context).any { !speaker.containsMatchIn(context.take(it.range.first)) })
                    return Proof("mailsecret", "Asks for a wallet recovery secret using a supplied contact or link. Keep the secret offline.", true)
                if (review != null) continue
                val challenge = service.containsMatchIn(context) && problem.containsMatchIn(context)
                val confirm = approval.containsMatchIn(context)
                val change = authenticationChange.containsMatchIn(context)
                val deadlineGiven = responseDeadline.containsMatchIn(context)
                val reason = when {
                    scan && (challenge || access.containsMatchIn(context) && urgent) ->
                        "An account request directs you to scan a QR code. Open your usual app independently."
                    veto.containsMatchIn(context) && assignment.containsMatchIn(context) &&
                        (routed || reply && urgent) ->
                        "An assignment discourages a call and directs you to a link or an urgent reply. Confirm with the person separately."
                    conditionalShare.containsMatchIn(context) && (codeMention.containsMatchIn(context) || challenge) ->
                        "A message makes an exception to a warning about sharing codes. Keep your codes private and check the request independently."
                    credentials.containsMatchIn(context) && change && (urgent || reply || deadlineGiven || challenge) ->
                        "A sign-in or recovery request directs you to a supplied contact or link. Check account security in your usual app."
                    transaction.containsMatchIn(context) && confirm &&
                        (credentials.containsMatchIn(context) || reply && (urgent || recovery.containsMatchIn(context))) ->
                        "A message asks you to confirm a transaction through a supplied contact or link. Check activity directly in your account."
                    challenge && corrected.containsMatchIn(context) && (reply || urgent || deadlineGiven || suspension.containsMatchIn(context)) ->
                        "A billing problem directs you to change payment details. Open the provider’s app independently."
                    refund.containsMatchIn(context) && form.containsMatchIn(context) && (reply || urgent || deadlineGiven) ->
                        "A refund offer asks you to complete a form. Confirm the refund directly with the organization."
                    job.containsMatchIn(context) && equipment.containsMatchIn(context) && reimburse.containsMatchIn(context) ->
                        "A job offer asks you to buy equipment and promises reimbursement. Verify the employer before spending money."
                    recovery.containsMatchIn(context) && recoveryAction.containsMatchIn(context) && (urgent || deadlineGiven || reply || problem.containsMatchIn(context)) ->
                        "A wallet or recovery request directs you to a supplied contact or link. Open your wallet independently."
                    job.containsMatchIn(context) && documents.containsMatchIn(context) &&
                        ask.containsMatchIn(context) && identity.containsMatchIn(context) ->
                        "A hiring message asks for identification and financial details. Verify the employer before sharing either."
                    tax.containsMatchIn(context) && identity.containsMatchIn(context) &&
                        (access.containsMatchIn(context) || urgent || reply) ->
                        "A payroll, hiring or refund message asks for personal or bank details. Verify the request independently."
                    voice.containsMatchIn(context) && media.containsMatchIn(context) &&
                        (access.containsMatchIn(context) || urgent || limited.containsMatchIn(context) ||
                            !verified && specificMedia.containsMatchIn(context)) ->
                        "A message directs you to open a voicemail or fax. Check your usual service directly."
                    document.containsMatchIn(context) && fileAsk.containsMatchIn(context) &&
                        (limited.containsMatchIn(context) && (urgent || access.containsMatchIn(context)) ||
                            "password" in context && ("enter" in context || "provide" in context)) ->
                        "A file invitation adds time pressure or asks for a password. Check your file service directly."
                    packageHold.containsMatchIn(context) && (deliveryAction.containsMatchIn(context) || failure.containsMatchIn(context)) &&
                        (problem.containsMatchIn(context) || urgent || "customs" in context || "reschedule" in context) ->
                        "A delivery message directs you to pay or confirm an address. Check the shipment directly with the carrier."
                    invoice.containsMatchIn(context) && (pay.containsMatchIn(context) || failure.containsMatchIn(context)) &&
                        (urgent || deadline.containsMatchIn(context)) ->
                        "An overdue bill directs you to pay under pressure. Check the balance with your provider."
                    charge.containsMatchIn(context) && dispute.containsMatchIn(context) &&
                        (urgent || deadlineGiven || "before " in context || "dispute" in context || "reverse" in context) ->
                        "A charge notice directs you to a supplied contact or link for a dispute. Check the transaction with your bank."
                    reward.containsMatchIn(context) && collect.containsMatchIn(context) && (urgent || reply || limited.containsMatchIn(context)) ->
                        "A prize offer asks you to act through a supplied contact or link. Verify the offer independently."
                    challenge && (access.containsMatchIn(context) || urgent && (reply || identity.containsMatchIn(context))) ->
                        "An account or billing problem directs you to a supplied contact or link. Check through the service you normally use."
                    else -> null
                }
                if (reason != null) review = Proof("accountrequest", reason, false)
            }
        }
        return review
    }
}
