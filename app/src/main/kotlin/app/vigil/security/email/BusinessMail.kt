package app.vigil.security.email

import app.vigil.security.ml.Canon
import app.vigil.security.ml.Proof
import java.text.Normalizer

/**
 * A mailbox can authenticate a domain without authorizing a transfer. Look for concrete
 * instructions in the current message. Neither familiarity nor a reply prefix is evidence alone.
 * Proofs deliberately contain no names, account numbers or other sender-supplied text.
 */
internal object BusinessMail {
    private val accents = Regex("""\p{Mn}+""")
    private val space = Regex("""\s+""")
    private fun fold(text: String) = Normalizer.normalize(Canon.plain(text), Normalizer.Form.NFD).replace(accents, "")
    private fun words(pattern: String) = Regex("""\b(?:$pattern)\b""")
    // "A change to our bank account" and "the wire transfer" describe events, not instructions.
    private fun request(pattern: String) = Regex(
        """(?:^\s*|[:,]\s*|\b(?:please|kindly|(?:can|could|would|will) you|(?:need|want|require) you to|you (?:need to|must|should)|go ahead and|por favor|veuillez|bitte) (?:urgently |immediately |now |also )?)(?:$pattern)\b"""
    )
    private val reply = Regex("""^\s*(?:re|fw|fwd|aw|rv|tr|res|enc)\s*:""")
    private val history = Regex("""^(?:on .{1,240} wrote:|el .{1,240} escribio:|le .{1,240} a ecrit\s*:|em .{1,240} escreveu:|am .{1,240} schrieb .{0,100}:|[- ]*(?:original message|forwarded message|mensaje original|message d'origine|mensagem original|ursprungliche nachricht)[- ]*|begin forwarded message:)$""")
    private val header = Regex("""^(?:from|de|von):.{1,220}@.{1,180}$""")
    private val sent = Regex("""^(?:sent|date|enviado|gesendet|envoye|fecha|data)\s*:""")
    private val boundary = Regex("""[.!?;]+(?:\s+|$)|\b(?:however|but|pero|sin embargo|mais|porem|mas|jedoch|aber)\b""")
    private val advice = words("never|do not (?!call|tell|contact|discuss|inform)|don't (?!call|tell|contact|discuss|inform)|must not|cannot ask|beware|fraudsters?|scammers?|example of|training example|if (?:someone|anyone|you receive)|nunca|no (?:pague|use|transfiera|envie)|estafadores?|ne (?:payez|virez|transferez|faites)|ne jamais|nao (?:pague|transfira|use)|niemals|nicht uberweisen")
    private val selfService = words("your (?:own )?(?:payment|bank|direct deposit|payroll) (?:method|details|information|preferences|settings)|my account settings|your profile|self.service portal|your billing portal|in your (?:account|app)|you (?:have )?(?:changed|updated)|sus datos de pago|tu perfil|votre profil|seu perfil")
    private val ordinary = words("(?:we|i) will (?:pay|transfer|change|update)|i have (?:updated|changed)|we have (?:updated|changed) your|we (?:received|processed)|(?:payment|transfer|update) (?:has been |was )?(?:completed|processed|approved)|usual (?:bank )?account|regular (?:bank )?account|unchanged|have not changed|has not changed|no change to|same (?:bank )?account|account you used last time|already paid|payment received|sin cambios|nao mudaram|n'ont pas change|unverandert")
    private val role = words("ceo|cfo|coo|chief (?:executive|financial|operating) officer|managing director|company president|finance director|director(?:a)? (?:general|financier[oa])|directeur (?:general|financier)|directrice (?:generale|financiere)|diretor(?:a)? (?:geral|financeir[oa])|geschaftsfuhrer(?:in)?|mkurugenzi")
    private val privateRequest = words("keep (?:this|it|the transfer|this matter) (?:strictly )?(?:confidential|private|secret|between us)|between you and me|must (?:remain|stay) confidential|email only|do not (?:tell|call|discuss|contact|inform)|don't (?:tell|call|discuss|contact|inform)|can't (?:talk|take calls)|cannot (?:talk|take calls)|no (?:llames|llame|informes|se lo digas)|manten(?:ga)? (?:esto|el pago) (?:en secreto|confidencial)|ne (?:m'appelez|prevenez|contactez)|gardez (?:cela|ceci) confidentiel|nao (?:ligue|avise|conte)|mantenha (?:isso|isto) em sigilo|nicht anrufen|vertraulich behandeln|usimpigie|usimwambie")
    private val bypass = words("bypass (?:the )?(?:usual |normal )?(?:checks?|controls?|approval|process)|skip (?:the )?(?:usual |normal )?(?:checks?|approval)|without (?:the )?(?:usual |normal )?(?:approval|sign.off)|sin autorizacion|sans autorisation|sem aprovacao|ohne freigabe")
    private val payroll = words("my (?:direct deposit|payroll|paycheck|salary|wages)|mi (?:nomina|salario|deposito directo)|mon salaire|meu salario|mein gehalt")
    private val bank = words("bank(?:ing)? (?:details|account|information|coordinates)|iban|beneficiary|payee|routing number|remittance (?:instructions|details)|(?:payment|wire) (?:details|instructions|account)|cuenta bancaria|datos bancarios|beneficiari[oa]|compte bancaire|coordonnees bancaires|rib|conta bancaria|dados bancarios|bankverbindung|bankkonto|akaunti")
    private val changed = words("(?:new|updated|revised|replacement|alternate|alternative|different|changed|temporary) (?:bank|banking|wire|remittance|payment|beneficiary|account|iban|payee)|(?:bank|banking|account|payment|remittance|wire|beneficiary|payee|iban)(?: details| account| information| instructions)? (?:has |have |were |are )?(?:been )?(?:updated|changed)|(?:changed|switched) (?:our |my |the )?(?:banks?|banking|account)|(?:nuev[oa]s?|actualizad[oa]s?) (?:datos|cuenta|iban|beneficiario)|nouve(?:au|lle)s? (?:coordonnees|compte|rib|iban)|nov[oa]s? (?:dados|conta|iban)|neu(?:e|en|es) (?:bankverbindung|bankkonto|iban)|akaunti mpya")
    private val holder = words("our|my|supplier|vendor|payee|beneficiary")
    private val funds = words("funds|money|payment|wire|virement|pago|fondos|transferencia|pesa")
    private val ignoreOld = words("(?:ignore|disregard|replace|discard|supersede) (?:the |our |all )?(?:previous|old|earlier|prior|original) (?:invoice|account|payment|instructions|bank|details)|ignore (?:la |los )?(?:factura|datos) anteriores?|ignorez (?:nos |les )?(?:anciennes|precedentes)|desconsidere (?:os |a )?(?:dados|conta) anterior(?:es)?")
    private val edit = request("""change|update|redirect|reroute|switch|replace|modify|cambie|cambia|actualice|actualiza|modifiez|changez|altere|atualize|andern sie""")
    private val use = request("""use|follow|utiliza|utilice|usa|usez|utilisez|veuillez utiliser|utilizar|verwenden sie|nutzen sie|tumia""")
    private val transfer = request("""wire|remit|pay|transfer|deposit|settle|send(?= (?:[0-9£€$]|usd|eur|ghs|gbp|kes))|(?:send|process|release|make|arrange|initiate|execute|schedule) (?:me |a |an |the |this |our |all |future |urgent |immediate |outstanding |remaining |bank |wire ){0,5}(?:payment|payments|funds|money|balance|transfer|deposit)|pague|paga|transfiere|transfiera|envie (?:el pago|los fondos)|payez|virez|effectuez (?:un |le )?virement|transfira|faca (?:a |uma )?transferencia|uberweisen sie|lipa|hamisha""")
    private val gift = words("gift ?cards?|gift vouchers?|tarjetas? (?:de )?regalo|cartes? (?:de )?cadeau[x]?|cartoes?[- ]presente|gutscheine?")
    private val buy = request("""buy|purchase|get|pick up|compra|compre|achetez|besorgen sie|kaufen sie""")
    private val codes = Regex("""\b(?:send|share|forward|email|text|envia(?:me)?|envie|envoyez|senden)\b.{0,65}\b(?:codes?|pins?|pictures?|photos?|codigos?|fotos?)\b""")
    private val assignment = words("account|payment|invoice|remittance|salary|deposit|beneficiary|bank|cuenta|compte|conta|konto|akaunti")
    private val amount = Regex("""[\p{Sc}]\s*\d|\b\d[\d,.]*\s*(?:usd|gbp|eur|ghs|kes|dollars?|euros?)\b|\b(?:usd|gbp|eur|ghs|kes)\s*\d""")

    /** Keep inline answers after > quotes. Stop at recognizable reply or forwarding headers. */
    private fun current(raw: String): String {
        val lines = raw.lineSequence().map(String::trim).iterator()
        val out = StringBuilder()
        var from = false
        for (line in lines) {
            if (line.isEmpty() || line.startsWith(">")) continue
            if (history.matches(line) || (from && sent.containsMatchIn(line))) break
            from = header.matches(line)
            if (!from) out.append(line).append(' ')
        }
        return out.toString()
    }

    fun proof(subject: String, body: String, fromName: String = "", replyChanged: Boolean = false,
              familiar: Boolean = false): Proof? {
        val title = fold(subject.take(300))
        val thread = reply.containsMatchIn(title)
        val active = space.replace(current(fold(body.take(60_000))), " ").trim()
        if (thread && active.isEmpty()) return null
        val senderRole = role.containsMatchIn(fold(fromName.take(160))) || role.containsMatchIn(title)
        // Don't reuse an imperative inherited from a quoted subject as a fresh instruction.
        val text = if (thread) active else "$title. $active"
        val parts = boundary.split(text).filter { it.isNotBlank() }.flatMap {
            // Bound the evidence window even for unpunctuated forwards and long mail footers.
            if (it.length <= 450) listOf(it) else it.windowed(450, 330, partialWindows = true)
        }
        for ((i, line) in parts.withIndex()) {
            if (advice.containsMatchIn(line) || selfService.containsMatchIn(line) || ordinary.containsMatchIn(line)) continue
            val money = transfer.containsMatchIn(line)
            val update = edit.containsMatchIn(line)
            val apply = use.containsMatchIn(line)
            val purchase = buy.containsMatchIn(line)
            if (!(money || update || apply || purchase)) continue
            // Only adjacent current instructions may corroborate one another.
            fun nearby(part: String) = if (advice.containsMatchIn(part) || ordinary.containsMatchIn(part) ||
                selfService.containsMatchIn(part)) "" else part
            val before = nearby(parts.getOrNull(i - 1).orEmpty().takeLast(170))
            val after = nearby(parts.getOrNull(i + 1).orEmpty().take(170))
            val frame = "$before $line $after"
            val boss = senderRole || role.containsMatchIn(frame)
            val secret = privateRequest.containsMatchIn(frame)
            val control = bypass.containsMatchIn(frame)
            if (purchase && gift.containsMatchIn(line) && codes.containsMatchIn(frame) && (boss || secret))
                return Proof("giftpay", "A request to buy gift cards and send their codes needs a separate check. Call the person on a number you already have.", true)
            if ((update || money && changed.containsMatchIn(frame)) && payroll.containsMatchIn(line) && (bank.containsMatchIn(frame) || assignment.containsMatchIn(line)))
                return Proof("payroll", "The message asks to redirect pay. Confirm the change with the employee through an existing contact before updating payroll.", true)
            val destination = bank.containsMatchIn(frame) ||
                ("account" in line && (money || ignoreOld.containsMatchIn(frame))) ||
                (money && "banks" in frame)
            val change = changed.containsMatchIn(frame) || ignoreOld.containsMatchIn(frame)
            val changeOurs = update && bank.containsMatchIn(line) && holder.containsMatchIn(line)
            if ((destination && change && (money || apply)) || changeOurs ||
                (thread && replyChanged && money && bank.containsMatchIn(line))) {
                val reason = when {
                    thread -> "A reply redirects payment. Check for a possible conversation takeover."
                    familiar -> "The payment destination changed. A familiar sender’s account can be compromised."
                    else -> "The message asks you to use different payment details."
                }
                return Proof("bankchange", "$reason Call the supplier using a number saved before this message.", true)
            }
            if (money && (control || (boss && (secret || replyChanged)) || (familiar && secret)) &&
                (bank.containsMatchIn(frame) || amount.containsMatchIn(line) ||
                    funds.containsMatchIn(line)))
                return Proof("bec", "The sender asks for a transfer while discouraging normal checks or directing replies elsewhere. Confirm with your organization through a separate channel.", true)
        }
        return null
    }
}
