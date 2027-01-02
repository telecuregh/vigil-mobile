package app.vigil.security.ai

import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.ScamReasoner
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.ml.UrlFeaturizer
import java.text.Normalizer
import java.util.Locale

/**
 * Request patterns observed in IMC reports. Redactions in those reports
 * must never count as an action, a link or a sender. No training or network here.
 * A topic, a reason to act and an instruction must occur in one short passage.
 */
internal object InternationalRequest {
    private val marks = Regex("""[\p{M}\p{Cf}]""")
    private val urls = Regex("""(?:https?://|www\.)\S+|\b[\w-]+\.[a-z]{2,}(?:/\S*)?""")
    private val caution = Regex("""\b(?:nunca|jamas|no (?:pulse|haga clic|acceda|abra|pague|comparta|responda)|fraudes?|estafas?|suplantacion|phishing|nooit|niet betalen|oplichting|fraude|pas op|klik niet|betaal niet|niet klikken|ter informatie|ne (?:cliquez|repondez|payez|communiquez) (?:jamais|pas)|arnaques?|hameconnage|jamais|betrug|warnung|niemals|nicht (?:anklicken|klicken|bezahlen|offnen)|truff[ae]|non (?:cliccare|rispondere|aprire|pagare)|beware|never|scammers?|do not (?:click|pay|share)|don.t click)\b""")
    private val independent = Regex("""\b(?:app oficial|aplicacion oficial|pagina oficial|zelf inloggen|officiele app|via de app|application officielle|site officiel|offizielle[nr]? app|app ufficiale|sito ufficiale|official (?:website|app)|back of your card)\b""")

    private const val ACCOUNT = "An account warning asks you to act. Check the account in the official app."
    private const val DELIVERY = "A delivery problem comes with a request for action. Check the carrier directly."
    private const val PAYMENT = "A debt or refund notice asks you to act. Check with the agency independently."

    private val spaces = Regex("""\s+""")
    private const val FINE = "A penalty notice asks you to pay or open a link. Check with the issuing agency directly."
    private const val HEALTH = "A health card notice links to an unfamiliar site. Check with the health service directly."

    private class Pattern(val note: String, topic: String, pressure: String, request: String) {
        private val signs = listOf(topic, pressure, request).map { Regex("""\b(?:$it)\b""") }

        // Match full words before checking proximity. A cut through a word must
        // not create a new verb, and one phrase must not supply two signs.
        fun matches(words: String): Boolean {
            val topic = signs[0].findAll(words).take(12).map { it.range }.toList()
            if (topic.isEmpty()) return false
            val pressure = signs[1].findAll(words).take(12).map { it.range }.toList()
            if (pressure.isEmpty()) return false
            fun separate(a: IntRange, b: IntRange) = a.last < b.first || b.last < a.first
            return signs[2].findAll(words).take(12).any { action ->
                val c = action.range
                topic.any { a -> separate(a, c) && pressure.any { b ->
                    separate(a, b) && separate(b, c) &&
                        maxOf(a.last, b.last, c.last) - minOf(a.first, b.first, c.first) < 300
                } }
            }
        }
    }

    // A notice of renewal or a change of address can be routine. These checks
    // require an unrelated destination in the same passage as all three signs.
    private val linked = listOf(
        Pattern(HEALTH, "carte vitale|assurance maladie|ameli",
            "expiration|expire|expiree|nouvelle|renouvellement|reste[rz] couvert[e]?|fin de droits",
            "demande|formulaire|renouvele[rz]|renouvellement|mettre a jour|mettez a jour|remplir|cliquez|commandez|via (?:ce|le) lien|rendez[ -]vous sur"),
        Pattern(FINE, "antai|contravention|amende",
            "infraction|retard|impayee?|majoration|dernier rappel|non reglee?",
            "paiement|regle[rz]|paye[rz]|regularise[rz]|consulte[rz]|accede[rz]|conteste[rz]"),
        Pattern(DELIVERY, "colis|livraison|chronopost|la poste",
            "adresse|point relais|relais|frais|reprogrammation|en attente|n.a pas pu|ne peut pas",
            "(?:mettre|mettez) a jour|modifie[rz]|confirme[rz]|choisi[rs]|choisissez|suivre|suivez|clique[rz]|reprogramme[rz]|regle[rz]|complete[rz]")
    )

    private val patterns = listOf(
        Pattern(ACCOUNT, "cuenta|tarjeta|sesion|banca|banco|bancari[oa]|dispositivo|acceso|cargo|usuario|sistema de seguridad",
            "deshabilitad[oa]|no podra utilizar|bloquead[oa]|suspendid[oa]|restringid[oa]|limitad[oa]|desactivad[oa]|no (?:lo )?reconoce|no (?:lo )?ha (?:sido|autorizado)|no autorizado|nuevo dispositivo|inmediatamente|urgente|temporalmente",
            "verifique|verifica|confirme|confirma|active|activar|reactive|reactivar|actualice|cancele|anule|acceda|pulse|haga clic|siga (?:el enlace|los pasos)|verificar|accede|acceder|desbloquear|activar ahora|entra aqui"),
        Pattern(DELIVERY, "paquete|envio|aduanas?|entrega",
            "no se ha podido|no ha podido|no puede|no ser[a]? entregad[oa]|pendiente|retenid[oa]|no se han pagado|list[oa] para la entrega|sin pagar|falta|impago|tasas|incomplet[ao]|incorrect[ao]",
            "confirme|confirma|pague|pagar|abone|actualice|actualiza|complete|verifique|pulse|haga clic"),
        Pattern(PAYMENT, "agencia tributaria|impuestos|hacienda|seguridad social",
            "reembolso|devolucion|importe pendiente|deuda",
            "pulse|haga clic|acceda|confirme|actualice|introduzca|complete|solicite|en el siguiente enlace"),
        Pattern(ACCOUNT, "betaalpas|bankpas|rekening|bankrekening|bankieren|pinpas|bankieren app|mobiel bankieren",
            "blokkade|geblokkeerd|verloopt|vervalt|vervallen|verouderd|geblokkeerde|voorkom|zone geplaatst|verlopen|wordt stopgezet",
            "vraag|aanvragen|vernieuw|verleng|activeren|activeer|klik|bevestig|verifieer|verifieren|opnieuw registreren|opnieuw beveiligen|op de link"),
        Pattern(PAYMENT, "schuld|belastingdienst|deurwaarder|vordering|openstaande bedrag",
            "beslagprocedure|beslag|aanmaning|herinneringen|voorkomen|voorkom|vandaag|direct",
            "betaal|betalen|voldoen|maak over|klik|via ideal"),
        Pattern(DELIVERY, "pakket|zending|levering|postnl",
            "verzendkosten|invoerrechten|onvolledig|onjuist|vastgehouden|douane",
            "betaal|betalen|voldoen|bevestig|klik|wijzig"),
        Pattern(ACCOUNT, "pan card|kyc|bank account|banking|debit card|credit card",
            "blocked|suspended|locked|expired|deactivated|restricted|disabled",
            "verify|update|reactivate|click|follow the link|complete your kyc"),
        Pattern(ACCOUNT, "compte|carte|paiement|facture",
            "bloque[e]?|suspendu[e]?|desactive[e]?|restreint[e]?|echec|erreur|refuse[e]?|impaye[e]?|raisons de securite",
            "confirmer|confirmez|verifier|verifiez|mettre a jour|actualiser|suivez le lien|cliquez|reactiver"),
        Pattern(DELIVERY, "colis|livraison|envoi",
            "affranchissement|erreur|bloque|retenu|frais de douane|echec|incomplete|adresse incorrecte",
            "payer|regler|confirmer|completer|suivez|cliquez|reprogrammer|mettre a jour"),
        Pattern(FINE, "antai|contravention|amende",
            "infraction|dernier rappel|impayee|majoration|retard",
            "regler|payer|cliquez|rendez vous sur|consulter (?:ici|sur|le lien)|suivez"),
        Pattern(ACCOUNT, "konto|bankkonto|karte|online banking|zugang|kreditkarte",
            "gesperrt|deaktiviert|eingeschrankt|sperrung|ungewohnliche|unbefugte|abgelaufen",
            "bestatigen|uberprufen|klicken|verifizieren|aktualisieren|entsperren"),
        Pattern(DELIVERY, "paket|sendung|lieferung",
            "angehalten|zollgebuhren|nicht bezahlt|erhoben|fehlgeschlagen|unvollstandig|nicht zugestellt",
            "bezahlen|zahlen sie|bestatigen|klicken|uberprufen|aktualisieren"),
        Pattern(ACCOUNT, "accesso|account|conto|carta|utenz[ae]|dispositivo",
            "sospes[oa]|non autorizzato|non sei tu|blocc[oa]|nuovo dispositivo|mancata sicurezza|anomalia|non riconosci",
            "seguire|segui|sblocco|accedere|verificare|confermare|clicca|cliccare|al link|istruzioni qui"),
        Pattern(DELIVERY, "pacco|consegna|spedizione",
            "trattenut[oa]|bloccato|mancato pagamento|incompleto|doganali|non pagat[oa]",
            "pagare|paga|confermare|aggiorna|clicca|seguire|accedere")
    )

    private fun words(text: String) = Normalizer.normalize(text, Normalizer.Form.NFKD).lowercase(Locale.ROOT)
        .replace(marks, "").replace(urls, " ").replace(spaces, " ")

    fun review(text: String): String? {
        if (text.length !in 24..1200) return null
        val prose = words(text)
        if (caution.containsMatchIn(prose) || independent.containsMatchIn(prose)) return null
        patterns.firstOrNull { it.matches(prose) }?.let { return it.note }
        if (linked.none { it.matches(prose) }) return null
        // Only count instructions before the next link. A later unrelated
        // signature following an official link must not change the outcome.
        var start = 0
        for (url in ScamAnalyzer.extractUrls(text).take(12)) {
            val at = text.indexOf(url, start)
            if (at < 0) break
            val lead = text.substring(start, at)
            start = at + url.length
            val p = UrlFeaturizer.parse(url)
            if (p.host.isBlank() || UrlFeaturizer.isAllowlisted(p) || UrlAnalyzer.isPrivateHost(p.host) ||
                ScamReasoner.isGovHost(p.host)) continue
            val normalized = words(lead)
            val passage = if (normalized.length > 300) normalized.takeLast(300).substringAfter(' ', "") else normalized
            linked.firstOrNull { it.matches(passage) }?.let { return it.note }
        }
        return null
    }
}
