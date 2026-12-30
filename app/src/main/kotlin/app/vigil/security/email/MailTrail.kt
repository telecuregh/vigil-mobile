package app.vigil.security.email

import app.vigil.security.ml.UrlFeaturizer
import kotlinx.serialization.Serializable
import java.util.Locale

/** The technical lines of an email that show how it traveled. All of them come with the email; nothing is looked up. */
data class MailHeaders(val received: List<String> = emptyList(), val messageId: String = "", val mailer: String = "", val originIp: String = "", val unsubscribe: Boolean = false)

/**
 * The computer that handed the email to the person's mail provider: its IP address and name, as the provider itself wrote them down, and
 * the sending service it belongs to. The provider's own line cannot be forged by the sender; lines below it can. Pure Kotlin.
 */
@Serializable data class MailTrail(val ip: String = "", val host: String = "", val service: String = "", val home: Boolean = false, val idDomain: String = "", val mailer: String = "") {
    companion object {
        private val IP = Regex("""(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])|\[?(?:IPv6:)?((?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F:]{1,40})]?""")
        private val FROM = Regex("""(?i)^\s*from\s+(\S+)\s*(?:\(([^()]*(?:\([^()]*\)[^()]*)*)\))?""")
        /** Services that send for others. Their name proves nothing about the sender; the address and the seal do. */
        private val SERVICES = mapOf("google.com" to "Google", "googlemail.com" to "Google", "outlook.com" to "Microsoft", "protection.outlook.com" to "Microsoft", "hotmail.com" to "Microsoft", "yahoo.com" to "Yahoo", "yahoo.net" to "Yahoo", "icloud.com" to "Apple", "apple.com" to "Apple",
            "amazonses.com" to "Amazon SES", "sendgrid.net" to "SendGrid", "mcsv.net" to "Mailchimp", "mcdlv.net" to "Mailchimp", "rsgsv.net" to "Mailchimp", "mandrillapp.com" to "Mailchimp", "mailgun.net" to "Mailgun", "mailgun.org" to "Mailgun", "sparkpostmail.com" to "SparkPost",
            "mtasv.net" to "Postmark", "mailjet.com" to "Mailjet", "sendinblue.com" to "Brevo", "brevo.com" to "Brevo", "sender-sib.com" to "Brevo", "exacttarget.com" to "Salesforce", "salesforce.com" to "Salesforce", "constantcontact.com" to "Constant Contact", "ccsend.com" to "Constant Contact",
            "hubspotemail.net" to "HubSpot", "klaviyomail.com" to "Klaviyo", "mktomail.com" to "Marketo", "zendesk.com" to "Zendesk", "zoho.com" to "Zoho", "zohomail.com" to "Zoho", "pphosted.com" to "Proofpoint", "ppe-hosted.com" to "Proofpoint", "mimecast.com" to "Mimecast", "messagelabs.com" to "Broadcom",
            "messagingengine.com" to "Fastmail", "protonmail.ch" to "Proton", "proton.me" to "Proton", "secureserver.net" to "GoDaddy", "govdelivery.com" to "GovDelivery", "granicus.com" to "GovDelivery", "sailthru.com" to "Sailthru", "cmail19.com" to "Campaign Monitor", "cmail20.com" to "Campaign Monitor", "createsend.com" to "Campaign Monitor", "gmx.net" to "GMX", "web.de" to "WEB.DE", "mail.ru" to "Mail.ru", "yandex.net" to "Yandex")
        /** Names internet companies give to the connections of homes and phones. Mail of a company never starts there. */
        private val HOME = Regex("""(?i)(?:^|[.-])(?:dyn(?:amic)?|dsl|adsl|vdsl|cable|broadband|bb|pool|ppp(?:oe)?|dial(?:up)?|dhcp|cust(?:omer)?|res(?:idential)?|home|hsd1|fios|ftth|mobile|wireless|gprs|lte|catv)(?:[.-]|\d)""")
        private fun private(ip: String) = ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("127.") || ip.startsWith("169.254.") || Regex("^172\\.(?:1[6-9]|2\\d|3[01])\\.").containsMatchIn(ip) || ip.startsWith("fe80", true) || ip.startsWith("fd", true) || ip.startsWith("fc", true) || ip == "::1"
        private fun ips(s: String) = IP.findAll(s).map { m -> m.groupValues[1].ifEmpty { m.groupValues[2] }.trimEnd(':') }.filter { it.length >= 7 }.toList()

        fun read(h: MailHeaders, auth: String, spf: String): MailTrail {
            // The provider names the address it talked to in its own SPF result.
            val named = Regex("""(?i)(?:client-ip=|designates?\s+|sender ip is\s+|smtp\.remote-ip=)\[?([0-9a-fA-F:.]{7,45})""").find("$spf\n$auth")?.groupValues?.get(1)?.trimEnd('.', ':')
            val lines = h.received.take(12).filter { FROM.containsMatchIn(it) }
            val line = lines.firstOrNull { l -> named != null && named in l } ?: lines.firstOrNull { l -> ips(l.substringBefore(" by ")).any { !private(it) } }
            val ip = named ?: line?.let { l -> ips(l.substringBefore(" by ")).firstOrNull { !private(it) } }.orEmpty()
            // "from said (real.name [ip])": the name in brackets was looked up by the provider, the one in front was typed by the sender.
            val m = line?.let { FROM.find(it) }
            val inside = m?.groupValues?.get(2).orEmpty(); val asked = Regex("""(?i)^\s*([a-z0-9][\w.-]*\.[a-z]{2,})\.?""").find(inside)?.groupValues?.get(1)
            val host = (asked ?: m?.groupValues?.get(1)?.trim('[', ']')?.takeIf { '.' in it && ips(it).isEmpty() && !inside.contains("unknown", true) }).orEmpty().lowercase(Locale.ROOT).trimEnd('.')
            val reg = if (host.isBlank()) "" else UrlFeaturizer.registeredDomain(host)
            val id = h.messageId.substringAfterLast('@', "").trim('>', ' ', '<').lowercase(Locale.ROOT).takeIf { '.' in it && ips(it).isEmpty() }.orEmpty()
            val service = SERVICES[reg].orEmpty()
            return MailTrail(ip, host, service, service.isBlank() && host.isNotBlank() && HOME.containsMatchIn(host), id, h.mailer.take(80))
        }
        fun service(domain: String) = SERVICES[UrlFeaturizer.registeredDomain(domain)].orEmpty()
    }
}
