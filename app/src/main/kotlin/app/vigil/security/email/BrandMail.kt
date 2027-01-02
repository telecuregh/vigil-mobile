package app.vigil.security.email

import app.vigil.security.ml.Brand
import app.vigil.security.ml.BrandList
import app.vigil.security.ml.UrlFeaturizer
import java.util.Locale

/**
 * Sender names are compared separately from websites. Exact official sending domains
 * can explain a brand difference. They do not confer a reputation tier or grant
 * permission to trust a link, a hosted document, a Reply-To address or an instruction.
 * Public sources and scope are recorded in docs/BRAND-MAIL-208.md.
 */
internal object BrandMail {
    data class Match(val company: String, val domain: String, val source: String)

    private val aliases = buildMap<String, Match> {
        fun add(company: String, source: String, names: String) {
            for (host in names.split(' ')) check(put(host, Match(company, host, source)) == null)
        }
        add("Microsoft", "support.microsoft.com", "accountprotection.microsoft.com")
        add("PayPal", "paypal.com", "paypal.com")
        add("Meta", "facebook.com", "facebookmail.com em.facebookmail.com business.fb.com support.facebook.com fb.com meta.com account.meta.com internal.metamail.com go.metamail.com global.metamail.com mediapartnerships.fb.com")
        add("Coinbase", "help.coinbase.com", "coinbase.com updates.coinbase.com info.coinbase.com cb.mail.coinbase.com")
        add("Netflix", "help.netflix.com", "netflix.com account.netflix.com join.netflix.com mailer.netflix.com members.netflix.com partner.netflix.com rewards.netflix.com")
        add("Dropbox", "help.dropbox.com", "dropbox.com dropboxmail.com em-s.dropbox.com em.dropbox.com txn.dropbox.com dropboxteam.com dropboxpartners.com dropbox.zendesk.com")
        add("Airbnb", "airbnb.com", "airbnb.com support-email.airbnb.com supportmessaging.airbnb.com airbnb.zendesk.com e.airbnb.com email-support.airbnb.com ext.airbnb.com guest.airbnb.com host.airbnb.com onboarding.airbnb.com outreach.airbnb.com research.airbnb.com")
        add("Shopify", "help.shopify.com", "shopify.com email.shopify.com em.shopify.com shopify-billpay.melio.com")
        add("OpenAI", "help.openai.com", "openai.com c-openai.com ads.openai.com email.openai.com mail.openai.com sales.openai.com tm.openai.com tm1.openai.com")
        add("Chime", "help.chime.com", "chime.com")
        add("Revolut", "help.revolut.com", "revolut.com")
        add("Stripe", "support.stripe.com", "stripe.com")
        add("Creative Fabrica", "help.creativefabrica.com", "creativefabrica.com")
    }

    // These are for mail comparison only. Do not add a payment vendor or a help-desk
    // provider to BrandList.sites or to the allowlist used by the browser.
    private val special = listOf(
        Brand("Shopify", "shopify", setOf("shopify.com")),
        Brand("OpenAI", "openai|open ai|chatgpt|chat gpt", setOf("openai.com","chatgpt.com")),
        Brand("Stripe", "stripe", setOf("stripe.com")),
        Brand("Creative Fabrica", "creative ?fabrica", setOf("creativefabrica.com"))
    )

    private val roles = setOf("billing", "team", "support", "accounts", "account", "security", "payments", "service")
    private val split = Regex("""[^\p{L}\p{N}]+""")

    fun named(name: String): Brand? {
        if (name.isBlank() || name.length > 120) return null
        val plain = name.trim().lowercase(Locale.ROOT)
        return special.firstOrNull {
            it.mentioned(plain) && it.without(plain).split(split).all { w -> w.isBlank() || w in roles }
        } ?: BrandList.named(name)
    }

    fun exact(host: String): Match? = aliases[host.lowercase(Locale.ROOT)]

    fun represents(brand: Brand, domain: String): Boolean {
        val h = domain.lowercase(Locale.ROOT)
        val listed = exact(h)
        if (listed != null) return listed.company == brand.label ||
            listed.company == "Meta" && brand.label in setOf("Facebook","Instagram","WhatsApp")
        if (EmailScanner.publicMailbox(h)) return false
        return brand.owns(h) && !UrlFeaturizer.sharedHost(h)
    }

    fun find(from: String, address: String): Match? {
        if (from.length > 512 || from.count { it == '@' } != 1 || from.any { it in "\r\n;," } ||
            !address.contains('@') || address.startsWith('@') || address.any { it.isWhitespace() }) return null
        if (!from.trim().equals(address, true) && !from.trim().endsWith("<" + address + ">", true)) return null
        val h = address.substringAfter('@').lowercase(Locale.ROOT)
        exact(h)?.let { return it }
        // A registered web domain is useful context, not a directory of corporate employees.
        if (EmailScanner.publicMailbox(h) || UrlFeaturizer.sharedHost(h)) return null
        return BrandList.primaryName(h)?.let { Match(it, h, "") }
    }
}
