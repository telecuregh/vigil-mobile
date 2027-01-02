package app.vigil.security.email

import app.vigil.security.ml.UrlFeaturizer
import app.vigil.security.ml.UrlRedirects

/**
 * Compares the web address an email shows with the one its link opens.
 *
 * Newsletters send every click through a counter first ("click.example.com/?url=..."), so a different first site is not
 * always a trick. But anyone can add "?url=https://www.paypal.com/" to a phishing link, so what the link says about itself
 * only counts as far as the sender can be trusted.
 */
internal object LinkText {
    /** [DETOUR]: a weak clue, common in honest mail. [MISMATCH]: the text and the link name different sites. */
    enum class Verdict { SAME, DETOUR, MISMATCH }

    /**
     * @param shown the site in the text, @param opens the site the link opens first ("" when it can't be told)
     * @param sender the sender's own site. Most newsletters count clicks on a page that does not say where it goes on to.
     */
    fun judge(shown: String, opens: String, href: String, safe: Boolean, senderClean: Boolean, vouched: Boolean, sender: String = ""): Verdict {
        val site = UrlFeaturizer.linkSite(shown)
        val destination = UrlFeaturizer.linkSite(opens)
        if (site.isNotEmpty() && site == destination) return Verdict.SAME
        // A different tenant cannot vouch for what the displayed site would open.
        if (UrlFeaturizer.sharedHost(shown) && UrlFeaturizer.sharedHost(opens) &&
            UrlFeaturizer.registeredDomain(shown) == UrlFeaturizer.registeredDomain(opens)) return Verdict.MISMATCH
        if (safe && senderClean && sender.isNotEmpty() && opens.isNotEmpty() && UrlRedirects.forwards(href).isEmpty()) {
            // A confirmed sender that shows its own address or a small site's one borrows nobody's name.
            if (site == sender || !UrlFeaturizer.isAllowlisted(UrlFeaturizer.parse(shown))) return Verdict.DETOUR
            if (vouched && destination == sender) return Verdict.DETOUR
        }
        // Only a parameter made for sending people on counts, not an address placed anywhere in the link.
        if (!safe || UrlRedirects.forwards(href).none { UrlFeaturizer.linkSite(it) == site }) return Verdict.MISMATCH
        if (vouched || UrlRedirects.carrier(href)) return Verdict.SAME
        // A well-known name is what a phishing mail would show. Without a sender the mail server confirmed, don't take its word.
        return if (UrlFeaturizer.isAllowlisted(UrlFeaturizer.parse(shown)) && !senderClean) Verdict.MISMATCH else Verdict.DETOUR
    }
}
