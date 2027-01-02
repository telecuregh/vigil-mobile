package app.vigil.security.identity

import org.jsoup.Jsoup
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.TimeUnit

class AdNoticeTest {
    private fun risk(text: String) = AdNotice.strongest(AppNotice.review(text)).first
    @Test fun explicitSaleRequiresItsOwnAffirmativeDefault() {
        for (text in listOf(
            "The sale of your personal information is turned on by default.",
            "By default, we sell your personal data to third parties.",
            "Your personal data is sold to advertisers by default.",
            "Allow sale of my personal data: On by default",
            "Sell my personal information: On (default)",
            "Sale of personal data defaults to enabled.",
            "You are automatically opted in to the sale of your personal information.",
            "We sell your data by default unless you opt out.",
            "Por defecto, vendemos tus datos personales.",
            "La venta de sus datos personales está activada de forma predeterminada."
        )) {
            assertEquals(text, AdNotice.Risk.DEFAULT_SALE, risk(text))
            assertEquals(text, AdNotice.Risk.DEFAULT_SALE to text, AdNotice.sales(AppNotice.review(text)))
        }
    }

    @Test fun disabledOppositeOrBundledControlsCannotProveDefaultSale() {
        for (text in listOf(
            "Sale of personal data is switched off by default.",
            "Sale of your personal information: Off (default)",
            "Allow sale of my personal data is not enabled by default.",
            "Do Not Sell My Personal Information is on by default.",
            "Opt out of the sale of my personal information is on by default.",
            "Sale or sharing of personal information is enabled by default.",
            "Sale of personal data and personalized ads are enabled by default.",
            "We sell or share your data by default.",
            "Personalized ads are on by default. We do not sell your personal data.",
            "Sharing personal data is enabled by default for sale notifications.",
            "We share your personal information when we sell products.",
            "Is the sale of my personal data enabled by default?",
            "No vendemos tus datos personales por defecto.",
            "La venta de sus datos personales está desactivada por defecto."
        )) {
            val sale = AdNotice.sales(AppNotice.review(text))?.first
            assertTrue(text, sale == null || sale == AdNotice.Risk.SALE_CHOICE)
        }
        assertEquals(AdNotice.Risk.NONE, risk("Your personal data is not sold by default."))
        assertEquals(AdNotice.Risk.NONE, risk("La venta de tus datos personales está desactivada por defecto."))
        assertEquals(AdNotice.Risk.AD_SHARING, risk("We share your data with advertising partners."))
        assertEquals(AdNotice.Risk.AD_SHARING, risk("Compartimos tus datos personales para publicidad personalizada."))
        assertEquals(AdNotice.Risk.SALE_CHOICE, risk("Puedes oponerte a la venta de tus datos personales."))
        assertEquals(AdNotice.Risk.SALE, risk("Podemos vender tus datos personales."))
    }

    @Test fun saleReviewIsIndependentOfAdRankingAndReturnsOriginalWording() {
        val ads = "Personalized ads are enabled by default."
        val choice = "You can opt out of the sale of personal information."
        val disclosure = "We may sell your personal information."
        val enabled = "We sell your personal data by default."
        val hits = AppNotice.review("$ads $disclosure $choice")
        assertEquals(AdNotice.Risk.DEFAULT_ADS, AdNotice.strongest(hits).first)
        assertEquals(AdNotice.Risk.SALE to disclosure, AdNotice.sales(hits))
        assertEquals(AdNotice.Risk.DEFAULT_SALE to enabled, AdNotice.sales(hits + AppNotice.review(enabled)))
        assertEquals(AdNotice.Risk.SALE_CHOICE to choice, AdNotice.sales(AppNotice.review("$ads $choice")))
        assertNull(AdNotice.sales(AppNotice.review("$ads We share personal data for targeted advertising.")))
    }

    @Test fun explicitControlIsDifferentFromAnActualSaleOrAPublishedDefault() {
        assertEquals(AdNotice.Risk.SALE_CHOICE,
            risk("You may opt out of having your data sold or shared by us, by using the “Do Not Share” link."))
        assertEquals(AdNotice.Risk.SALE_CHOICE,
            risk("You have the right to opt-out of the sale of your personal information."))
        assertEquals(AdNotice.Risk.NONE,risk("Do Not Sell My Data"))
        assertEquals(AdNotice.Risk.NONE,risk("We do not sell your data. You may opt out of ads."))
        assertEquals(AdNotice.Risk.DEFAULT_ADS,risk("By default, personalized ads are enabled."))
        assertEquals(AdNotice.Risk.DEFAULT_ADS,risk("Personalized ads are on by default unless you opt out."))
        assertEquals(AdNotice.Risk.DEFAULT_ADS,
            risk("You can control whether your data is used to personalize ads.\nThis setting is turned on by default, but you can turn it off."))
        assertTrue(risk("Personalized ads are disabled. This setting is turned on by default.") < AdNotice.Risk.DEFAULT_ADS)
        assertTrue(risk("Ad personalization lets you manage notifications. This setting is on by default.") < AdNotice.Risk.DEFAULT_ADS)
        assertTrue(risk("We do not sell data. This setting is on by default.") < AdNotice.Risk.DEFAULT_ADS)
        assertEquals(AdNotice.Risk.DEFAULT_SALE, risk("Your personal information is “sold” by default."))
        assertEquals(AdNotice.Risk.SALE, risk("We may “sell” your personal information."))
    }
    @Test fun riskSpecificToThePracticeAndNeverAnAccountVerdict() {
        assertEquals(AdNotice.Risk.DEFAULT_ADS,risk("Personalized ads are on by default."))
        assertEquals(AdNotice.Risk.DEFAULT_SALE,risk("Your personal information is sold by default."))
        assertEquals(AdNotice.Risk.DEFAULT_SHARE,risk("Sharing your personal information is enabled by default."))
        assertEquals(AdNotice.Risk.SALE,risk("We may sell your personal information."))
        assertEquals(AdNotice.Risk.SHARING,risk("We share personal information with service providers."))
        assertEquals(AdNotice.Risk.AD_SHARING,risk("We share personal information for targeted advertising."))
        assertEquals(AdNotice.Risk.NONE,risk("We do not sell personal information."))
        assertEquals(AdNotice.Risk.NONE,risk("Do Not Sell or Share My Personal Information"))
        assertEquals(AdNotice.Risk.NONE,risk("Personalized ads are disabled by default."))
        assertEquals(AdNotice.Risk.NONE,risk("Personalized ads are not on by default."))
        assertEquals(AdNotice.Risk.NONE,risk("The sale of products."))
        assertTrue(risk("Personalized ads may be enabled by default after consent.") < AdNotice.Risk.DEFAULT_ADS)
        assertTrue(risk("We share personal data. Notifications are on by default.") < AdNotice.Risk.DEFAULT_ADS)
    }

    @Test fun notificationsAreForNewPolicyRiskAndAnOutageNeverClearsAnEarlierFinding() {
        val day = TimeUnit.DAYS.toMillis(1)
        val item = NoticeRecord(AdNotice.Risk.DEFAULT_SALE,day)
        assertTrue(item.shouldAlert(null))
        assertTrue(item.copy(risk=AdNotice.Risk.SALE_CHOICE).shouldAlert(null))
        assertFalse(item.copy(risk=AdNotice.Risk.SALE_CHOICE).shouldAlert(item))
        assertFalse(item.shouldAlert(item))
        assertFalse(item.copy(risk=AdNotice.Risk.SHARING).shouldAlert(null))
        assertFalse(item.due(day*14))
        assertTrue(item.due(day*15))
        val unavailable = item.copy(attempted = day*16)
        assertTrue(unavailable.unavailable)
        assertFalse(unavailable.shouldAlert(null))
        assertTrue(unavailable.due(day*18))
        assertFalse(item.shouldAlert(unavailable))
    }

    @Test fun controlsCanComeFromAnyPublisherButNeverAnUntrustedRedirectOrPlainText() {
        val page = "https://example.org/privacy/"
        fun find(url:String, title:String="Your privacy choices") =
            AdNotice.choice(Jsoup.parse("""<a href="$url">$title</a>"""),page)
        assertEquals("https://example.org/choices",find("/choices"))
        assertEquals(page + "#options",find("#options","Do Not Sell or Share My Personal Information"))
        for(url in listOf("https://example.org.evil.invalid/choices","http://example.org/choices",
            "//other.example/choices","javascript:void(0)","/confirm","/redirect?to=example.org","/logout","/")) {
            assertNull(url,find(url))
        }
        assertNull(find("/settings","Shop now"))
        assertNull(AdNotice.provider("com.google.android.youtube.fake"))
        assertEquals("https://myadcenter.google.com/",AdNotice.provider("com.google.android.youtube"))
        assertEquals("https://www.t-mobile.com/privacy-center/dashboard",AdNotice.provider(AppNotice.TLIFE))
        assertNull(AdNotice.provider("com.example"))
    }

    @Test fun onlyClearlyLabelledPositiveSwitchesRevealPersonalizationState() {
        assertNull(AdSignals.observed(mapOf("Do not sell" to false,"Advertising preferences" to true)))
        assertEquals(true,AdSignals.observed(mapOf("Personalized ads" to true)))
        assertEquals(false,AdSignals.observed(mapOf("Ad personalisation" to false)))
        assertNull(AdSignals.observed(mapOf("Interest-based ads" to true,"Personalized ads" to false)))
        assertEquals(listOf("Advertising ID","Ad topics"),AdSignals.signals("com.example",arrayOf(
            "com.google.android.gms.permission.AD_ID","android.permission.ACCESS_ADSERVICES_AD_ID",
            "android.permission.ACCESS_ADSERVICES_TOPICS","android.permission.INTERNET")))
        assertTrue(AdSignals.signals("other",null).isEmpty())
    }
}
