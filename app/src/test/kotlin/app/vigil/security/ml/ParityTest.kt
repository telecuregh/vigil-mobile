package app.vigil.security.ml

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

/** Verifies the Kotlin featurizers reproduce the Python training pipeline (ml/features.py) so scores match. */
class ParityTest {
    private fun model(name: String) = LinearModel.fromBytes(File("src/main/assets/models/$name").readBytes())

    @Test fun textScoresMatchPython() {
        val m = model("scam_text.vgm")
        val cases = listOf(
            "Your package is held at customs. Pay the \$2.99 fee now: http://dhl-track-secure.xyz/pay or it will be returned" to PY_T[0],
            "hey are we still on for lunch tomorrow at 1?" to PY_T[1],
            "URGENT: Your account has been suspended. Verify your identity immediately or lose access." to PY_T[2],
            "Mom I lost my phone, this is my new number. Can you send me money for a taxi? Don't call, I can't talk" to PY_T[3],
            "Your OTP is 482913. Do not share it with anyone." to PY_T[4],
            "Yоur аccоunt hаs bееn susp​ended. Vеrify n0w: bit.ly/x" to PY_T[5],
            "Ваш аккаунт заблокирован" to PY_T[6])
        for ((t, exp) in cases) { val p = m.scoreSparse(TextFeaturizer.features(t)); println("%.4f  %s".format(p, t.take(60))); assertEquals(t, exp, p, 0.01f) }
    }

    @Test fun urlScoresMatchPython() {
        val m = model("url_phish.vgm")
        val cases = listOf("https://www.paypal.com/signin", "http://paypal.com-secure-login.verify-account.ru/webapps/update", "https://github.com/anthropics",
            "http://192.168.4.20/admin/login.php", "https://xn--pypal-4ve.com/login", "https://bit.ly/3xQ9kz", "https://amazon-prime-renewal.top/billing",
            "apple-iforget.com", "https://docs.python.org/3/library/re.html").zip(PY_U.toList())
        for ((u, exp) in cases) { val p = m.scoreSparse(UrlFeaturizer.hashedFeatures(u, m)); println("%.4f  %s".format(p, u)); assertEquals(u, exp, p, 0.01f) }
    }

    @Test fun normalizerMatchesPython() {
        assertEquals("Your account has been suspended. Verify now account password hello 2fa covid19 woow file",
            TextNormalizer.normalize("Yоur аccоunt hаs bееn susp​ended. Vеrify n0w acc0unt passw0rd h3llo 2fa covid19 wooooow ﬁle"))
    }

    @Test fun fnvMatches() { assertEquals(0x811C9DC5.toInt(), TextFeaturizer.fnv1a32("")); assertEquals(0xE40C292C.toInt(), TextFeaturizer.fnv1a32("a")) }

    companion object { val PY_T = PARITY_T; val PY_U = PARITY_U }
}
