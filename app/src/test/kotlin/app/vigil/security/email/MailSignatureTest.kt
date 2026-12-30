package app.vigil.security.email

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedDataGenerator
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.util.Base64
import java.util.Date

class MailSignatureTest {
    @Test fun importedSignatureChecksOnlySignedContent() {
        val keys = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val owner = X500Name("CN=Local Test")
        val now = System.currentTimeMillis()
        fun signer() = JcaContentSignerBuilder("SHA256withRSA").build(keys.private)
        val cert = JcaX509v3CertificateBuilder(owner, BigInteger.ONE, Date(now-60000), Date(now+60000), owner, keys.public).build(signer())
        val text = "Content-Type: text/plain\r\n\r\nGood morning"
        val generator = CMSSignedDataGenerator()
        generator.addCertificate(cert)
        generator.addSignerInfoGenerator(JcaSignerInfoGeneratorBuilder(JcaDigestCalculatorProviderBuilder().build()).build(signer(),cert))
        val cms = generator.generate(CMSProcessableByteArray(text.toByteArray()),false)
        val encoded = Base64.getEncoder().encodeToString(cms.encoded)
        val type = "multipart/signed; protocol=application/pkcs7-signature; boundary=b"
        val raw = "Content-Type: $type\r\n\r\n--b\r\n$text\r\n--b\r\nContent-Type: application/pkcs7-signature\r\n\r\n$encoded\r\n--b--\r\n"
        val result = MailFileChecks.signature(type,"b",raw)
        assertTrue(result,result.contains("matches") && result.contains("unverified"))
    }
}
