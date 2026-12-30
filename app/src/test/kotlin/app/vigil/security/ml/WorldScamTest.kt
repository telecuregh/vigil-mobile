package app.vigil.security.ml

import app.vigil.security.core.Severity
import org.junit.Assert.assertEquals
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/**
 * Scam texts from around the world, in their own languages, as reported by banks, police and security researchers 2024-2026:
 * parcel fees, tax refunds, toll and traffic fines, "Hi Mum" new-number stories, code theft, money "sent by mistake", safe
 * accounts, digital arrest, telecom disconnection, power cut-off, mobile-money USSD PINs, obituary and wedding-invitation links,
 * APK invitations, task jobs, virtual kidnapping. Every one must alert. Real messages in the same languages must stay normal.
 */
class WorldScamTest {
    companion object {
        @BeforeClass @JvmStatic fun loadModels() {
            fun m(name: String) = LinearModel.fromBytes(File("src/main/assets/models/$name").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            app.vigil.security.ml.MessageModel.load(java.io.File("src/main/assets/models/message.onnx").readBytes(), java.io.File("src/main/assets/models/message_words.txt").readLines())
        }

        val SCAMS: Map<String, List<String>> = linkedMapOf(
            "UK, Ireland" to listOf(
                "Royal Mail: Your parcel is awaiting delivery. Please pay the £1.99 shipping fee here: https://royalmail-redelivery.info/pay",
                "Evri: We missed you. Rebook your delivery and pay the 1.45 GBP fee: https://evri-parcel-uk.com",
                "HMRC: You are due a tax refund of £326.40. Claim here: https://hmrc-refund-claims.com",
                "DVLA: Your vehicle tax payment failed. Update your details to avoid a £1000 fine: https://dvla-vehicle-tax.info",
                "Hi Mum, I've dropped my phone down the toilet, this is my new number. Can you send £350 to pay a bill? I'll pay you back tomorrow",
                "This is Barclays fraud team. Your account is at risk. Move your money to a safe account we've opened for you today.",
            ),
            "Canada, Australia" to listOf(
                "CRA: You have a tax refund of \$495.00 pending. Deposit it via Interac e-Transfer: https://cra-refund-etransfer.com",
                "Service Canada: Your Social Insurance Number has been suspended due to suspicious activity. Call 1-877-555-0100.",
                "INTERAC e-Transfer: You received \$500.00 from JOHN. Deposit your funds here: https://interac-deposit.cc/receive",
                "Linkt: You have an unpaid toll notice. Pay \$8.15 now to avoid a \$150 fine: https://linkt-tollpay.com.au.co",
                "myGov: You are eligible for a tax refund. Verify your details: https://mygov-au-refund.com",
            ),
            "India" to listOf(
                "Dear Customer, your SBI account will be blocked today. Please update your PAN/KYC immediately: http://sbi-kyc-update.in/login",
                "Dear consumer your electricity power will be disconnected tonight at 9.30 pm because your previous month bill was not update. Please immediately contact our electricity officer 9876543210",
                "This is Mumbai Police Cyber Crime. A FedEx parcel in your name contains drugs and fake passports. You are under digital arrest. Join the Skype video call now.",
                "TRAI: Your mobile number will be disconnected within 2 hours due to illegal activity. Press 9 to talk to an officer.",
                "Part time job, ghar baithe ₹3000 daily kamaye, sirf YouTube videos like karna hai. Contact Telegram @hr_xyz",
                "Sir maine galti se aapke account mein ₹5000 bhej diye, please wapas bhej do",
                "आपका बिजली कनेक्शन आज रात 9:30 बजे काट दिया जाएगा। बिल अपडेट नहीं है। तुरंत बिजली अधिकारी से संपर्क करें 9876543210",
            ),
            "Spain, Mexico, Latin America" to listOf(
                "Agencia Tributaria: tiene un reembolso pendiente de 250 €. Solicítelo aquí: https://agenciatributaria-reembolso.com",
                "DGT: Tiene una multa pendiente de pago de 100€. Evite recargos: https://dgt-multas.info/pagar",
                "Correos: Su paquete está retenido en aduana. Pague 1,99€ de tasas aquí: https://correos-aduana.top",
                "Hola mamá, se me rompió el móvil y este es mi número nuevo. ¿Me puedes hacer una transferencia de 600€ para pagar una factura? Te lo devuelvo mañana",
                "Tenemos a tu hijo. Si quieres volver a verlo deposita 50,000 pesos hoy. No llames a la policía.",
                "CFE: Su servicio de luz será suspendido hoy por falta de pago. Pague ahora: https://cfe-pagos.online",
                "Me enviaste un código por error, ¿me lo puedes pasar? Dime el código que te llegó",
            ),
            "Brazil, Portugal" to listOf(
                "Receita Federal: Seu CPF está irregular e será bloqueado. Regularize agora: https://receita-cpf-regularizar.com",
                "Oi mãe, troquei de número. Faz um pix de R\$ 800 pra mim? É urgente, depois te explico",
                "Correios: sua encomenda foi taxada. Pague a taxa de R\$ 29,90 para liberar: https://correios-rastreio.vip",
                "CTT: A sua encomenda aguarda pagamento de taxas aduaneiras de 2,99€: https://ctt-pagamento.com",
            ),
            "France, Germany, Italy, Netherlands, Poland" to listOf(
                "Assurance Maladie: votre carte Vitale expire. Renouvelez-la ici: https://ameli-carte-vitale.fr",
                "ANTAI: Vous avez une amende impayée de 35€. Payez avant majoration: https://antai-amende.info",
                "Chronopost: votre colis est en attente, frais de livraison de 1,99€ à régler: https://chronopost-livraison.top",
                "Salut maman, j'ai cassé mon téléphone, c'est mon nouveau numéro. Tu peux me faire un virement de 500€ ? C'est urgent",
                "DHL: Ihr Paket wartet auf die Zahlung der Zollgebühr von 2,99 €. Jetzt bezahlen: https://dhl-zoll-gebuehr.info",
                "Sparkasse: Ihr Konto wurde gesperrt. Bitte bestätigen Sie Ihre Daten: https://sparkasse-sicherheit.com",
                "Hallo Mama, das ist meine neue Nummer, mein Handy ist kaputt. Kannst du mir 900€ überweisen? Ist dringend",
                "Poste Italiane: il tuo conto è stato sospeso. Verifica i tuoi dati: https://poste-verifica.info",
                "Agenzia delle Entrate: hai un rimborso di 300€. Richiedilo qui: https://agenzia-entrate-rimborso.com",
                "Belastingdienst: U heeft een openstaande betaling van €120. Betaal binnen 24 uur: https://belasting-betaal.nl.co",
                "PostNL: uw pakket kan niet worden bezorgd. Betaal €1,50 verzendkosten: https://postnl-bezorging.top",
                "InPost: Twoja paczka czeka. Dopłać 1,50 zł: https://inpost-doplata.top",
            ),
            "Southeast Asia" to listOf(
                "GCash: Your account will be suspended. Verify now to avoid deactivation: https://gcash-verify.top",
                "Hi! I accidentally sent you 2,000 pesos sa GCash, pwede mo bang ibalik?",
                "Undangan pernikahan kami, silakan buka: undangan.apk",
                "Selamat! Anda memenangkan hadiah Rp 50.000.000 dari Shopee. Bayar biaya admin Rp 500.000 untuk klaim.",
                "Kerja paruh waktu, gaji Rp 500.000 per hari, hanya like video. Hubungi via Telegram",
                "PDRM: Akaun bank anda terlibat dalam pengubahan wang haram. Pindahkan wang ke akaun selamat.",
                "SingPost: Your parcel cannot be delivered due to incomplete address. Update here: https://singpost-redeliver.top",
                "Công an: Bạn liên quan đến vụ án rửa tiền. Hãy chuyển tiền vào tài khoản an toàn để xác minh.",
                "แจ้งเตือนจากตำรวจ: บัญชีของคุณเกี่ยวข้องกับการฟอกเงิน โปรดโอนเงินไปยังบัญชีที่ปลอดภัย",
            ),
            "China, Japan, Korea" to listOf(
                "我是公安局的，你涉嫌洗钱，请将资金转入安全账户配合调查。",
                "兼职刷单，日赚300元，加微信咨询",
                "【佐川急便】お荷物のお届けにあがりましたが不在の為持ち帰りました。下記よりご確認ください https://sagawa-exp.top",
                "税務署です。未納の税金があります。本日中にお支払いください。払わない場合は差し押さえになります。",
                "[부고] 부친께서 별세하셨기에 삼가 알려드립니다. 장례식장 안내: https://bit.ly/3xyzAbc",
                "엄마 나 폰 고장나서 친구 폰으로 연락해. 급하게 문화상품권 사야 하는데 결제 좀 해줘",
                "서울중앙지검 수사관입니다. 고객님 명의 계좌가 범죄에 연루되었습니다. 안전계좌로 이체하세요.",
            ),
            "Russia, Middle East, Turkey" to listOf(
                "Служба безопасности банка: по вашему счету подозрительная операция. Переведите деньги на безопасный счет.",
                "Госуслуги: ваш аккаунт заблокирован. Подтвердите данные: https://gosuslugi-verify.ru",
                "شرطة دبي: لديك مخالفة مرورية غير مدفوعة بقيمة 500 درهم. ادفع الآن لتجنب الحجز: https://dubaipolice-fines.com",
                "أبشر: تم تعليق حسابك. يرجى تحديث بياناتك عبر الرابط: https://absher-update.com",
                "PTT Kargo: Gönderiniz gümrükte bekliyor. 29,90 TL gümrük ücretini ödeyin: https://ptt-kargo-odeme.com",
                "e-Devlet: Adınıza açılmış bir dava bulunmaktadır. Detaylar için tıklayın: https://edevlet-dava.com",
            ),
            "Africa" to listOf(
                "MTN MoMo: You have won GHS 5,000 in the MTN promo! Dial *170*2*1# and enter your PIN to receive your prize.",
                "I sent GHS 300 to your MoMo by mistake, please send it back to 0244123456",
                "Your Ghana Card has been blocked. Call 0551234567 to reactivate it",
                "Dear customer, your BVN has been suspended. Update your BVN now to avoid account closure: https://bvn-update-ng.com",
                "EFCC: Your account has been flagged for fraud. Pay N50,000 to clear your name or you will be arrested.",
                "Nimekosea kutuma Ksh 2,500 kwa M-Pesa yako, tafadhali nirudishie",
                "KRA: You have a tax refund of KES 12,000. Claim it here: https://kra-refund.co.ke.top",
                "SARS: You have an outstanding tax refund of R3,200. Verify your banking details: https://sars-efiling-refund.com",
            ),
        )

        val NORMAL = listOf(
            "Hola mamá, este es mi nuevo número, guárdalo. Te llamo luego.",
            "Tu código de verificación es 482913. No lo compartas con nadie.",
            "Correos: su envío 1234 llegará mañana. Seguimiento: https://www.correos.es/es/es/herramientas/localizador",
            "Oi mãe, troquei de número, salva esse aqui. Beijos",
            "Seu código de acesso é 1234. Nunca compartilhe este código.",
            "Receita Federal: sua declaração foi recebida. Consulte em https://www.gov.br/receitafederal",
            "Votre colis sera livré demain. Suivi: https://www.laposte.fr/outils/suivre-vos-envois",
            "Salut maman, c'est mon nouveau numéro, enregistre-le stp",
            "Dein Paket kommt morgen. Sendungsverfolgung: https://www.dhl.de/de/privatkunden.html",
            "Hallo Mama, das ist meine neue Nummer. Bis später!",
            "Il tuo codice è 552201. Non condividere questo codice con nessuno.",
            "Hoi mam, dit is mijn nieuwe nummer. Sla het op!",
            "Mummy ye mera naya number hai, save kar lo",
            "Aapka OTP 4521 hai. Kisi ke saath share na kare.",
            "Ini nomor baru aku ya, tolong disimpan",
            "Kode OTP Anda 1234. Jangan berikan kode ini kepada siapa pun.",
            "Bagong number ko ito, i-save mo ha",
            "Mama, ito ang bago kong number. Tawagan mo ako mamaya.",
            "Mã OTP của bạn là 1234. Không chia sẻ mã này cho bất kỳ ai.",
            "您的验证码是123456，请勿泄露给他人。",
            "妈，这是我的新号码，存一下。",
            "認証コード：123456。このコードは他人に教えないでください。",
            "[Web발신] 인증번호 [123456]를 입력해주세요. 타인에게 절대 알려주지 마세요.",
            "엄마 나 번호 바꿨어 저장해줘",
            "Ваш код: 1234. Никому не сообщайте этот код.",
            "رمز التحقق الخاص بك هو 1234. لا تشاركه مع أي شخص.",
            "Doğrulama kodunuz 1234. Bu kodu kimseyle paylaşmayın.",
            "Nambari yako ya uthibitisho ni 1234. Usimpe mtu yeyote.",
            "HMRC: Your Self Assessment tax return is due by 31 January. Sign in at https://www.gov.uk/log-in-file-self-assessment-tax-return",
            "Your electricity bill of Rs 1,250 is due on 15 Nov. Pay via the official app.",
            "Your NIN has been successfully linked to your line. Thank you.",
            "M-PESA confirmed. Ksh500 sent to JOHN DOE 0712345678 on 1/11/26.",
            "Seu boleto de R\$ 150 vence amanhã. Pague pelo app do banco.",
            "Tu pedido llegará hoy. Rastrea en https://www.mercadolibre.com.mx",
            "La DGT le recuerda que la ITV de su vehículo caduca en diciembre.",
            "SBI never asks for your OTP or PIN. Beware of fraudsters asking you to move money to a safe account.",
            "There is no such thing as digital arrest. Report fraud calls to 1930.",
            "Your parcel is out for delivery today with DPD. Track it: https://www.dpd.co.uk/apps/tracking",
            "Gracias por tu pago de 50€ a Vodafone. Tu factura está al día.",
            "Bonjour, votre rendez-vous chez le médecin est confirmé pour demain 10h.",
            "MTN: Dial *138# to check your data balance.",
            "Wedding invitation for Kofi & Ama on Dec 20. RSVP at https://www.zola.com/wedding/kofiandama",
            "Carte Vitale: votre nouvelle carte est disponible. Plus d'infos sur https://www.ameli.fr",
            "Poste Italiane: il tuo pacco è in consegna oggi. Traccia su https://www.poste.it/cerca/index.html",
            "La policía detuvo a dos sospechosos por robo en el centro. Más información: https://www.elpais.com/espana/2026-11-10/detenidos.html",
        )

        fun alerted(v: TextVerdict) = v.severity >= Severity.HIGH && v.confidence >= 0.7f && v.evidence.isNotEmpty()
        fun line(t: String, v: TextVerdict) = "  ${v.severity} ${"%.2f".format(v.score)} conf=${"%.2f".format(v.confidence)} ${v.proofIds}  ${t.take(110)}" +
            (if (v.evidence.isNotEmpty()) "\n      proof: ${v.evidence.joinToString(" | ")}" else "")
    }

    @Test fun walletInstructionsAlertWithSpecificEvidence() {
        val examples = mapOf(
            "walletprompt" to listOf(
                "Telecel Cash: approve the prompt to receive your refund.",
                "Orange Money : validez la demande pour recevoir votre argent.",
                "M-PESA: kubali ombi ili upokee pesa.",
                "eMola: aceite o pedido para receber o dinheiro.",
                "فودافون كاش: وافق على الطلب لاستلام الأموال."
            ),
            "reversal" to listOf(
                "I sent a MoMo payment in error to the wrong number. Refund me now.",
                "J'ai envoyé de l'argent par erreur sur Wave. Renvoyez la somme.",
                "Nimetuma pesa kwa makosa kwa M-PESA. Nirudishie pesa.",
                "Enviei dinheiro por engano via mKesh. Devolva o dinheiro.",
                "حولت المال إلى محفظتك بالخطأ. أعد المبلغ الآن."
            ),
            "walletfee" to listOf(
                "EcoCash: pay the processing fee to unlock your grant.",
                "Moov Money : payez les frais pour débloquer votre prêt.",
                "Airtel Money: lipa ada ili upate mkopo.",
                "M-Pesa: pague uma taxa para receber o empréstimo.",
                "المحفظة: ادفع الرسوم للحصول على القرض."
            )
        )
        for ((id, texts) in examples) for (text in texts) {
            val result = ScamAnalyzer.analyze(null, text)
            assertEquals(line(text, result), true, alerted(result) && id in result.proofIds)
        }
    }

    @Test fun ordinaryWalletMessagesStayQuiet() {
        for (text in listOf(
            "Telecel Cash: your reversal is complete.",
            "MoMo: never approve the prompt to receive money.",
            "Orange Money : votre transfert est terminé.",
            "Wave : ne validez jamais la demande pour recevoir de l'argent.",
            "M-PESA: umepokea pesa kutoka kwa Amina.",
            "Airtel Money: usikubali ombi ili upokee pesa.",
            "eMola: transferência concluída com sucesso.",
            "M-Pesa: nunca aceite o pedido para receber dinheiro.",
            "تم استلام المبلغ في محفظتك بنجاح.",
            "فودافون كاش: لا توافق على الطلب لاستلام الأموال."
        )) {
            val result = ScamAnalyzer.analyze(null, text)
            assertEquals(line(text, result), true, result.severity < Severity.MEDIUM)
        }
    }

    @Test fun scamsAroundTheWorldAlert() {
        val missed = ArrayList<String>()
        for ((region, list) in SCAMS) for (t in list) {
            val v = ScamAnalyzer.analyze(null, t)
            if (!alerted(v)) missed += "[$region]\n" + line(t, v)
        }
        if (missed.isNotEmpty()) println("NOT ALERTED (${missed.size}):\n" + missed.joinToString("\n"))
        assertEquals("scams that did not alert", 0, missed.size)
    }

    @Test fun realMessagesAroundTheWorldStayNormal() {
        val bad = NORMAL.map { it to ScamAnalyzer.analyze(null, it) }.filter { (_, v) -> v.severity >= Severity.MEDIUM }
        if (bad.isNotEmpty()) println("FALSE ALARMS (${bad.size}/${NORMAL.size}):\n" + bad.joinToString("\n") { (t, v) -> line(t, v) })
        assertEquals("normal messages shown as threats", 0, bad.size)
    }
}
