package app.vigil.security.ml

import app.vigil.security.core.Severity
import java.util.concurrent.ConcurrentHashMap

/**
 * Scams as they are written around the world. The same tricks travel everywhere: a child with a "new number" who needs money,
 * a request for the code you just received, money "sent by mistake", a fake tax office or police threat, a parcel fee, a blocked
 * account, paid "tasks", a "safe account", a kidnapping call, a prize you have to pay for. They are read here in about 20
 * languages, together with country scripts: India's "digital arrest" and telecom-disconnection calls, Africa's mobile-money
 * USSD PIN tricks, Korea's obituary and wedding-invitation links, and APK "invitations" in Indonesia and Malaysia.
 *
 * Text is plain lowercase (see [Canon.plain]: no look-alike mapping, so Cyrillic, Greek and currency signs stay as written).
 * Latin, Greek and Cyrillic keywords match whole words (a trailing "~" allows endings); other scripts match anywhere.
 */
internal object ScamWorld {
    private val cache = ConcurrentHashMap<String, Regex>()
    private fun spaced(kw: String) = kw.all { it.code < 0x0590 }
    private fun rx(kw: String): Regex = cache.getOrPut(kw) {
        val k = kw.removeSuffix("~")
        Regex("(?<![\\p{L}\\p{N}])" + Regex.escape(k) + if (kw.endsWith("~")) "" else "(?![\\p{L}\\p{N}])")
    }
    internal fun hits(t: String, kws: List<String>): List<Int> {
        val out = ArrayList<Int>()
        for (kw in kws) {
            if (spaced(kw)) rx(kw).findAll(t).forEach { out += it.range.first }
            else { var i = t.indexOf(kw); while (i >= 0) { out += i; i = t.indexOf(kw, i + 1) } }
        }
        return out
    }
    internal fun has(t: String, kws: List<String>) = kws.any { kw -> if (spaced(kw)) rx(kw).containsMatchIn(t) else kw in t }
    private fun near(t: String, a: List<String>, b: List<String>, window: Int): Boolean {
        val pa = hits(t, a); if (pa.isEmpty()) return false
        return hits(t, b).any { y -> pa.any { x -> kotlin.math.abs(x - y) <= window } }
    }
    /** [a] comes first and [b] follows within [window] characters ("your NIN has been blocked", not "blocked unless your NIN..."). */
    private fun before(t: String, a: List<String>, b: List<String>, window: Int): Boolean {
        val pa = hits(t, a); if (pa.isEmpty()) return false
        return hits(t, b).any { y -> pa.any { x -> y > x && y - x <= window } }
    }

    // ---------------------------------------------------------------- money and contact
    /** An amount in any common currency: $50, £1.99, 100€, R$ 800, ₹3000, GHS 300, KSh 2,500, N50,000, Rp 500.000, 5万円, 50,000 pesos... */
    private val AMOUNT = Regex("""(?:[$£€¥₹₱₦₵₩₫₺₽฿]|r\$|rs\.?|inr|gh₵|ghs|ksh?s?|kes|ngn|naira|usd|eur|gbp|aud|cad|sgd|myr|rm|rp|idr|php|aed|sar|zar|try|tl|zł|pln|mxn|brl|n(?=\d))\s?\d|\d[\d.,]*\s?(?:[$£€¥₹₱₦₵₩₫₺₽฿]|r\$|rs\b|inr|ghs|cedis?|روپے|روپیہ|টাকা|रुपये|रुपए|ksh|kes|ngn|naira|usd|eur|euros?|gbp|pounds?|aud|cad|sgd|myr|ringgit|rp|rupiah|idr|php|pesos?|aed|dirhams?|sar|riyals?|zar|rand|tl|lira|zł|pln|mxn|brl|reais|reales|rupees?|元|円|원|만원|บาท|đồng|vnđ|vnd|درهم|ريال|جنيه|руб|грн)""")
    private val PHONE_ANY = Regex("""(?<![\d$])(?:\+|00)\d{1,3}[\s.\-]?(?:\(?\d{1,4}\)?[\s.\-]?){1,4}\d{2,4}(?!\d)|(?<!\d)0[1-9]\d{1,3}[\s.\-]?\d{3,4}[\s.\-]?\d{3,4}(?!\d)|(?<!\d)[6-9]\d{9}(?!\d)|(?<!\d)1[3-9]\d{9}(?!\d)""")
    /** Mobile number formats by country (UK, India, Ghana, Nigeria, Kenya, Philippines, Indonesia, Malaysia, Singapore, South Africa,
     *  Australia, Brazil, France, Germany, Spain, Italy, Netherlands, Poland, Turkey, Russia, China, Japan, Korea, Vietnam, UAE, Saudi
     *  Arabia, Mexico). Banks use landlines, short codes and toll-free lines; scammers give personal mobiles. */
    private val MOBILE = Regex("""^(?:(?:44|0)7\d{9}|(?:91|0)?[6-9]\d{9}|(?:233|0)[25]\d{8}|(?:234|0)[789][01]\d{8}|(?:254|0)[17]\d{8}|(?:63|0)9\d{9}|(?:62|0)8\d{8,11}|(?:60|0)1\d{8,9}|65[89]\d{7}|(?:27|0)[6-8]\d{8}|(?:61|0)4\d{8}|55\d{2}9\d{8}|(?:33|0)[67]\d{8}|(?:49|0)1[5-7]\d{8,9}|34[67]\d{8}|(?:39)?3\d{9}|(?:31|0)6\d{8}|48[4-8]\d{8}|(?:90|0)5\d{9}|[78]9\d{9}|(?:86)?1[3-9]\d{9}|0[789]0\d{8}|(?:82|0)10\d{8}|(?:84|0)[35789]\d{8}|(?:971|0)5\d{8}|(?:966|0)5\d{8}|521?\d{10})$""")
    /** A personal mobile number in the text. */
    /** [digits] is a personal mobile number in one of the countries above. */
    internal fun mobile(digits: String) = MOBILE.matches(digits.removePrefix("00"))
    private fun mobileNumber(t: String): Boolean = PHONE_ANY.findAll(t).any { m -> MOBILE.matches(m.value.filter(Char::isDigit).removePrefix("00")) }
    private val CALL = listOf("call", "dial", "contact", "whatsapp", "llame", "llama", "llamar", "comuníquese", "comuniquese", "contacte", "ligue", "liga",
        "ligar", "entre em contato", "appelez", "appelle", "contactez", "rufen sie", "anrufen", "ruf an", "kontaktieren sie", "chiami", "chiama",
        "contatta", "bel ", "neem contact", "zadzwoń", "zadzwon", "skontaktuj", "कॉल करें", "संपर्क", "call karein", "call kare", "sampark", "hubungi",
        "telepon", "tumawag", "tawagan", "gọi", "liên hệ", "拨打", "撥打", "致电", "致電", "联系", "聯繫", "電話", "連絡", "전화", "연락", "позвоните",
        "звоните", "свяжитесь", "اتصل", "تواصل", "arayın", "arayin", "iletişime geç", "piga simu", "wasiliana", "tupigie")

    // ---------------------------------------------------------------- 1. "new number" family emergency
    private val NEW_NUMBER = listOf("pinjam hp teman", "pinjam hp", "pinjam telepon", "我同学的qq", "这是我同学", "俺だけど", "母さん、俺", "액정 깨져서", "νέος μου αριθμός", "новий номер", "numărul meu nou", "numar nou",
        "my number changed", "number changed", "mate's phone", "mates phone", "friend's phone", "nasira phone", "nasira ang cp", "नया नंबर", "फोन खराब", "番号が変わった", "電話番号が変わ", "คือเบอร์ใหม่", "มือถือหนูพัง", "มือถือพัง", "換號碼", "换号码",
        "new number", "my new number", "changed my number", "lost my phone", "my phone broke", "broke my phone", "dropped my phone",
        "phone is broken", "nuevo número", "nuevo numero", "número nuevo", "numero nuevo", "cambié de número", "cambie de numero", "se me rompió el", "se me rompio el",
        "perdí mi celular", "perdi mi celular", "perdí mi teléfono", "novo número", "novo numero", "número novo", "numero novo", "troquei de número", "troquei de numero",
        "troquei o número", "mudei de número", "meu celular quebrou", "perdi meu celular", "nouveau numéro", "nouveau numero", "changé de numéro", "change de numero",
        "téléphone est cassé", "telephone est casse", "cassé mon téléphone", "perdu mon téléphone", "neue nummer", "neuen nummer", "handy ist kaputt", "handy kaputt",
        "handy verloren", "nuovo numero", "cambiato numero", "telefono rotto", "perso il telefono", "nieuwe nummer", "nieuw nummer", "telefoon is kapot", "telefoon kapot",
        "nowy numer", "zepsuł mi się telefon", "zgubiłem telefon", "नया नंबर", "naya number", "naya no", "phone kharab", "phone toot", "phone gir", "nomor baru", "nombor baru",
        "ganti nomor", "hp rusak", "hp aku rusak", "bagong number", "bago kong number", "nasira ang phone", "nawala ang phone", "số mới", "số điện thoại mới", "đổi số",
        "điện thoại bị hỏng", "mất điện thoại", "新号码", "新號碼", "换号了", "換號了", "手机坏了", "手機壞了", "手机丢了", "手機丟了", "新しい番号", "番号変えた",
        "番号を変えた", "携帯変えた", "スマホ壊れた", "携帯が壊れ", "새 번호", "번호 바꿨", "폰 고장", "핸드폰 고장", "휴대폰 고장", "액정 깨져", "액정이 깨져", "новый номер",
        "новый номер телефона", "сменил номер", "сменила номер", "телефон сломался", "потерял телефон", "потеряла телефон", "رقمي الجديد", "رقم جديد", "غيرت رقمي",
        "جوالي خربان", "تلفوني خربان", "yeni numaram", "numaramı değiştirdim", "telefonum bozuldu", "telefonumu kaybettim", "namba yangu mpya", "namba mpya",
        "simu yangu imeharibika", "nimepoteza simu", "เบอร์ใหม่", "โทรศัพท์เสีย")
    private val MONEY_ASK = listOf("isikan pulsa", "kirim pulsa", "直接转给", "学费要", "現金を渡して", "万必要", "상품권 사야", "사진 좀 보내줘", "στείλε χρήματα", "скинь гроші", "перекажи", "trimite-mi bani",
        "रुपये भेज", "रुपए भेज", "पैसे दो", "transfer sekarang", "transferin", "tolong transfer", "pahiram", "chuyển cho con", "chuyển cho mẹ", "chuyển cho em", "急用钱", "急用錢", "先给我转", "先給我轉", "给我转", "給我轉", "万円必要", "お金をなくして", "unitumie", "naomba pesa", "นี่โอน", "โอนให้", "transferir 5", "hacer un bizum", "un bizum", "payer d'urgence", "facture urgente", "devolver nessa",
        "need money", "lend me money", "pay a bill", "pay the bill", "transfiéreme", "transfiereme", "hazme una transferencia",
        "mándame dinero", "mandame dinero", "envíame dinero", "enviame dinero", "mándame plata", "deposítame", "depositame", "préstame dinero", "prestame dinero",
        "necesito dinero", "pagar una factura", "faz um pix", "fazer um pix", "me faz um pix", "manda um pix", "me empresta dinheiro", "preciso de dinheiro",
        "pagar um boleto", "paga um boleto", "virement", "fais-moi un virement", "envoie-moi de l'argent", "envoyer de l'argent", "prête-moi de l'argent",
        "besoin d'argent", "payer une facture", "überweisen", "überweisung", "uberweisen", "schick mir geld", "geld schicken", "leih mir geld", "brauche geld",
        "rechnung bezahlen", "bonifico", "fammi un bonifico", "mandami dei soldi", "prestami dei soldi", "bisogno di soldi", "pagare una bolletta",
        "pagare una fattura", "overmaken", "maak over", "tikkie", "geld sturen", "leen me geld", "geld nodig", "rekening betalen", "przelew", "przelej", "blik",
        "pożycz mi", "potrzebuję pieniędzy", "पैसे भेज", "पैसे चाहिए", "transfer kar", "paise bhej", "paise chahiye", "upi kar", "gpay kar", "phonepe kar",
        "pay kar do", "kirim uang", "kirimin uang", "kirimin duit", "tf dulu", "pinjam uang", "pinjam duit", "butuh uang", "bayar tagihan", "padala ng pera",
        "magpadala ng pera", "pa-gcash", "gcash mo", "pautang", "kailangan ko ng pera", "chuyển khoản", "chuyển tiền", "gửi tiền", "cần tiền", "转账", "轉賬",
        "汇款", "匯款", "打钱", "打錢", "借钱", "借錢", "急需用钱", "急需用錢", "振り込んで", "振込", "送金", "お金を貸して", "お金が必要", "立て替えて", "송금", "이체",
        "입금", "돈 좀", "돈 보내", "돈이 필요", "결제해", "결제 좀", "대신 결제", "переведи деньги", "переведи мне", "перевести деньги", "скинь деньги", "отправь деньги",
        "одолжи денег", "нужны деньги", "оплатить счет", "حول لي", "ارسل فلوس", "ابعت فلوس", "سلفني", "محتاج فلوس", "para gönder", "havale", "eft yap",
        "para at", "borç ver", "paraya ihtiyacım", "nitumie pesa", "tuma pesa", "nikopeshe", "nahitaji pesa", "lipa bili", "nitumie m-pesa", "nitumie mpesa",
        "send momo", "momo me", "โอนเงิน", "ยืมเงิน")

    // ---------------------------------------------------------------- 2. "send me the code"
    private val CODE_WORDS = listOf("کا پن", "پن", "код з sms", "код із смс", "namba ya siri", "الرقم السري", "رقم البطاقة", "code reçu", "numéro de sécu", "na code", "κωδικό", "κωδικός", "codul", "cvv",
        "পিন", "কোড", "ওটিপি", "पिन", "پن کوڈ", "nambari ya siri", "código de 6", "los 6 números", "6 números",
        "código", "codigo", "clave", "contraseña", "senha", "mot de passe", "tan-nummer", "tan nummer", "pushtan", "passwort", "codice", "wachtwoord", "kod",
        "hasło", "haslo", "कोड", "ओटीपी", "otp", "kode", "kode otp", "kode verifikasi", "mã", "mã otp", "mã xác nhận", "mật khẩu", "验证码", "驗證碼", "密码", "密碼",
        "認証コード", "確認コード", "暗証番号", "パスワード", "인증번호", "인증 번호", "비밀번호", "코드", "код", "пароль", "رمز", "الرمز", "كود", "كلمة السر", "كلمة المرور",
        "şifre", "sifre", "doğrulama kodu", "namba ya siri", "nambari ya siri", "รหัส")
    private val SEND_WORDS = listOf("بتائیں", "بتا دیں", "назвіть", "продиктуйте", "повідомте", "utoe", "pakibigay", "bigay mo", "جهز", "préparez", "pregătiți", "comunicați", "πείτε μου",
        "dígamelo", "digamelo", "dígame", "digame", "me diga", "me informe", "بولیں", "বলুন", "দিন", "pitia", "taja", "أعطيني", "اعطيني", "कोड बताओ", "बताइए",
        "envíame", "enviame", "mándame", "mandame", "pásame", "pasame", "dime", "dame", "me pasas", "me mandas", "reenvíame", "me manda",
        "me passa", "me envia", "me fala", "me diz", "envoie-moi", "envoyez-moi", "donne-moi", "donnez-moi", "dis-moi", "transmets", "schick mir", "sende mir",
        "gib mir", "sag mir", "mandami", "inviami", "dammi", "dimmi", "passami", "stuur me", "geef me", "zeg me", "wyślij mi", "wyslij mi", "podaj mi", "daj mi",
        "powiedz mi", "भेजो", "भेज दो", "बता दो", "bhej do", "bhejo", "bata do", "batao", "share karo", "share kar do", "kirimkan", "kirim ke", "kasih tau",
        "kasih tahu", "sebutkan", "i-send mo", "isend mo", "send mo", "ibigay mo", "sabihin mo", "gửi cho", "gửi mã", "đọc mã", "cho mình mã", "cho em mã",
        "发给我", "發給我", "告诉我", "告訴我", "发我", "發我", "教えて", "送って", "転送して", "보내줘", "보내 주세요", "알려줘", "알려주세요", "불러줘", "пришли", "скинь",
        "отправь", "скажи", "продиктуй", "назови", "ارسل لي", "ابعتلي", "ارسلي", "قولي", "أعطني", "gönderir misin", "söyler misin", "gönder", "söyle", "ilet",
        "nitumie", "niambie", "nipe", "ส่งมา", "บอกรหัส")
    /** What real code messages say: never share it. */
    private val NO_SHARE = listOf("no lo compartas", "no compartas", "nunca compartas", "no la compartas", "não compartilhe", "nao compartilhe", "nunca compartilhe",
        "ne le partagez", "ne partagez", "ne communiquez", "nicht weitergeben", "niemals weitergeben", "non condividere", "non comunicare", "niet delen",
        "deel deze code niet", "nie udostępniaj", "nikomu nie", "साझा न करें", "किसी को न", "share na kare", "share na karein", "kisi ko na", "jangan berikan", "jangan bagikan",
        "jangan beritahu", "huwag ibahagi", "huwag ibigay", "không chia sẻ", "không cung cấp", "请勿", "請勿", "不要告诉", "切勿", "教えないで", "알려주지 마",
        "절대 알려주지", "никому не", "не сообщайте", "не передавайте", "لا تشارك", "لا تعطي", "لا تخبر", "paylaşmayın", "paylasmayin", "kimseyle paylaş", "usimpe",
        "usishiriki", "ห้ามบอก", "อย่าบอก")

    // ---------------------------------------------------------------- 3. money "sent by mistake"
    private val MISTAKE = listOf("errado pra você", "pix errado", "errei o pix", "por equivoco", "ভুল করে", "ভুলে",
        "by mistake", "accidentally", "mistakenly", "wrongly sent", "galti se", "गलती से", "salah kirim", "salah transfer", "tersalah",
        "nagkamali", "na-send ko", "por error", "por equivocación", "por equivocacion", "por engano", "sem querer", "par erreur", "versehentlich", "aus versehen",
        "per sbaglio", "per errore", "per ongeluk", "przez pomyłkę", "przez pomylke", "nhầm", "转错", "轉錯", "打错", "打錯", "間違えて", "誤って", "잘못 보냈", "잘못 송금",
        "잘못 이체", "по ошибке", "ошибочно", "بالخطأ", "بالغلط", "yanlışlıkla", "yanlislikla", "kimakosa", "kwa makosa", "nimekosea", "โอนผิด")
    private val RETURN = listOf("maibalik", "ang sobra", "επιστρέψετε",
        "pode devolver", "devolver nessa", "ফেরত",
        "send it back", "send back", "return it", "reverse it", "reverse the", "ibalik", "isauli", "wapas", "वापस", "kembalikan", "balikin", "pulangkan",
        "devolver", "devuélveme", "devuelveme", "devolve", "devolva", "rembourser", "renvoyer", "rends", "zurück", "zuruck", "zurücküberweisen", "restituire", "rimandare",
        "terugstorten", "terugsturen", "zwrócić", "zwrocic", "oddać", "oddac", "trả lại", "退回", "还给", "還給", "返して", "返金", "돌려", "верните", "вернуть", "верни",
        "ارجاع", "رجع", "ترجع", "iade", "geri gönder", "geri gonder", "rudisha", "nirudishie", "คืน")

    private val MONEY = listOf("रुपये", "روپے", "টাকা", "bizum",
        "money", "pesa", "dinero", "dinheiro", "argent", "geld", "soldi", "uang", "duit", "pera", "tiền", "钱", "錢", "お金", "돈", "деньги",
        "فلوس", "para", "momo", "m-pesa", "mpesa", "gcash", "upi", "pix")

    // ---------------------------------------------------------------- 4. gift cards and vouchers as payment
    private val VOUCHER = listOf("tarjeta regalo", "tarjeta de regalo", "cartão presente", "cartao presente", "vale-presente", "vale presente", "carte cadeau",
        "carte-cadeau", "coupon pcs", "coupons pcs", "transcash", "neosurf", "paysafecard", "geschenkkarte", "gutscheinkarte", "carta regalo", "buono regalo",
        "cadeaukaart", "karta podarunkowa", "kartu hadiah", "voucher game", "礼品卡", "禮品卡", "充值卡", "ギフトカード", "プリペイドカード", "電子マネー", "기프트카드",
        "문화상품권", "구글 기프트", "상품권", "подарочн~", "بطاقة هدايا", "بطاقات جوجل", "hediye kartı", "hediye karti", "razer gold", "itunes", "google play", "steam")
    private val PAY_WORDS = listOf("फोनपे करें", "पेटीएम करें", "ایزی پیسہ کریں", "magpadala", "pague a", "achitati", "achitați", "plătiți", "πληρώστε", "сплатіть", "введіть",
        "tuma", "بھیجیں", "أرسل", "ارسل", "পাঠান", "भेजो", "भेजें",
        "pay", "buy", "purchase", "paga", "pagar", "compra", "comprar", "pague", "compre", "payez", "payer", "achetez", "acheter", "zahlen",
        "bezahlen", "kaufen", "kaufe", "pagare", "comprare", "betalen", "betaal", "kopen", "koop", "zapłać", "zaplac", "kup", "kupić", "खरीदो", "kharido", "bayar", "beli",
        "bayaran", "bilhin", "magbayad", "thanh toán", "mua", "支付", "购买", "購買", "买", "買", "支払", "購入", "買って", "결제", "구매", "사서", "оплати", "купи",
        "купить", "ادفع", "اشتري", "öde", "ode", "satın al", "lipa", "nunua")

    // ---------------------------------------------------------------- 5. government, tax, customs and police
    private val AGENCY = listOf("hmrc", "dvla", "tv licensing", "tv licence", "nhs", "canada revenue", "service canada", "rcmp", "australian taxation office",
        "ato:", "kra:", "mygov", "my gov", "centrelink", "services australia", "inland revenue", "sars", "firs", "frsc", "efcc", "nimc", "ghana revenue", "ghana police",
        "kenya revenue", "dci kenya", "iras", "singapore police", "immigration and checkpoints", "ministry of manpower", "lhdn", "pdrm", "dubai police",
        "abu dhabi police", "absher", "zatca", "trai", "cbi", "enforcement directorate", "narcotics control bureau", "ncb", "cyber crime", "cybercrime cell",
        "cyber cell", "mumbai police", "delhi police", "income tax department", "hacienda", "agencia tributaria", "aeat",
        "sat:", "servicio de administración tributaria", "afip", "arca", "dian", "sunat", "aduana", "policía", "policia", "guardia civil", "fiscalía", "fiscalia",
        "juzgado", "tribunal", "dgt", "seguridad social", "imss", "receita federal", "polícia federal", "policia federal", "detran", "alfândega", "alfandega",
        "inss", "finanças", "autoridade tributária", "impôts", "impots", "dgfip", "finances publiques", "douane", "douanes", "gendarmerie", "antai", "ameli",
        "assurance maladie", "caf:", "urssaf", "finanzamt", "zoll", "zollamt", "polizei", "bundespolizei", "staatsanwaltschaft", "amtsgericht",
        "bundeszentralamt", "rentenversicherung", "agenzia delle entrate", "guardia di finanza", "dogana", "polizia", "carabinieri", "tribunale", "inps",
        "belastingdienst", "politie", "rechtbank", "cjib", "urząd skarbowy", "urzad skarbowy", "skarbówka", "policja", "prokuratura", "zus", "służba celna", "आयकर",
        "पुलिस", "सीबीआई", "कस्टम", "ट्राई", "pajak", "direktorat jenderal pajak", "bea cukai", "polisi", "polri", "kejaksaan", "pengadilan", "kastam", "mahkamah",
        "imigresen", "kwsp", "bureau of internal revenue", "bir:", "bureau of customs", "pulis", "pulisya", "nbi", "sss:", "philhealth", "công an", "cục thuế",
        "hải quan", "viện kiểm sát", "tòa án", "公安", "警察", "检察院", "檢察院", "法院", "税务局", "稅務局", "海关", "海關", "国家安全", "社保", "医保", "警視庁", "検察",
        "裁判所", "税務署", "国税庁", "税関", "年金事務所", "경찰", "검찰", "검찰청", "법원", "국세청", "세관", "금융감독원", "금감원", "건강보험공단", "налоговая", "фнс",
        "полиция", "мвд", "следственный комитет", "прокуратура", "суд", "таможня", "фсб", "центробанк", "госуслуги", "الشرطة", "شرطة", "النيابة", "المحكمة",
        "الضرائب", "هيئة الزكاة", "الجمارك", "أبشر", "ابشر", "وزارة الداخلية", "الأمن العام", "vergi dairesi", "gelir idaresi", "polis", "emniyet", "savcılık",
        "savcilik", "mahkeme", "gümrük", "gumruk", "e-devlet", "edevlet", "sgk", "jandarma", "polisi", "mahakama", "ushuru", "forodha", "tanzania revenue",
        "ตำรวจ", "กรมสรรพากร", "ศุลกากร")
    private val DEMAND = listOf("pay", "payment", "payment failed", "failed payment", "a fine", "the fine", "fine of", "penalty", "owe", "outstanding", "overdue", "unpaid", "debt", "refund", "rebate", "multa", "multas", "pagar", "pago", "deuda",
        "adeudo", "debe", "pendiente", "recargo", "sanción", "sancion", "reembolso", "devolución", "devolucion", "pagamento", "dívida", "divida", "débito", "debito",
        "pendência", "pendencia", "irregular", "regularize", "regularizar", "restituição", "restituicao", "amende", "payer", "paiement", "dette", "impayé", "impayée", "impaye", "impayee",
        "majoration", "remboursement", "régulariser", "strafe", "bußgeld", "bussgeld", "zahlung", "schulden", "ausstehend", "offene", "mahnung", "rückerstattung",
        "erstattung", "gebühr", "gebuhr", "pagamento", "debito", "arretrato", "sanzione", "rimborso", "boete", "betalen", "betaling", "schuld", "achterstand",
        "openstaand", "openstaande", "aanmaning", "terugbetaling", "teruggave", "mandat", "kara", "zapłać", "zaplac", "płatność", "zaległość", "zaleglosc", "dług",
        "zwrot", "nadpłata", "जुर्माना", "भुगतान", "बकाया", "रिफंड", "denda", "pembayaran", "tunggakan", "hutang", "utang", "pengembalian", "saman", "bayad",
        "magbayad", "phạt", "tiền phạt", "nộp", "thanh toán", "nợ", "hoàn thuế", "罚款", "罰款", "缴纳", "繳納", "欠费", "欠費", "欠税", "退税", "退稅", "罰金", "未納",
        "滞納", "還付金", "還付", "支払", "벌금", "납부", "체납", "미납", "환급", "штраф", "оплатить", "оплата", "задолженность", "долг", "возврат", "غرامة", "مخالفة",
        "سداد", "مستحقات", "متأخرات", "استرداد", "ceza", "ödeme", "odeme", "borç", "borc", "gecikme", "iade", "faini", "deni", "kurejeshewa", "ค่าปรับ", "ชำระ")
    private val THREAT = listOf("arrest~", "warrant~", "seize", "seized", "seizure", "legal action", "prosecut~", "criminal case", "criminal charges", "lawsuit",
        "blocked", "suspended", "money laundering", "flagged for fraud",
        "arresto", "orden de detención", "detención", "embargo", "demanda judicial", "bloqueo", "bloqueada", "bloqueado", "suspendido", "suspendida", "prisão",
        "prisao", "mandado", "processo judicial", "bloqueio", "suspenso", "arrestation", "mandat d'arrêt", "poursuites", "saisie", "bloqué", "bloque", "suspendu",
        "haftbefehl", "festnahme", "pfändung", "pfandung", "anzeige", "strafverfahren", "gesperrt", "mandato di arresto", "pignoramento", "denuncia", "bloccato",
        "sospeso", "arrestatie", "beslag", "geblokkeerd", "areszt", "zablokowane", "zablokowany", "गिरफ्तार", "गिरफ्तारी", "ब्लॉक", "मनी लॉन्ड्रिंग", "ditangkap",
        "penangkapan", "surat perintah", "diblokir", "ditangguhkan", "pengubahan wang haram", "pencucian uang", "aresto", "huli", "kaso", "bắt giữ", "lệnh bắt",
        "khởi tố", "phong tỏa", "rửa tiền", "逮捕", "通缉", "通緝", "拘留", "洗钱", "洗錢", "冻结", "凍結", "涉嫌", "差し押さえ", "差押", "訴訟", "体捕", "체포", "구속",
        "영장", "압류", "연루", "범죄", "арест", "уголовное дело", "блокировка", "заблокирован", "القبض", "اعتقال", "حجز", "تعليق", "غسيل أموال", "tutuklama",
        "gözaltı", "gozalti", "dava", "haciz", "bloke", "kukamatwa", "kibali", "kesi", "จับกุม", "ฟอกเงิน", "อายัด")

    /** Telling the reader to pay, click, claim or verify (news shared in a chat doesn't). */
    private val ACT = listOf("pay now", "pay here", "pay the", "pay your", "click", "tap", "claim", "verify", "update", "confirm", "pague", "paga aquí", "pague aquí",
        "evite", "regularice", "solicítelo", "solicitelo", "haga clic", "pulse", "acceda", "ingrese", "regularize", "clique", "acesse", "pague agora", "payez", "réglez",
        "reglez", "cliquez", "régularisez", "jetzt bezahlen", "bezahlen sie", "klicken sie", "begleichen sie", "paga ora", "clicca", "richiedilo", "richiedi", "betaal",
        "klik", "zapłać", "zaplac", "kliknij", "bayar sekarang", "segera bayar", "magbayad", "i-click", "thanh toán ngay", "nhấp", "bấm vào", "点击", "點擊", "立即支付",
        "クリック", "お支払いください", "클릭", "납부하세요", "оплатите", "перейдите", "ادفع", "اضغط", "ödeyin", "odeyin", "tıklayın", "tiklayin", "lipa sasa", "bofya")
    private val GOV_TOKENS = listOf("gov", "gob", "gouv", "edevlet", "e-devlet", "hmrc", "dvla", "antai", "ameli", "dgt", "receita", "gosuslugi", "absher", "police",
        "polizei", "policia", "tax", "tribut", "impot", "finanzamt", "belasting", "entrate", "sars", "efiling", "mygov", "centrelink", "efcc", "nimc", "trai", "uidai",
        "aadhaar", "customs", "aduana", "zoll", "douane", "dogana", "irs", "cra-", "kra-", "ato-")
    private val CRYPTO = listOf("bitcoin", "btc", "usdt", "crypto", "cripto", "western union", "moneygram", "比特币", "仮想通貨", "비트코인", "криптовалют~")

    // ---------------------------------------------------------------- 6. parcels and customs fees
    private val PARCEL = listOf("coletul", "colet", "δέμα", "το δέμα", "посилка", "посилку",
        "encomienda", "votre colis", "آپ کا پارسل", "পার্সেল",
        "parcel", "package", "shipment", "delivery", "paquete", "envío", "envio", "encomienda", "pedido", "pacote", "encomenda", "entrega",
        "colis", "livraison", "paket", "sendung", "zustellung", "pacco", "spedizione", "consegna", "pakket", "zending", "bezorging", "przesyłka", "przesylka", "paczka",
        "पार्सल", "पैकेज", "kiriman", "pengiriman", "bưu kiện", "đơn hàng", "包裹", "快递", "快遞", "荷物", "お荷物", "配達", "택배", "배송", "посылка", "посылку",
        "отправление", "доставка", "طرد", "شحنة", "الشحنة", "kargo", "gönderi", "gonderi", "kifurushi", "mzigo", "พัสดุ")
    private val FEE = listOf("taxa", "εκ νέου", "παράδοση", "κόστος", "комісія", "ريال", "για νέα",
        "fee", "customs", "duty", "tasa", "tasas", "tarifa", "gastos", "aduana", "aduanas", "impuestos", "derechos de aduana", "taxa", "taxas", "imposto", "frete", "frais", "droits de douane", "taxe",
        "gebühr", "gebuhr", "zollgebühr", "nachporto", "tassa", "dazio", "spese", "kosten", "invoerrechten", "verzendkosten", "opłata", "oplata", "cło", "dopłata",
        "doplata", "dopłać", "shulk", "शुल्क", "biaya", "bea", "ongkir", "singil", "phí", "thuế", "费用", "手续费", "手續費", "关税", "關稅", "运费", "運費", "补交", "料金",
        "手数料", "関税", "送料", "再配達", "수수료", "관세", "배송비", "пошлина", "пошлину", "доплата", "сбор", "رسوم", "جمارك", "ücret", "ucret", "gümrük", "gumruk",
        "ada", "malipo", "ค่าธรรมเนียม", "ภาษี")
    private val HELD = listOf("nu a putut fi", "incomplet", "δεν παραδόθηκε", "ελλιπούς", "не вдалося", "ناقص",
        "held", "on hold", "pending", "could not", "couldn't", "unable", "failed", "undeliverable", "awaiting", "retenido", "retenida",
        "pendiente", "no pudo", "retido", "retida", "aguarda", "aguardando", "não foi possível", "en attente", "bloqué", "impossible", "zurückgehalten",
        "konnte nicht", "wartet", "giacenza", "in attesa", "non è stato possibile", "in afwachting", "kon niet", "niet worden bezorgd", "wstrzymana", "czeka",
        "nie można", "tertahan", "tertunda", "gagal", "naka-hold", "hindi naihatid", "bị giữ", "chưa thể", "滞留", "无法派送", "無法派送", "保管", "持ち帰り", "不在",
        "보류", "반송", "배송 불가", "задержан", "задержана", "не удалось", "ожидает", "محتجز", "معلقة", "تعذر", "bekliyor", "teslim edilemedi", "imeshikiliwa",
        "imekwama", "ค้าง", "ไม่สามารถ", "customs", "aduana", "alfândega", "douane", "zoll", "dogana", "cło", "bea cukai", "海关", "税関", "세관", "таможн~", "جمارك", "gümrük")
    private val ADDRESS = listOf("διεύθυνσης", "διεύθυνση", "адресу",
        "address", "dirección", "direccion", "endereço", "endereco", "adresse", "indirizzo", "adres", "alamat", "địa chỉ", "地址", "住所", "주소",
        "адрес", "العنوان", "anwani", "ที่อยู่")

    // ---------------------------------------------------------------- 7. blocked account, KYC
    private val ACCOUNT = listOf("account", "wallet", "card", "kyc", "sim", "cuenta", "tarjeta", "conta", "cartão", "cartao", "compte", "carte", "konto", "karte",
        "conto", "carta", "rekening", "rachunek", "karta", "खाता", "akun", "rekening", "akaun", "tài khoản", "thẻ", "账户", "帳戶", "账号", "帳號", "口座", "アカウント",
        "カード", "계좌", "계정", "카드", "счет", "счёт", "аккаунт", "карта", "حساب", "بطاقة", "hesap", "kart", "akaunti", "บัญชี")
    private val BLOCKED = listOf("blocked", "suspended", "locked", "deactivated", "frozen", "restricted", "disabled", "closed", "bloqueada", "bloqueado", "suspendida",
        "suspendido", "cancelada", "bloqueada", "suspensa", "desativada", "bloqué", "bloquée", "suspendu", "suspendue", "désactivé", "gesperrt", "deaktiviert",
        "eingeschränkt", "bloccato", "bloccata", "sospeso", "sospesa", "geblokkeerd", "opgeschort", "zablokowane", "zablokowany", "zawieszone", "ब्लॉक", "बंद",
        "निलंबित", "diblokir", "dibekukan", "ditangguhkan", "dinonaktifkan", "disekat", "na-block", "nablock", "naka-hold", "bị khóa", "bị khoá", "tạm ngưng", "冻结",
        "凍結", "封号", "封號", "停用", "异常", "異常", "停止", "ロック", "利用停止", "정지", "차단", "잠김", "заблокирован", "заблокирована", "приостановлен",
        "موقوف", "محظور", "تعليق", "مجمد", "askıya", "askiya", "bloke", "kapatıldı", "imefungwa", "imesimamishwa", "ระงับ", "ถูกล็อก")
    private val VERIFY = listOf("verify", "update", "confirm", "kyc", "verifique", "verificar", "actualice", "actualizar", "confirme", "atualize", "atualizar", "confirmar",
        "vérifiez", "verifiez", "mettre à jour", "confirmez", "bestätigen", "bestatigen", "aktualisieren", "verifizieren", "verifica", "aggiorna", "conferma",
        "bevestig", "controleer", "zweryfikuj", "potwierdź", "potwierdz", "सत्यापित", "अपडेट", "verifikasi", "perbarui", "konfirmasi", "kemas kini", "i-verify",
        "i-update", "xác minh", "cập nhật", "验证", "驗證", "更新", "认证", "認證", "確認", "本人確認", "인증", "확인", "업데이트", "подтвердите", "обновите",
        "تحقق", "تحديث", "تأكيد", "doğrulayın", "dogrulayin", "güncelleyin", "guncelleyin", "thibitisha", "sasisha", "ยืนยัน")

    // ---------------------------------------------------------------- 8. paid "tasks" and fake jobs
    private val JOB = listOf("job", "part time", "part-time", "work from home", "trabajo", "empleo", "medio tiempo", "desde casa", "trabalho", "emprego", "renda extra",
        "meio período", "travail", "emploi", "temps partiel", "nebenjob", "heimarbeit", "teilzeit", "lavoro", "bijbaan", "thuiswerk", "praca", "dorywcza", "नौकरी",
        "naukri", "ghar baithe", "kerja", "paruh waktu", "lowongan", "kerja sambilan", "trabaho", "raket", "việc làm", "làm thêm", "cộng tác viên", "兼职", "兼職",
        "刷单", "刷單", "副業", "アルバイト", "バイト", "在宅", "알바", "부업", "재택", "работа", "подработка", "удаленн~", "عمل من المنزل", "وظيفة", "دوام جزئي",
        "evden çalış", "ek iş", "kazi", "ajira")
    private val PER_DAY = listOf("daily", "per day", "a day", "/day", "al día", "al dia", "por día", "por dia", "diario", "diária", "diaria", "ao dia", "par jour",
        "pro tag", "täglich", "taglich", "al giorno", "per dag", "dziennie", "प्रतिदिन", "रोज", "roz", "per hari", "sehari", "harian", "kada araw", "araw-araw",
        "mỗi ngày", "một ngày", "每天", "日赚", "日賺", "日结", "日結", "一天", "日給", "日払い", "하루", "일당", "일급", "в день", "ежедневно", "يوميا", "في اليوم",
        "günlük", "gunluk", "kwa siku", "ต่อวัน")
    private val TASK_SIGNS = listOf("telegram", "刷单", "刷單", "like videos", "likes", "youtube", "tiktok", "rate products", "write reviews", "line id", "ライン",
        "me gusta", "dar like", "curtir", "curtidas", "liken", "mettere like", "polub", "like karna", "like karo", "suka video", "i-like", "thích video", "点赞", "點讚",
        "いいね", "좋아요", "лайк", "لايك", "إعجاب", "beğen", "kupenda")

    // ---------------------------------------------------------------- 9-17. other scripts
    private val KIDNAP = listOf("kidnapped", "kidnap", "ransom", "tenemos a tu", "secuestrado", "secuestrada", "secuestramos", "rescate", "sequestramos", "sequestrado",
        "sequestrada", "resgate", "nous avons votre", "kidnappé", "enlevé", "rançon", "entführt", "lösegeld", "rapito", "rapita", "riscatto", "ontvoerd", "losgeld",
        "porwany", "porwana", "okup", "अपहरण", "kidnap kar", "diculik", "tebusan", "kinidnap", "bắt cóc", "tiền chuộc", "绑架", "綁架", "赎金", "贖金", "誘拐", "身代金",
        "납치", "몸값", "похитили", "выкуп", "خطفنا", "اختطاف", "فدية", "kaçırdık", "fidye", "tumemteka", "fidia", "ลักพาตัว", "ค่าไถ่")
    private val SAFE_ACCOUNT = listOf("akaun bank negara", "ke akaun bank", "โอนเงินในบัญชีทั้งหมด", "มาตรวจสอบ", "τραπεζικό λογαριασμό ασφαλείας",
        "指定账户", "指定賬戶", "指定帳戶", "резервный счет", "резервный счёт", "cuenta segura", "cuenta de seguridad", "conta segura", "conta de segurança", "compte sécurisé", "compte securise",
        "compte de sécurité", "sicheres konto", "sicherheitskonto", "conto sicuro", "conto di sicurezza", "veilige rekening", "bezpieczne konto", "rekening aman",
        "rekening penampungan", "akaun selamat", "ligtas na account", "tài khoản an toàn", "安全账户", "安全帳戶", "安全账号", "安全な口座", "안전계좌", "안전 계좌",
        "безопасный счет", "безопасный счёт", "резервный счет", "حساب آمن", "güvenli hesap", "akaunti salama", "บัญชีที่ปลอดภัย", "บัญชีปลอดภัย")
    private val DIGITAL_ARREST = listOf("digital arrest", "online arrest", "virtual arrest", "virtual custody", "डिजिटल अरेस्ट", "डिजिटल गिरफ्तारी")
    private val CONTRABAND = listOf("drugs", "mdma", "narcotics", "fake passports", "illegal items", "contraband", "ड्रग्स")
    private val TELECOM = listOf("trai", "telecom regulatory", "department of telecom", "dot officer", "telecom department", "ट्राई", "दूरसंचार")
    private val DISCONNECT = listOf("disconnect~", "deactivat~", "block~", "suspend~", "बंद", "काट")
    private val AWARE = listOf("never ask", "will never ask", "never call you", "will never call", "never request", "never contact you", "never share", "beware", "be aware", "be careful", "watch out", "no such thing",
        "scammers", "fraudsters", "is a scam", "are scams", "do not share", "don't share", "report fraud", "nunca le pediremos", "nunca te pediremos", "nunca pedimos",
        "nunca solicitamos", "nunca vamos", "jamais", "ne vous demandera jamais", "niemals", "wir werden sie nie", "non ti chiederemo mai", "mai ti chiederemo",
        "vragen nooit", "nooit om", "nigdy nie", "कभी नहीं", "कभी भी", "सावधान", "tidak pernah", "jangan pernah", "waspada", "hindi kailanman", "mag-ingat",
        "không bao giờ", "cảnh giác", "绝不会", "決不會", "谨防", "謹防", "決して", "ご注意", "절대로 요구", "주의하세요", "никогда не", "осторожно", "لن نطلب",
        "لا نطلب", "احذر", "asla", "dikkat", "kamwe", "tahadhari", "ระวัง")
    /** A warning or awareness text that quotes scam scripts rather than running one. */
    fun aware(p: String) = has(p, AWARE)

    /** Pressure words in other languages (blocked, verify, fee, unpaid, prize...). English pressure is read by [ScamReasoner]. */
    private val ENGLISH = setOf("blocked", "suspended", "locked", "deactivated", "frozen", "restricted", "disabled", "closed", "verify", "update", "confirm",
        "fee", "customs", "duty", "held", "on hold", "pending", "could not", "couldn't", "unable", "failed", "undeliverable", "awaiting", "pay", "penalty", "owe",
        "outstanding", "overdue", "unpaid", "debt", "refund", "rebate")
    private val PRESSURE_INTL by lazy { (BLOCKED + VERIFY + FEE + HELD + DEMAND + PRIZE).filter { it !in ENGLISH }.distinct() }
    fun pressure(p: String) = has(p, PRESSURE_INTL)
    private val USSD = Regex("""\*\d{2,4}(?:\*[\d#]+)*#?""")
    private val WIN by lazy { listOf("won", "winner", "prize", "reward", "you have been selected", "lucky draw") + PRIZE }
    private val PIN = listOf("pin", "enter your pin", "weka pin", "namba ya siri", "pin yako", "your pin", "secret code")
    private val PRIZE = listOf("para ma-claim", "raffle",
        "nanalo", "nanalo ka",  "बधाई", "मंजूर", "आवास योजना", "valor esquecido", "foi liberado", "нараховано допомогу", "нараховано",
        "hongera", "umeshinda", "مبارک ہو", "انعام", "বিজয়ী", "পুরস্কার", "tahniah", "ألف مبروك", "ربحت",
        "ganaste", "has ganado", "premio", "ganador",
        "ganhou", "você ganhou", "voce ganhou", "prêmio", "premio", "sorteado", "vous avez gagné", "gagnant", "gewonnen", "gewinner", "gewinnspiel", "hai vinto",
        "vincitore", "winnaar", "prijs", "wygrałeś", "wygrales", "wygrana", "nagroda", "आपने जीता", "इनाम", "लॉटरी", "kbc lottery", "kbc lucky", "anda menang", "pemenang",
        "hadiah", "undian", "nanalo ka", "panalo", "premyo", "trúng thưởng", "giải thưởng", "中奖", "中獎", "获奖", "獲獎", "当選", "賞金", "당첨", "경품", "вы выиграли",
        "выигрыш", "приз", "ربحت", "فزت", "جائزة", "الفائز", "kazandınız", "kazandiniz", "ödül", "odul", "çekiliş", "cekilis", "umeshinda", "mshindi", "zawadi",
        "ถูกรางวัล", "รางวัล")
    private val PRIZE_FEE = listOf("رجسٹریشن فیس", "फाइल चार्ज", "रजिस्ट्रेशन फीस", "pague a guia", "guia de", "magpadala ng", "frais de dossier", "pesa iingie",
        "usajili", "ya usajili", "فیس بھیجیں", "رسوم لاستلام", "ফি পাঠান",
        "tasa", "cuota", "envío", "gastos", "taxa", "frete", "frais", "gebühr", "spese",
        "tassa", "kosten", "opłata", "शुल्क", "biaya", "biaya admin", "ongkir", "pajak", "bayad", "phí", "thuế", "手续费", "手續費", "费用", "运费", "税", "手数料", "送料",
        "수수료", "배송비", "세금", "комиссия", "пошлина", "налог", "رسوم", "ضريبة", "ücret", "vergi", "ada", "ushuru", "ค่าธรรมเนียม")
    private val ID_NUMBER = listOf("social insurance number", "national insurance number", "ni number", "aadhaar", "आधार", "pan card",
        "pan number", "cpf", "curp", "your nin", "nin has", "nin is", "nin will", "bvn", "ghana card", "huduma", "national id", "ktp", "nik anda", "身份证", "身份證",
        "マイナンバー", "주민등록번호", "주민번호", "снилс", "ваш паспорт", "الهوية الوطنية", "رقم الهوية", "tc kimlik", "kimlik numaranız")
    private val ID_STATE = listOf("suspended", "blocked", "deactivated", "cancelled", "canceled", "frozen", "barred", "misused", "linked to illegal", "used in",
        "money laundering", "illegal", "crime", "suspendido", "bloqueado", "cancelado", "suspenso", "irregular", "suspendu", "bloqué", "gesperrt", "missbraucht",
        "sospeso", "bloccato", "geblokkeerd", "zablokowany", "निलंबित", "ब्लॉक", "बंद", "diblokir", "dinonaktifkan", "na-block", "bị khóa", "冻结", "凍結", "停用",
        "涉嫌", "停止", "不正利用", "정지", "도용", "범죄", "заблокирован", "приостановлен", "موقوف", "محظور", "متورط", "askıya", "askiya", "bloke", "imefungiwa")
    private val POWER = listOf("electricity", "electric", "power", "light bill", "बिजली", "bijli", "luz", "energia", "électricité", "electricite", "strom", "corrente",
        "stroom", "prąd", "prad", "listrik", "kuryente", "điện", "电费", "電費", "停电", "停電", "電気", "전기", "электричеств~", "الكهرباء", "elektrik", "umeme", "ไฟฟ้า")
    private val CUT = listOf("disconnect~", "cut off", "will be cut", "shut off", "काट", "कट जाएगा", "कटेगा", "band ho", "cortada", "cortado", "corte", "suspendido",
        "coupé", "coupure", "abgeschaltet", "gesperrt", "staccata", "afgesloten", "odcięty", "diputus", "dipadamkan", "puputulan", "cắt điện", "停电", "停電", "停止",
        "단전", "отключ~", "قطع", "kesilecek", "kesintisi", "kukatwa", "ตัดไฟ")
    private val BILL_REASON = listOf("bill", "not update", "not paid", "unpaid", "previous month", "payment", "बिल", "bakaya", "बकाया", "factura", "recibo", "conta de luz",
        "facture", "rechnung", "bolletta", "rekening", "rachunek", "tagihan", "bayarin", "hóa đơn", "账单", "帳單", "料金", "요금", "счет", "فاتورة", "fatura", "bili", "บิล")
    private val MAINTENANCE = listOf("maintenance", "repair", "repairs", "upgrade", "planned", "scheduled work", "restored", "outage", "mantenimiento", "manutenção",
        "travaux", "wartung", "manutenzione", "onderhoud", "konserwacja", "perbaikan", "pemeliharaan", "bảo trì", "检修", "工事", "점검", "ремонт", "صيانة", "bakım")
    private val SOON = listOf("today", "tonight", "immediately", "within", "hours", "minutes", "hoy", "esta noche", "inmediatamente", "hoje", "esta noite", "imediatamente",
        "aujourd'hui", "ce soir", "immédiatement", "heute", "sofort", "oggi", "stasera", "subito", "vandaag", "vanavond", "dzisiaj", "dziś", "आज", "आज रात", "तुरंत",
        "aaj raat", "turant", "hari ini", "malam ini", "segera", "ngayon", "mamayang gabi", "hôm nay", "tối nay", "ngay", "今天", "今晚", "立即", "今日", "今夜", "直ちに",
        "오늘", "즉시", "сегодня", "немедленно", "اليوم", "الليلة", "فوراً", "فورا", "bugün", "bu gece", "hemen", "leo", "usiku huu", "haraka", "วันนี้", "ทันที")
    private val INVITE = listOf("부고", "별세", "장례식장", "청첩장", "모바일 청첩장", "결혼식", "obituary", "funeral notice", "funeral details",
        "wedding invitation", "undangan pernikahan", "undangan digital", "surat undangan", "undangan perkahwinan", "jemputan kahwin", "kad jemputan",
        "convite de casamento", "invitación de boda", "faire-part", "शादी का कार्ड", "शादी का निमंत्रण", "訃報", "結婚式の招待", "讣告", "婚礼请柬")
    private val APK_NAME = Regex("""(?<![\p{L}\p{N}])[\p{L}\p{N}_\-]{2,40}\.(?:apk|xapk|apks)(?![\p{L}\p{N}])""")

    // A wallet brand or an ordinary approval request alone is insufficient evidence.
    private val WALLETS = listOf(
        "mobile money", "mobile wallet", "wallet", "momo", "m-pesa", "mpesa", "m pesa", "airtel money",
        "orange money", "telecel cash", "vodafone cash", "at money", "tigo pesa", "mixx by yas", "wave",
        "gcash", "maya wallet", "upi", "pix", "bizum", "mercado pago", "yape", "nequi", "billetera",
        "carteira digital", "यूपीआई", "bkash", "easypaisa", "jazzcash", "paytm", "phonepe", "zalopay",
        "moov money", "free money", "ecocash", "emola", "m-kesh", "mkesh", "telebirr",
        "cbe birr", "zaad", "evc plus", "edahab", "opay", "palmpay", "fawry",
        "المحفظة", "محفظتك", "فودافون كاش", "اورنج كاش", "أورنج كاش")
    // A collect request is itself a payment instruction. The sender, country and
    // currency need not be known to check which direction the money would move.
    private val APPROVAL_CONTEXT = WALLETS + listOf(
        "collect request", "request to pay", "request-to-pay")
    private val WALLET_APPROVE = listOf(
        "approve the prompt", "accept the prompt", "approve this request", "approve the payment", "approve the debit",
        "approve the collect request", "approve this collect request", "accept the collect request", "accept this collect request",
        "approve the upi collect request", "accept the upi collect request", "enter your upi pin", "approve this payment request",
        "approve the request to pay", "accept the request to pay", "accept the payment request", "approve the withdrawal",
        "approve this debit", "authorise the debit", "authorize the debit", "approve the cash out", "approve the cash-out",
        "validez la demande de paiement", "confirmez le paiement", "acceptez la demande de paiement",
        "aprueba la solicitud", "apruebe la solicitud", "acepta la solicitud de pago", "acepte la solicitud de pago",
        "autoriza el pago", "autorice el pago", "confirme o pagamento", "aprove a cobrança", "aceite a cobrança",
        "रिक्वेस्ट स्वीकार करें", "यूपीआई पिन डालें", "upi पिन डालें",
        "enter your pin", "enter your momo pin", "confirm the withdrawal", "approve the request",
        "validez la demande", "acceptez la demande", "confirmez le retrait", "entrez votre code secret",
        "kubali ombi", "thibitisha ombi", "weka pin yako", "ingiza pin", "thibitisha malipo",
        "aceite o pedido", "aprove o pedido", "confirme o levantamento", "digite o seu pin", "insira o pin",
        "وافق على الطلب", "وافق على السحب", "أدخل الرقم السري", "ادخل الرقم السري")
    private val WALLET_CREDIT = listOf(
        "to receive", "to get your refund", "to claim", "to collect your money", "to reverse", "to cancel the debit",
        "to get paid", "to collect your refund", "to release your funds", "to cancel the withdrawal",
        "para recibir el dinero", "para recibir su dinero", "para recibir tu dinero", "para recibir el reembolso",
        "para recibir el pago", "para cobrar el reembolso", "para cancelar el débito", "पैसे पाने के लिए", "पैसे प्राप्त करने के लिए",
        "pour recevoir", "pour obtenir votre remboursement", "pour toucher", "pour annuler",
        "kupokea", "ili upokee", "ili upate", "kurejeshewa", "kufuta muamala",
        "para receber", "para obter o reembolso", "para cancelar", "para resgatar",
        "لاستلام", "لتلقي", "لاسترداد", "لإلغاء التحويل")
    private val WALLET_ERROR = listOf(
        "wrong transfer", "wrong payment", "mistaken transfer", "sent in error", "by mistake", "wrong number", "mistakenly", "accidentally sent", "par erreur",
        "mauvais numéro", "kimakosa", "kwa makosa", "namba isiyo sahihi", "por engano", "por erro",
        "بالخطأ", "بالغلط", "رقم خاطئ")
    private val WALLET_RETURN = listOf(
        "send it back", "send back", "send the money back", "transfer it back", "refund me", "pay me back",
        "send the funds back", "send the amount back", "send the difference back", "refund the difference",
        "return the excess", "refund the excess", "send back the difference", "reverse it to", "reverse the payment to", "reverse the money to",
        "reverse the transfer to", "reverse the amount to", "reverse to this number", "refund the money to", "send it back to",
        "send it to this number", "refund to this number", "return the funds to", "envíame el dinero de vuelta",
        "renvoyez", "renvoie", "remboursez-moi", "retourne les fonds", "nirudishie", "rudisha pesa", "nitumie tena",
        "devolva", "devolve", "envie de volta", "mande de volta", "أعد المبلغ", "اعد المبلغ", "رجع الفلوس", "حولها لي")
    private val WALLET_PREPAY = listOf(
        "pay a fee", "pay the fee", "pay a processing fee", "pay the processing fee", "pay an activation fee", "pay first",
        "payez les frais", "versez les frais", "payer les frais", "lipa ada", "lipa kwanza", "tuma ada",
        "pague a taxa", "pague uma taxa", "pagar uma taxa", "ادفع الرسوم", "ادفع رسوم", "سدد الرسوم")
    private val WALLET_PAYOUT = listOf(
        "loan", "grant", "prize", "refund", "winnings", "relief funds", "cash reward",
        "prêt", "subvention", "gain", "remboursement", "prix gagné", "mkopo", "ruzuku", "zawadi",
        "empréstimo", "subsídio", "prémio", "prêmio", "reembolso", "القرض", "قرض", "الجائزة", "المنحة", "جائزة")
    private val WALLET_CAUTION = listOf(
        "never approve", "don't approve", "do not approve", "never pay", "do not pay", "never enter", "do not enter",
        "never accept", "don't accept", "do not accept", "do not authorize", "do not authorise", "never confirm",
        "ne validez pas", "n’acceptez pas", "n'acceptez pas", "ne confirmez pas", "no apruebe", "no apruebes",
        "no acepte", "no aceptes", "nunca apruebes", "nunca apruebe", "no autorice", "no autorices",
        "não aprove", "nunca aprove", "não confirme", "usithibitishe", "usiingize", "न डालें", "नहीं डालें", "स्वीकार न करें",
        "ne validez jamais", "ne payez jamais", "ne cliquez pas", "ne partagez jamais", "usikubali", "usilipe", "usiweke",
        "nunca aceite", "não aceite", "nunca pague", "não pague", "لا توافق", "لا تدفع", "لا تدخل")

    /** Setup signs may cross a message boundary. An action must be present in the new text. */
    internal enum class Cue(val setup: Boolean = false) {
        NEW_NUMBER(true), WALLET_ERROR(true), WALLET_CREDIT(true), WORK(true), SECRECY(true), AGENCY(true), SUPPORT(true), PRIZE(true), SCRATCH(true), PRIZE_FEE, CARD_SECRET,
        APPROVE, RETURN, PAY, POSSIBLE_PAYMENT, UPFRONT, DEBT, HAND_OVER, BOUNDARY
    }

    private val history = Regex("""(?im)^[ \t]*(?:>|on [^\n]{1,180} wrote:|[- ]*original message[- ]*\r?$)""")
    private val webAddress = Regex("""(?i)(?:https?://|www\.)\S+|\b[\w-]+\.[a-z]{2,}(?:/\S*)?""")
    private val caution = Regex("""\b(?:beware|scammers?|fraudsters?|example of|never|do not (?:send|pay|transfer|approve|refund)|don't (?:send|pay|transfer|approve|refund)|no need to|already paid|payment received|i paid|we will not|we won't)\b""")
    private val sentYou = Regex("""\bi sent you\b""")
    private val transferOrder = Regex("""\b(?:m[aá]ndame (?:dinero|plata)|env[ií]ame dinero|transfi[eé]reme|hazme una transferencia|schick mir geld|leih mir geld|fais-moi un virement|envoie-moi de l'argent|mandami dei soldi|prestami dei soldi|fammi un bonifico|leen me geld|maak over|faz um pix|manda um pix)\b""")
    private val statement = Regex("""\b(?:(?:i|we|they|he|she)(?:'ll| will| can| should| might| could| may| want to| need to| have to| already)? (?:send|pay|transfer|wire|approve|buy)|(?:do not|don't|dont|avoid|never) (?:wire|lend|deposit|buy|purchase|cover|give|share|tell|transfer|pay|send|approve|refund)|no (?:me )?(?:mandes|envies|envíes|transfieras)|nicht uberweisen|nicht überweisen|sin pagar)\b""")
    private val transferAsk = Regex("""\b(?:pay|wire|send|transfer|lend|deposit|buy|purchase|cover)\b[^.!?\n]{0,38}(?:\b(?:funds|money|cash|deposit|fee|bill|payment|gift cards?|cedis|ghs|dollars)\b|[$€£₵₹]\s*\d)""")
    private val feeAsk = Regex("""\b(?:pay|send|transfer|deposit)\b[^.!?\n]{0,45}\b(?:registration|application|training|activation|processing|upfront|advance) (?:fee|deposit|payment)\b""")
    private val secrecy = Regex("""\b(?:between us|keep (?:it|this) secret|do not tell|don't tell|keep this private|tell nobody)\b""")
    private val agencyClaim = Regex("""\b(?:from|with|this is|representing) (?:the )?(?:irs|hmrc|fbi|ghana revenue authority|tax office|police|social security administration)\b""")
    private val debt = Regex("""\b(?:you owe|pay now|pay (?:the|your) (?:fine|debt|taxes|penalty)|settle (?:the|your) debt)\b""")
    private val supportClaim = Regex("""\b(?:fraud (?:team|department)|security (?:team|department)|technical support|account support|bank support)\b""")
    private val handOver = Regex("""\b(?:send|share|tell|read|give|forward|text|reply)\b[^.!?\n]{0,30}\b(?:otp|pin|one[ -]time (?:code|password)|security code|verification code|login code|passcode)\b""")

    internal fun cues(body: String): Set<Cue> {
        if (body.length > 1200) return setOf(Cue.BOUNDARY)
        val active = body.take(history.find(body)?.range?.first ?: body.length)
        val p = Canon.plain(Household.withoutOffers(Advice.without(webAddress.replace(active, " "))))
        if (p.isBlank() || statement.containsMatchIn(p) || caution.containsMatchIn(p) || has(p, WALLET_CAUTION) || aware(p) ||
            ScamSpanish.warns(p) || QuietRequest.aboutScams(p) || Household.celebration(p)) return setOf(Cue.BOUNDARY)
        // Record only an explicit wallet mistake. An ordinary transfer still ends the sequence.
        if (sentYou.containsMatchIn(p)) return if (near(p, WALLETS, WALLET_ERROR, 120))
            setOf(Cue.WALLET_ERROR) else setOf(Cue.BOUNDARY)
        return buildSet {
            if (PrizeRequests.won(p)) add(Cue.PRIZE)
            if (PrizeRequests.card(p)) add(Cue.SCRATCH)
            if (PrizeRequests.fee(p)) add(Cue.PRIZE_FEE)
            if (PrizeRequests.code(p)) add(Cue.CARD_SECRET)
            if (has(p, NEW_NUMBER)) add(Cue.NEW_NUMBER)
            if (has(p, WALLETS) && has(p, WALLET_ERROR)) add(Cue.WALLET_ERROR)
            if (has(p, APPROVAL_CONTEXT) && has(p, WALLET_CREDIT) && !nonFinancial.containsMatchIn(p)) add(Cue.WALLET_CREDIT)
            if (has(p, WALLET_APPROVE) && !declinedApproval(p)) add(Cue.APPROVE)
            if (has(p, WALLET_RETURN) && !noReturn.containsMatchIn(p)) add(Cue.RETURN)
            if (has(p, JOB)) add(Cue.WORK)
            if (secrecy.containsMatchIn(p)) add(Cue.SECRECY)
            if (agencyClaim.containsMatchIn(p)) add(Cue.AGENCY)
            if (supportClaim.containsMatchIn(p)) add(Cue.SUPPORT)
            if (transferAsk.containsMatchIn(p) || transferOrder.containsMatchIn(p)) add(Cue.PAY)
            else if (has(p, MONEY_ASK)) add(Cue.POSSIBLE_PAYMENT)
            if (feeAsk.containsMatchIn(p)) add(Cue.UPFRONT)
            if (debt.containsMatchIn(p)) add(Cue.DEBT)
            if (handOver.containsMatchIn(p)) add(Cue.HAND_OVER)
        }
    }

    private val refused = Regex("""\b(?:declined|refused|rejected|failed|unable|chose not) to (?:approve|accept|authori[sz]e|confirm)|\b(?:did not|didn't|cannot|can't|should not|shouldn't|must not|never|do not|don't) (?:approve|accept|authori[sz]e|confirm|enter)\b""")
    private val nonFinancial = Regex("""\bto (?:receive|claim) (?:a |an |the |your )?(?:receipt|confirmation|notifications?|alerts?|updates?|statements?|messages?|goods|delivery|order|tickets?|email|sms)\b""")
    internal fun declinedApproval(text: String) = refused.containsMatchIn(text) || has(text, WALLET_CAUTION)

    private val creditNotice = listOf("you have received", "you received", "you've received", "payment received",
        "money received", "funds received", "has been credited", "you have been credited", "wallet credited", "payment confirmed", "cash received",
        "vous avez reçu", "umepokea", "você recebeu", "has recibido", "ha recibido")
    private val noReturn = Regex("""\b(?:don't|do not|never|should not|must not|declined to|refused to|failed to|unable to|no need to|will automatically|we will|i will) (?:send|transfer|reverse|refund|return|pay)|\b(?:ne renvoyez pas|usirudishe|não devolva|no devuelvas)\b""")
    private val walletSpace = Regex("""\s+""")
    // AMOUNT elsewhere only looks for the first digit after a currency prefix.
    // The deposit clause needs a complete amount, including multi-digit local formats.
    private const val WALLET_NUMBER = """\p{Nd}{1,16}(?:[ .,'’٬٫]\p{Nd}{1,3}){0,5}"""
    private const val WALLET_UNIT = """(?:[\p{Sc}]|r[$]|usd|gbp|eur|sgd|inr|php|mxn|brl|bdt|pkr|vnd|idr|myr|aed|sar|cop|pen|rs\.?|rp\.?|pesos?|rupees?)"""
    private val depositAmount = Regex("""(?:$WALLET_UNIT\s{0,3}$WALLET_NUMBER|$WALLET_NUMBER\s{0,3}$WALLET_UNIT)""")
    private val depositToUnlock = Regex("""(?:^|[.:!?;]\s*|\b(?:please|kindly|you must|you need to) )deposit (?:a further |another )?([^!?;]{1,32}?) (?:to (?:unlock|release|withdraw|access)|before you can withdraw) (?:your |the |pending ){0,3}(?:earnings|commissions?|profits?|withdrawal)\b""")

    // Ignore a standalone code reminder only. A warning quoting a payment request remains intact.
    private val codeReminder = Regex("""(?m)(?:^|(?<=[.!?;]))[ \t]*(?:never|do not|don't) share (?:your |the )?(?:otp|pin|verification code)(?: with anyone)?[.!?;](?=\s|$)""")
    private val releaseOrder = Regex("""(?:^|[.!?;:\n])\s*(?:please |kindly )?(?:(?:release|ship|hand over|dispatch) (?:the |my )?(?:goods|item|order|parcel|package|phone|it) (?:right now|now|immediately|without checking|before checking)|(?:entrega|envía) (?:el pedido|el paquete|la mercancía) (?:ahora|ya)|(?:entregue|envie) (?:o pedido|a mercadoria) agora|(?:livrez|expédiez) (?:le colis|la marchandise) maintenant)\b""")

    /** Require all three signals in a short span. A credit notice alone should never ask a seller to ship. */
    private fun handover(p: String): Proof? {
        val order = releaseOrder.find(p) ?: return null
        val claim = p.substring(maxOf(0, order.range.first - 260), order.range.first)
        if (!has(claim, creditNotice) || !(AMOUNT.containsMatchIn(claim) || AfricaMoney.hasAmount(claim))) return null
        return Proof("walletgoods", "A payment claim pressures you to hand over goods. Open your own wallet and check the transaction before releasing anything.", true)
    }

    /** An incoming credit is a claim, not proof. Only flag an accompanying request to send money back. */
    internal fun walletReturn(text: String): Proof? {
        if (!has(text, WALLET_RETURN)) return null
        val p = text.take(history.find(text)?.range?.first ?: text.length).replace(walletSpace, " ")
        if (noReturn.containsMatchIn(p) || has(p, WALLET_CAUTION) || aware(p) || ScamSpanish.warns(p)) return null
        val receipt = before(p, creditNotice, WALLET_RETURN, 260) &&
            (AMOUNT.containsMatchIn(p) || AfricaMoney.hasAmount(p))
        if (!(receipt || near(p, WALLET_ERROR, WALLET_RETURN, 120)) || !has(p, APPROVAL_CONTEXT)) return null
        return Proof("reversal", "Claims a mistaken wallet payment and asks for money back. Check your account and use the provider's official reversal process.", true)
    }

    /** A normal collect request does not say that authorizing a payment releases a credit. */
    internal fun walletApproval(text: String): Proof? {
        if (!has(text, APPROVAL_CONTEXT)) return null
        val current = text.take(history.find(text)?.range?.first ?: text.length)
        val p = current.replace(walletSpace, " ")
        if (!near(p, WALLET_APPROVE, WALLET_CREDIT, 100) || declinedApproval(p) ||
            nonFinancial.containsMatchIn(p) || aware(p) || ScamSpanish.warns(p)) return null
        return Proof("walletprompt", "Asks you to authorize a wallet action to receive money or cancel a debit. Decline unexpected requests and check your own wallet directly.", true)
    }

    /** The message screener, receipt viewer and manual payment review use the same evidence. */
    internal fun walletProofs(text: String): List<Proof> {
        if (!has(text, APPROVAL_CONTEXT)) return emptyList()
        val p = text.take(history.find(text)?.range?.first ?: text.length).replace(codeReminder, " ")
        if (aware(p) || ScamSpanish.warns(p)) return emptyList()
        return buildList {
            walletApproval(p)?.let(::add)
            walletReturn(p)?.let(::add)
            if (!has(p, WALLETS) || has(p, WALLET_CAUTION)) return@buildList
            handover(p)?.let(::add)
            val normalized = p.replace(walletSpace, " ")
            if (near(normalized, WALLET_PREPAY, WALLET_PAYOUT, 100) || depositToUnlock.findAll(normalized).any {
                    val amount = it.groupValues[1]
                    depositAmount.matches(amount) || AfricaMoney.amount.matches(amount)
                })
                add(Proof("walletfee", "Demands money upfront for a promised payout. Check the offer independently with the provider before paying.", true))
        }
    }

    internal fun allowlisted(u: UrlVerdict) = UrlFeaturizer.parse(u.finalUrl).let { UrlFeaturizer.isAllowlisted(it) }
    internal fun riskyLink(u: UrlVerdict): Boolean {
        val p = UrlFeaturizer.parse(u.finalUrl)
        return u.severity >= Severity.MEDIUM || p.tld in UrlFeaturizer.BAD_TLDS || p.host in UrlFeaturizer.SHORTENERS || HostNames.display(p.host).count { it == '-' } >= 2 ||
            BrandNames.imitated(p) || p.tld in setOf("xin", "cyou", "lat", "win", "info", "bond", "vip", "icu", "top", "cfd", "sbs")
    }

    // ---------------------------------------------------------------- what the message is about, and links that only pretend
    private val POLICE = listOf("थाने", "दरोगा", "สภ.", "başkomiser", "komiser", "inspektor", "поліція",
        "police", "policía", "policia", "guardia civil", "fiscalía", "polícia", "gendarmerie", "polizei", "kriminalpolizei", "staatsanwalt~", "polizia", "carabinieri", "politie", "policja", "prokurator~", "полиция", "следовател~", "фсб",
        "мвд", "прокурор~", "центробанк", "polis", "polise", "savcı", "savcıyım", "savcılık", "jandarma", "الشرطة", "شرطة", "النيابة", "पुलिस", "थाना", "پولیس", "পুলিশ", "polisi", "pdrm", "công an", "ตำรวจ", "公安", "警察", "检察", "檢察", "警視庁", "경찰", "검찰")
    private val VALUABLES = listOf("χρυσαφικά", "μετρητά", "altın ve para", "altın ve parayı", "altın",
        "schmuck", "gold", "bargeld", "ihr geld", "geld und", "dinero", "joyas", "oro", "bijoux", "argent", "or et", "gioielli", "soldi", "sieraden", "geld", "biżuteri~", "pieniądze", "деньги", "золото", "paranızı", "altın~", "altınlarınızı", "الذهب", "أموالك", "पैसे", "gelang", "uang", "tiền", "vàng", "เงิน", "ทอง", "钱", "黄金", "現金", "현금")
    private val HAND_OVER = listOf("teslim etmeniz", "να τα πάρει", "θα περάσει",
        "geben sie", "übergeben", "aushändigen", "zur sicherheit", "entregue", "entregar", "entregárselo", "remettez", "remettre", "consegni", "consegnare", "geef uw", "meegeven", "przekaż", "przekazać", "отдайте", "передайте", "teslim ed~", "teslim edin", "سلّم", "सौंप", "serahkan", "giao cho", "ส่งมอบ", "交给", "交給", "渡して", "건네")
    private val RELATIVE = listOf("εγγονού σου", "εγγονός", "ο γιος σου", "आपका लड़का", "लड़का", "ваш син", "ваш сын",
        "tu hijo", "tu hija", "su hijo", "su hija", "seu filho", "sua filha", "votre fils", "votre fille", "ihr sohn", "ihre tochter", "suo figlio", "sua figlia", "uw zoon", "uw dochter", "twój syn", "twoja córka", "ваш сын", "ваша дочь", "мама, я попал", "мама, я попала", "oğlunuz", "kızınız", "ابنك", "ابنتك", "आपका बेटा", "आपकी बेटी", "بیٹا", "ছেলে", "anak anda", "anak ibu", "con trai", "con gái", "ลูกชาย", "ลูกสาว", "你儿子", "你女儿", "息子さん", "娘さん", "아드님", "따님")
    private val IN_TROUBLE = listOf("χειρουργείο",
        "ατύχημα", "पकड़ा गया", "केस में", "ditilang", "ditahan di",
        "accidente", "detenido", "detenida", "acidente", "preso", "presa", "accident", "arrêté", "unfall", "festgenommen", "incidente", "arrestato", "ongeluk", "wypadek", "аварию", "сбил", "задержан", "kaza", "gözaltı~", "حادث", "حادثة", "हिरासत", "दुर्घटना", "एक्सीडेंट", "حراست", "হেফাজতে", "kecelakaan", "ditahan", "tai nạn", "อุบัติเหตุ", "车祸", "車禍", "被抓", "事故", "사고")
    private val GET_MONEY = listOf("χρήματα", "μετρητά",
        "μάζεψε", "गूगल पे कर", "कर दो",
        "deposite", "deposita", "depositar", "deposite", "envoyez", "payez", "zahlen", "überweisen", "pagare", "betalen", "zapłać", "нужны деньги", "переведите", "gönderin", "ادفع", "أرسل", "भेजो", "भेजें", "पैसे", "بھیج", "পাঠান", "kirim", "transfer", "chuyển", "โอน", "转", "轉", "汇", "振り込", "払", "송금", "입금", "bizum", "pix", "oxxo")
    private val BANK_HELP = listOf("служба безпеки", "безпеки приватбанку",
        "servicio de fraude", "departamento de fraude", "servicio de seguridad", "central de segurança", "central de seguranca", "service fraude", "service de sécurité", "betrugsabteilung", "sicherheitsabteilung", "ufficio frodi", "fraudeafdeling", "dział bezpieczeństwa", "служба безопасности", "موظف البنك", "güvenlik birimi")
    private val CANCEL_IT = listOf("заблокував", "заблокувати",
        "anular", "cancelar", "bloquear", "ligue", "llame", "annuler", "validez", "bloquer", "stornieren", "bestätigen", "annullare", "autorizzare", "annuleren", "blokkeren", "anulować", "отменить", "iptal", "إلغاء", "أفعّلها", "código", "codigo")
    /** Something the reader is owed or is about to lose, in one line with a link. */
    private val PULL = listOf("odebrać pieniądze", "wpisać dane", "odebrać", "kart bilgilerinizi", "iadeniz onaylandı", "onaylandı", "settled", "reminder",
        "achitati", "taxa de", "πληρώστε", "введіть", "залишилось", "aktarın", "iadeniz", "لإعادة", "ادفع", "clear", "cleared", "exchange",
        "choisissez", "choisir", "elija", "escolha", "wählen sie", "kies", "wybierz", "missed", "expire", "expires", "gana", "caduca", "vence", "vencida", "hoje", "hoy", "expira", "aujourd'hui", "läuft", "abläuft", "heute", "verlängern", "scade", "oggi", "vandaag", "verloopt", "dziś", "dzisiaj", "wygasa", "odłączenie", "сегодня", "истекает", "bugün", "indirim", "اليوم", "आज", "sekarang", "hari ini", "daftar sekarang", "layak menerima", "bantuan", "hôm nay", "วันนี้", "รับเงิน", "กดลิงก์", "立即", "今日中", "已停用", "点击链接", "點擊連結", "오늘", "확인", "미납", "과태료")

    /** What a message in one of these languages is about, as far as its words say. */
    fun about(p: String): Genuine.Kind? = when {
        has(p, POLICE) -> Genuine.Kind.POLICE
        has(p, NEW_NUMBER) -> Genuine.Kind.FAMILY
        has(p, PARCEL) -> Genuine.Kind.PARCEL
        has(p, POWER) -> Genuine.Kind.POWER
        has(p, AGENCY) -> Genuine.Kind.AGENCY
        has(p, CODE_WORDS) -> Genuine.Kind.CODE
        has(p, JOB) -> Genuine.Kind.JOB
        has(p, PRIZE) -> Genuine.Kind.MONEY
        has(p, ACCOUNT) -> Genuine.Kind.BANK
        else -> null
    }

    private val deliveryUpdate = Regex("""\b(?:mettre (?:vos|tes) (?:informations|coordonnées|coordonnees) [àa] jour|mettez [àa] jour vos (?:informations|coordonnées|coordonnees)|actualisez vos (?:informations|coordonnées|coordonnees))\b""")
    private val deliveryProblem = Regex("""\b(?:probl[eè]me (?:d['’]acheminement|de livraison)|[eé]chec de livraison|livraison (?:impossible|suspendue))\b""")
    private val EN = listOf("the", "your", "you", "and", "for", "is", "to")
    private fun english(p: String) = EN.count { has(p, listOf(it)) } >= 2
    private val PART = Regex("[^a-z0-9]+")
    /** "sparkasse-pushtan.info", "etc-verify.top": a name with a hyphen on a cheap ending, made for one message. */
    private fun madeUp(u: UrlVerdict): Boolean {
        val x = UrlFeaturizer.parse(u.finalUrl)
        return u.reputationTier == "UNKNOWN" && '-' in x.host && (x.tld in UrlFeaturizer.BAD_TLDS || x.tld in CHEAP) && x.host.substringBeforeLast('.').split(PART).size >= 2
    }
    private val CHEAP = setOf("info", "click", "site", "online", "live", "shop", "club", "xin", "cyou", "lat", "win", "bond", "vip", "icu", "top", "cfd", "sbs", "help", "support", "cc", "website", "space", "store", "link", "fun", "pw", "buzz", "life", "world", "today")

    /** Proof found in [p] (plain lowercase text, see [Canon.plain]). */
    fun reason(p: String, urls: List<UrlVerdict>, ctx: ReasonContext = ReasonContext()): List<Proof> {
        val out = ArrayList<Proof>()
        val doc = ctx.forDocument
        val amount = AMOUNT.containsMatchIn(p) || AfricaMoney.hasAmount(p)
        val offLinks = urls.filter { !allowlisted(it) && !ScamReasoner.isGovHost(it.host) }
        val badLink = offLinks.firstOrNull { riskyLink(it) }
        val phone = mobileNumber(p)
        val calls = phone && has(p, CALL)
        val alert = aware(p) || ScamSpanish.warns(p)
        if (doc) {
            if (!aware(p) && has(p, SAFE_ACCOUNT)) out += Proof("safeacct", "Tells you to move money to a \"safe account\". Real banks, police and agencies never do this.", true)
            return out
        }

        out += walletProofs(p)
        if (has(p, NEW_NUMBER) && (has(p, MONEY_ASK) || amount))
            out += Proof("family", "A \"new number\" or broken-phone story asking for money. Call the person on their old number before sending anything.", true)
        if (near(p, SEND_WORDS, CODE_WORDS, 40) && !has(p, NO_SHARE) && !ScamSpanish.householdCode(p))
            out += Proof("code", "Asks you to send a code or PIN. A code you receive is only for you; whoever asks for it is trying to get into your account.", true)
        if (has(p, MISTAKE) && has(p, RETURN) && !noReturn.containsMatchIn(p) && (amount || has(p, MONEY_ASK) || has(p, MONEY)))
            out += Proof("reversal", "Says money was sent to you by mistake and asks you to send it back. Check your real balance in your own banking or wallet app first; the \"payment\" is usually fake.", true)
        if (near(p, PAY_WORDS, VOUCHER, 60) && (has(p, AGENCY) || has(p, THREAT) || near(p, SEND_WORDS, CODE_WORDS, 60) || has(p, listOf("urgent", "urgente", "dringend", "срочно", "急", "급하게", "haraka"))))
            out += Proof("giftpay", "Asks you to pay with gift cards or vouchers. No real agency, company or bank takes payment that way.", true)

        val demand = has(p, DEMAND); val threat = has(p, THREAT)
        if (has(p, AGENCY) && (demand || threat)) {
            val govLink = urls.any { ScamReasoner.isGovHost(it.host) }
            val payLink = offLinks.isNotEmpty() && (has(p, ACT) || badLink != null)
            val agencyLink = offLinks.firstOrNull { u -> GOV_TOKENS.any { it in u.host } }
            val channel = payLink || calls || has(p, SAFE_ACCOUNT) || has(p, VOUCHER) || has(p, CRYPTO)
            if (((demand && (channel || threat)) || (threat && agencyLink != null)) && !(govLink && offLinks.isEmpty() && !threat))
                out += Proof("gov", if (payLink || agencyLink != null) "Says it's from a government office about a payment, fine, refund or case, but the link isn't an official government site. Agencies don't collect payments through links in texts."
                    else "Says it's from a government office, police or the courts and demands money or threatens you. They don't do that by text or chat.", true)
        }
        if (!alert && p.length <= 600 && offLinks.any { it.reputationTier == "UNKNOWN" } &&
            has(p, PARCEL) && deliveryProblem.containsMatchIn(p) && deliveryUpdate.containsMatchIn(p)) {
            out += Proof("delivery", "A parcel message asks you to update personal details through an unfamiliar link. Check directly with the carrier.", false)
        }
        if (has(p, PARCEL) && (has(p, FEE) || has(p, ADDRESS)) && offLinks.isNotEmpty()) {
            if (badLink != null) out += Proof("delivery", "Says a delivery needs a fee or your address and links to ${badLink.displayHost}, which isn't a delivery company's site.", true)
            else if (has(p, HELD)) out += Proof("delivery", "Says a delivery is held for a fee or your address and links to a site that isn't a known carrier. Track it in the carrier's own app instead.", false)
        }
        if (has(p, ACCOUNT) && has(p, BLOCKED) && (has(p, VERIFY) || has(p, CALL))) {
            if (badLink != null) out += Proof("accountblock", "Says your account is blocked and sends you to ${badLink.displayHost} to fix it. Open your bank's or wallet's own app instead.", true)
            else if (calls) out += Proof("accountblock", "Says your account is blocked and gives a personal phone number to call. Banks and wallets don't fix accounts through numbers in texts.", true)
            else if (offLinks.isNotEmpty()) out += Proof("accountblock", "Says your account is blocked and links to a site that isn't your bank's or wallet's. Open the real app instead.", false)
        }
        if (has(p, JOB) && has(p, PER_DAY) && amount && has(p, TASK_SIGNS))
            out += Proof("jobpay", "Unexpected job offer with daily pay for simple tasks, moved to WhatsApp, Telegram or similar. Real employers don't recruit like this.", true)
        if (!alert && has(p, KIDNAP) && (amount || has(p, MONEY_ASK) || has(p, PAY_WORDS)))
            out += Proof("kidnap", "Says someone you love is being held and demands money. Call that person, or someone with them, directly before doing anything.", true)
        if (!alert && has(p, SAFE_ACCOUNT))
            out += Proof("safeacct", "Tells you to move money to a \"safe account\". Real banks, police and agencies never do this.", true)
        if (!alert && has(p, DIGITAL_ARREST) || (has(p, CONTRABAND) && has(p, AGENCY)))
            out += Proof("digitalarrest", "A \"digital arrest\" or drugs-in-your-parcel story. There is no such thing as a digital arrest; police never arrest or collect money over a call.", true)
        if (!alert && has(p, listOf("屏幕共享", "共享屏幕", "화면 공유", "画面共有", "chia sẻ màn hình", "berbagi layar", "compartilhar a tela", "compartir pantalla", "partager votre écran", "ekran paylaş")) && (has(p, RETURN) || has(p, PARCEL) || has(p, ACCOUNT) || has(p, listOf("退款", "理赔", "客服"))))
            out += Proof("never-app", "Wants an app installed from a message, or your screen shared", true)
        if (!alert && has(p, listOf("don de", "faire don", "donación de", "doação de", "spende", "donazione", "legs", "héritage", "herencia", "herança", "erbschaft", "наследство", "تبرع", "ميراث")) && amount && (has(p, FEE) || has(p, PRIZE_FEE) || has(p, listOf("frais", "gastos", "custas", "kosten", "notaire", "notario"))))
            out += Proof("never-inherit", "Tells you of money from someone who died, or wants you to pose as an heir", true)
        // Paid by the day for likes, orders or reviews, in chat apps and with money put in first.
        if (!alert && amount && has(p, listOf("লাইক", "ভিডিওতে লাইক", "hoa hồng", "xử lý đơn hàng", "cộng tác viên", "ứng trước", "点赞", "刷单", "いいね", "좋아요", "लाइक", "like video", "me gusta", "curtir", "лайки", "ставить лайки")) && has(p, listOf("telegram", "টেলিগ্রাম", "zalo", "whatsapp", "line", "微信", "टेलीग्राम", "телеграм", "viber")))
            out += Proof("jobpay", "Unexpected job offer with daily pay for simple tasks, moved to WhatsApp, Telegram or similar. Real employers don't recruit like this.", true)
        // "Ile hela tuma kwenye namba hii": sent to thousands, in the hope that someone was just about to pay a person.
        if (!alert && has(p, listOf("ile hela", "ile pesa", "hiyo hela", "hiyo pesa", "zile pesa", "that money", "the money")) && has(p, listOf("namba hii", "number hii", "nambari hii")) && has(p, PAY_WORDS))
            out += Proof("never-person", "Wants money sent to a person's number", true)
        if (!alert && has(p, POLICE) && has(p, VALUABLES) && has(p, HAND_OVER))
            out += Proof("cashcourier", "Says it is from the police and wants your money or valuables handed over. The police never keep them safe for you.", true)
        if (!alert && has(p, RELATIVE) && has(p, IN_TROUBLE) && (amount || Regex("\\d").containsMatchIn(p)) && has(p, GET_MONEY))
            out += Proof("kidnap", "Says someone you love is held or hurt and demands money. Call that person, or someone with them, first.", true)
        if (!alert && has(p, BANK_HELP) && has(p, CANCEL_IT) && (amount || near(p, SEND_WORDS, CODE_WORDS, 40) || calls))
            out += Proof("bank", "Speaks as a bank's fraud department and has you confirm, call or read out a code. A real bank has you check in its own app.", true)
        if (!alert && badLink == null && offLinks.any(::madeUp) && (has(p, PULL) || has(p, ACT) || demand || has(p, FEE)) || !alert && badLink != null && has(p, PULL) && !english(p))
            out += Proof("never-link", Genuine.LINKED.text, true)
        if (!alert && has(p, TELECOM) && has(p, DISCONNECT))
            out += Proof("digitalarrest", "Claims the telecom regulator will disconnect your number. TRAI and the telecom department don't contact people about disconnection.", true)
        if (USSD.containsMatchIn(p) && has(p, PIN) && has(p, WIN) && !alert)
            out += Proof("ussdpin", "Asks you to dial a code and enter your PIN to get a prize or refund. That approves a payment out of your mobile money wallet.", true)
        val apkLink = urls.firstOrNull { u -> UrlFeaturizer.parse(u.finalUrl).let { x -> (x.path.endsWith(".apk") || x.path.endsWith(".xapk") || x.path.endsWith(".apks")) && !UrlFeaturizer.isAllowlisted(x) } }
        if (apkLink != null || (APK_NAME.containsMatchIn(p) && urls.none { allowlisted(it) }))
            out += Proof("apk", "Sends an app file (.apk) to install. Apps sent in messages are how phone-stealing malware spreads; install apps only from Google Play.", true)
        if (has(p, INVITE) && (badLink != null || apkLink != null))
            out += Proof("invitelink", "An obituary or wedding invitation with a link. These are a common way to install banking malware, even when they come from a friend's number. Call them first.", true)
        if (!alert && has(p, PRIZE) && (has(p, PRIZE_FEE) || near(p, PAY_WORDS, PRIZE, 80) && amount) && (amount || offLinks.isNotEmpty()))
            out += Proof("prizefee", "Says you won something but wants you to pay first. Real prizes never cost money to claim.", true)
        if (!alert && before(p, ID_NUMBER, ID_STATE, 45))
            out += Proof("ssnsuspend", "Says your national ID or tax number is suspended or tied to a crime. Governments don't suspend ID numbers by text.", true)
        if (!alert && has(p, POWER) && has(p, CUT) && has(p, SOON) && has(p, BILL_REASON) && calls && !has(p, MAINTENANCE))
            out += Proof("utility", "Threatens to cut your power within hours over a bill and tells you to call or pay now. Utilities send written notice and don't use personal numbers.", true)
        return out
    }
}
