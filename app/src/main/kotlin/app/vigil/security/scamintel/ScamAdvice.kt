package app.vigil.security.scamintel

import app.vigil.security.scamintel.ScamPatternDatabase.ScamCategory

/**
 * Per-category scam advice: descriptions, warning signs, action steps,
 * and reporting contacts for each of the 16 scam categories.
 */
object ScamAdvice {

    data class AdviceEntry(
        val category: ScamCategory,
        val title: String,
        val headline: String,
        val description: String,
        val warningSignsList: List<String>,
        val actionSteps: List<String>,
        val reportingContacts: List<ReportingContact>,
    )

    data class ReportingContact(
        val name: String,
        val contact: String,
        val region: String,
    )

    // ── Reporting contacts ──────────────────────────────────────────────────

    private val CONTACT_FTC = ReportingContact("FTC (Federal Trade Commission)", "reportfraud.ftc.gov", "US")
    private val CONTACT_FBI_IC3 = ReportingContact("FBI IC3 (Internet Crime Complaint Center)", "ic3.gov", "US")
    private val CONTACT_GHANA_CID = ReportingContact("Ghana Cyber Security Authority (works with the Police CID)", "Call or text 292 | report@csa.gov.gh", "Ghana")
    private val CONTACT_KENYA_DCI = ReportingContact("Kenya DCI (Directorate of Criminal Investigations)", "0800 722 203 (toll-free)", "Kenya")
    private val CONTACT_NIGERIA_EFCC = ReportingContact("Nigeria EFCC (Economic and Financial Crimes Commission)", "efcc.gov.ng", "Nigeria")
    // Report Fraud replaced Action Fraud on December 4, 2025; the phone number did not change.
    private val CONTACT_UK_ACTION_FRAUD = ReportingContact("UK Report Fraud", "reportfraud.police.uk | 0300 123 2040", "UK")
    private val CONTACT_INTERPOL = ReportingContact("Interpol Financial Crimes", "interpol.int/en/Crimes/Financial-crime", "International")
    private val CONTACT_CFTC = ReportingContact("CFTC (Commodity Futures Trading Commission)", "cftc.gov/complaint", "US")
    private val CONTACT_SEC = ReportingContact("SEC (Securities and Exchange Commission)", "sec.gov/tcr", "US")
    private val CONTACT_USPIS = ReportingContact("US Postal Inspection Service", "uspis.gov/report", "US")
    private val CONTACT_ANTI_PHISHING = ReportingContact("Anti-Phishing Working Group", "reportphishing@apwg.org", "International")
    private val CONTACT_LOCAL_POLICE = ReportingContact("Local Law Enforcement", "Contact your local police department", "Local")
    private val CONTACT_SA_HAWKS = ReportingContact("South African Police Crime Stop", "08600 10111", "South Africa")
    private val CONTACT_CANADA_CAFC = ReportingContact("Canadian Anti-Fraud Centre", "1-888-495-8501", "Canada")
    private val CONTACT_AUSTRALIA_SCAMWATCH = ReportingContact("Australia Scamwatch", "scamwatch.gov.au", "Australia")

    private val GLOBAL_CONTACTS = listOf(CONTACT_FTC, CONTACT_FBI_IC3, CONTACT_UK_ACTION_FRAUD, CONTACT_INTERPOL)
    private val AFRICAN_CONTACTS = listOf(CONTACT_GHANA_CID, CONTACT_KENYA_DCI, CONTACT_NIGERIA_EFCC, CONTACT_SA_HAWKS)
    private val ALL_CONTACTS = GLOBAL_CONTACTS + AFRICAN_CONTACTS + listOf(CONTACT_LOCAL_POLICE, CONTACT_CANADA_CAFC, CONTACT_AUSTRALIA_SCAMWATCH)

    // ── Advice entries ──────────────────────────────────────────────────────

    private val adviceMap: Map<ScamCategory, AdviceEntry> = mapOf(
        ScamCategory.GIFT_CARD to AdviceEntry(
            category = ScamCategory.GIFT_CARD,
            title = "Gift Card Scam",
            headline = "STOP: No legitimate business, government agency, or person demands payment in gift cards.",
            description = "Scammers ask victims to buy gift cards (iTunes, Google Play, Steam, Amazon) and share the redemption codes. Once shared, the money is instantly converted and unrecoverable. This is one of the most common payment scams because gift card transactions are fast and nearly untraceable.",
            warningSignsList = listOf(
                "Someone asks you to buy gift cards as a form of payment",
                "You are told to scratch off the back and send photos of the codes",
                "The request comes with urgency or threats (arrest, account closure)",
                "You are told to keep the purchase secret from the store cashier",
                "The person claims to be your boss, a government agent, or tech support",
                "You are asked to buy a specific dollar amount across multiple cards",
            ),
            actionSteps = listOf(
                "STOP immediately. Do not buy any gift cards.",
                "Do not share any codes you have already purchased.",
                "If you bought cards but haven't shared codes, return them to the store for a refund.",
                "If you already shared codes, contact the gift card company immediately to attempt a freeze.",
                "Report the scam to the FTC at reportfraud.ftc.gov.",
                "If the scammer impersonated your boss or a company, contact that person/company directly.",
                "Save all messages and communications as evidence.",
            ),
            reportingContacts = GLOBAL_CONTACTS + listOf(CONTACT_LOCAL_POLICE),
        ),

        ScamCategory.CRYPTO to AdviceEntry(
            category = ScamCategory.CRYPTO,
            title = "Cryptocurrency Scam",
            headline = "WARNING: No legitimate investment guarantees returns. Crypto sent to scammers cannot be reversed.",
            description = "Cryptocurrency scams include fake investment platforms, Ponzi schemes promising daily returns, fake airdrops and giveaways, and phishing for wallet credentials. Scammers exploit the irreversible nature of blockchain transactions and the complexity of crypto to confuse victims.",
            warningSignsList = listOf(
                "Promises of guaranteed or fixed daily/weekly returns",
                "Pressure to invest quickly before an opportunity closes",
                "Requests to connect your wallet to an unknown site",
                "Claims of doubling your bitcoin or crypto",
                "Celebrity endorsements for investment platforms (usually fake)",
                "Unsolicited DMs about crypto trading or mining",
                "Requests to send crypto to an address to 'verify' your wallet",
                "Withdrawal fees or taxes demanded before you can access profits",
            ),
            actionSteps = listOf(
                "Do not send any cryptocurrency to the address or platform.",
                "Do not connect your wallet to unverified websites.",
                "If you shared wallet seed phrases, transfer remaining funds to a new wallet immediately.",
                "Report the fraudulent platform URL to the FBI IC3 and CFTC.",
                "Check if the platform is registered with the SEC or CFTC.",
                "Document all transactions with blockchain explorer links.",
                "Warn others in the community to prevent further victims.",
            ),
            reportingContacts = GLOBAL_CONTACTS + listOf(CONTACT_CFTC, CONTACT_SEC),
        ),

        ScamCategory.ROMANCE to AdviceEntry(
            category = ScamCategory.ROMANCE,
            title = "Romance Scam",
            headline = "CAUTION: Someone you have never met in person asking for money is almost certainly a scammer.",
            description = "Romance scammers build fake relationships online, often over weeks or months, before manufacturing a crisis that requires money. Common personas include military personnel deployed overseas, oil rig workers, doctors in war zones, and UN peacekeepers. They typically refuse video calls and always have an excuse for why they cannot meet.",
            warningSignsList = listOf(
                "Rapid declarations of love from someone you have never met",
                "Excuses for never video calling or meeting in person",
                "Stories of being deployed overseas, on an oil rig, or in a war zone",
                "Requests for money for travel, medical emergencies, or customs fees",
                "Claims of being stuck at an airport or border",
                "Asking you to receive or forward money or packages",
                "Photos that look like a model (reverse image search often reveals stolen photos)",
                "Requests to move communication off the dating platform quickly",
            ),
            actionSteps = listOf(
                "Stop all communication with the person immediately.",
                "Do not send any money, gift cards, or cryptocurrency.",
                "Reverse image search their profile photos to check if they are stolen.",
                "Report the profile on the dating platform where you met them.",
                "If you sent money, report it to your bank and law enforcement.",
                "Talk to a trusted friend or family member about the situation.",
                "Do not feel ashamed: romance scams are sophisticated and target everyone.",
            ),
            reportingContacts = GLOBAL_CONTACTS + AFRICAN_CONTACTS,
        ),

        ScamCategory.INHERITANCE to AdviceEntry(
            category = ScamCategory.INHERITANCE,
            title = "Inheritance / Windfall Scam",
            headline = "SCAM ALERT: Legitimate inheritances do not require upfront fees from beneficiaries.",
            description = "These scams claim you are the beneficiary of a large inheritance, dormant bank account, or unclaimed fund. A supposed lawyer, banker, or government official contacts you, often claiming the money is in a foreign country. They request processing fees, legal fees, or transfer charges before the funds can be released. The fees never end and the money never arrives.",
            warningSignsList = listOf(
                "Unsolicited contact about an inheritance from someone you do not know",
                "Claims of millions of dollars in unclaimed or dormant funds",
                "Requests for processing, legal, or transfer fees before you receive anything",
                "Demands for secrecy or confidentiality",
                "Use of official-sounding titles (barrister, solicitor, bank manager)",
                "References to foreign central banks or government treasuries",
                "Poorly written emails with generic greetings",
            ),
            actionSteps = listOf(
                "Do not respond to the message or pay any fees.",
                "Legitimate estates are handled through probate courts, not email.",
                "If a real relative may have left you money, contact a local attorney.",
                "Report the scam to the FBI IC3 and FTC.",
                "Block the sender's contact information.",
                "Do not share personal or banking information.",
            ),
            reportingContacts = GLOBAL_CONTACTS + AFRICAN_CONTACTS,
        ),

        ScamCategory.GOLD to AdviceEntry(
            category = ScamCategory.GOLD,
            title = "Gold / Commodity Scam",
            headline = "WARNING: Below-market gold deals from unknown contacts are always scams.",
            description = "Gold scams involve offers to buy gold dust, bars, or bullion at far below market price, typically from contacts in West Africa or other mining regions. Scammers demand fees for assay reports, customs clearance, diplomatic pouches, or refinery costs. The gold does not exist.",
            warningSignsList = listOf(
                "Gold offered at significantly below spot/market price",
                "Claims about diplomatic bags or security shipments",
                "Requests for refinery, assay, or customs fees upfront",
                "Unsolicited offers from miners or dealers in Africa",
                "Claims of purity certificates from unknown labs",
                "Pressure to act quickly before someone else buys",
            ),
            actionSteps = listOf(
                "Do not pay any fees for gold you have not physically inspected.",
                "Verify any gold dealer through official trade registries.",
                "Legitimate gold trading happens through established exchanges and dealers.",
                "Report the scam to law enforcement and trade authorities.",
                "Do not travel to meet unknown gold sellers.",
            ),
            reportingContacts = GLOBAL_CONTACTS + AFRICAN_CONTACTS,
        ),

        ScamCategory.TECH_SUPPORT to AdviceEntry(
            category = ScamCategory.TECH_SUPPORT,
            title = "Tech Support Scam",
            headline = "STOP: Microsoft, Apple, and Google will never call you about viruses or demand remote access.",
            description = "Tech support scammers use fake pop-up warnings, cold calls, or emails to claim your device is infected or compromised. They demand remote access to your computer, then either install malware, steal data, or charge for unnecessary services. Some also run refund scams where they claim to send too much money and ask you to return the difference.",
            warningSignsList = listOf(
                "Pop-up warnings with a phone number to call",
                "Unsolicited calls claiming to be from Microsoft, Apple, or your ISP",
                "Claims that your computer is infected or your firewall is disabled",
                "Requests to install remote access software (TeamViewer, AnyDesk)",
                "Demands for payment via gift cards, wire transfer, or cryptocurrency",
                "Claims of overpayment or refunds requiring you to send money back",
            ),
            actionSteps = listOf(
                "Close the pop-up or hang up the phone immediately.",
                "Do not install remote access software for unknown callers.",
                "If you gave remote access, disconnect from the internet and run a malware scan.",
                "Change passwords for banking and email accounts immediately.",
                "If you paid, contact your bank or credit card company to dispute.",
                "Report the phone number or website to the FTC.",
            ),
            reportingContacts = GLOBAL_CONTACTS + listOf(CONTACT_LOCAL_POLICE),
        ),

        ScamCategory.LOTTERY to AdviceEntry(
            category = ScamCategory.LOTTERY,
            title = "Lottery / Prize Scam",
            headline = "FACT: You cannot win a lottery or prize you never entered. This is a scam.",
            description = "Lottery scams notify victims they have won a large prize in a lottery they never entered. To claim the prize, victims must pay processing fees, taxes, or shipping charges. The fees keep increasing with new excuses, and the prize never materializes.",
            warningSignsList = listOf(
                "Notification of winning a lottery you never entered",
                "Requirement to pay fees before receiving your prize",
                "Contact via email, text, or social media rather than official channels",
                "Claim that your email was randomly selected",
                "Use of real lottery names (EuroMillions, PowerBall) to seem legitimate",
                "Request for personal information to process your claim",
                "Pressure to respond quickly before the prize expires",
            ),
            actionSteps = listOf(
                "Do not respond or pay any fees.",
                "You cannot win a lottery you did not enter.",
                "Report the message as spam and block the sender.",
                "If you shared personal information, monitor your credit reports.",
                "Report to the FTC and FBI IC3.",
            ),
            reportingContacts = GLOBAL_CONTACTS + listOf(CONTACT_USPIS),
        ),

        ScamCategory.EMPLOYMENT to AdviceEntry(
            category = ScamCategory.EMPLOYMENT,
            title = "Employment Scam",
            headline = "RED FLAG: Legitimate employers never ask you to pay upfront fees or deposit checks and send money back.",
            description = "Employment scams offer attractive remote jobs with high pay and minimal qualifications. Victims may be asked to pay for training, equipment, or background checks. A common variant sends a fraudulent check, asks the victim to deposit it and wire back a portion. The check bounces and the victim loses their own money.",
            warningSignsList = listOf(
                "Job offer with no interview or with a text-only interview",
                "Unusually high pay for minimal work and no experience required",
                "Request to pay for training materials, equipment, or registration",
                "Check mailed to you with instructions to deposit and send back a portion",
                "Job involves receiving and forwarding packages or money",
                "Employer only communicates via messaging apps, not company email",
                "The company has no verifiable online presence or reviews",
            ),
            actionSteps = listOf(
                "Do not pay any upfront fees for a job.",
                "Never deposit a check and send money back to anyone.",
                "Research the company independently: check the Better Business Bureau and company reviews.",
                "Verify the job listing on the company's official website.",
                "Do not share your SSN or bank details before verifying the employer.",
                "Report fake job listings to the platform where you found them.",
                "Report to the FTC and FBI IC3.",
            ),
            reportingContacts = GLOBAL_CONTACTS + listOf(CONTACT_LOCAL_POLICE),
        ),

        ScamCategory.RENTAL to AdviceEntry(
            category = ScamCategory.RENTAL,
            title = "Rental Scam",
            headline = "WARNING: Never wire a deposit or pay rent before seeing a property in person and verifying the landlord.",
            description = "Rental scams list properties at below-market rents, often copying legitimate listings. The fake landlord claims to be out of town and asks for a deposit via wire transfer or payment app before you can view the property. Keys will be mailed. The property either does not exist, is not for rent, or belongs to someone else.",
            warningSignsList = listOf(
                "Rent significantly below market rate for the area",
                "Landlord claims to be overseas or unable to show the property",
                "Request for deposit before you can visit or view the unit",
                "Payment demanded via wire transfer, gift cards, or cryptocurrency",
                "Listing copied from another legitimate rental site with different contact info",
                "Keys to be mailed after payment",
                "Pressure to act fast because others are interested",
            ),
            actionSteps = listOf(
                "Never pay a deposit without visiting the property in person.",
                "Verify ownership through public property records.",
                "Search the listing photos using reverse image search.",
                "Meet the landlord in person and ask for identification.",
                "Use official lease agreements and pay by check or documented methods.",
                "Report fake listings to the platform (Craigslist, Zillow, Facebook).",
                "Report to the FTC.",
            ),
            reportingContacts = GLOBAL_CONTACTS + listOf(CONTACT_LOCAL_POLICE),
        ),

        ScamCategory.INVESTMENT to AdviceEntry(
            category = ScamCategory.INVESTMENT,
            title = "Investment Scam",
            headline = "RULE: Any investment promising guaranteed returns with no risk is a scam. No exceptions.",
            description = "Investment scams include Ponzi schemes, pyramid schemes, fake trading platforms, and high-yield programs. They promise extraordinary returns with no risk. Early investors may receive payouts (funded by new victims), creating an illusion of legitimacy. The scheme collapses when recruitment slows.",
            warningSignsList = listOf(
                "Promises of guaranteed, risk-free, or unusually high returns",
                "Pressure to invest quickly or miss out",
                "Claims of insider information or exclusive access",
                "Requirement to recruit others to earn returns",
                "Unregistered or unregulated platform or advisor",
                "Difficulty withdrawing funds or surprise withdrawal fees",
                "Vague or overly complex explanation of how returns are generated",
            ),
            actionSteps = listOf(
                "Do not invest any more money.",
                "Verify the platform and advisor are registered with the SEC (investor.gov).",
                "Check for disciplinary history on FINRA BrokerCheck.",
                "Document all transactions, communications, and promises made.",
                "Report to the SEC and state securities regulator.",
                "Consult a licensed financial advisor for recovery options.",
                "Warn others who may be invested in the same scheme.",
            ),
            reportingContacts = GLOBAL_CONTACTS + listOf(CONTACT_SEC, CONTACT_CFTC),
        ),

        ScamCategory.IMPERSONATION to AdviceEntry(
            category = ScamCategory.IMPERSONATION,
            title = "Impersonation Scam",
            headline = "STOP: Government agencies, banks, and law enforcement do not demand immediate payment by phone or text.",
            description = "Scammers impersonate the IRS, FBI, police, banks, utility companies, or your boss/CEO. They threaten arrest, account closure, service shutoff, or legal action to pressure immediate payment or information disclosure. Real government agencies communicate by mail and never demand gift cards or wire transfers.",
            warningSignsList = listOf(
                "Caller claims to be from the IRS, FBI, police, or your bank",
                "Threats of immediate arrest, deportation, or legal action",
                "Demands for immediate payment via gift card, wire, or crypto",
                "Instructions not to hang up, call anyone, or tell anyone",
                "Request for your SSN, account numbers, or passwords",
                "Caller ID shows a government agency number (these can be spoofed)",
                "CEO or boss emailing from an unusual address asking for urgent wire transfers",
            ),
            actionSteps = listOf(
                "Hang up or stop responding immediately.",
                "Call the agency or company directly using the number from their official website.",
                "The IRS always sends notices by mail first; never calls demanding payment.",
                "Do not provide personal information to unsolicited callers.",
                "If a CEO/boss email seems unusual, verify by calling them directly.",
                "Report IRS scams to the Treasury Inspector General: 1-800-366-4484.",
                "Report to the FTC and FBI IC3.",
            ),
            reportingContacts = GLOBAL_CONTACTS + listOf(CONTACT_LOCAL_POLICE),
        ),

        ScamCategory.CHARITY to AdviceEntry(
            category = ScamCategory.CHARITY,
            title = "Charity Scam",
            headline = "VERIFY: Before donating, check the charity on give.org, charitynavigator.org, or guidestar.org.",
            description = "Fake charities exploit disasters, diseases, and emotional causes to solicit donations. They use names similar to real charities, make emotional appeals, and pressure for immediate donations. Funds go to the scammers, not the cause. Legitimate charities never demand donations via gift card, wire transfer, or cryptocurrency.",
            warningSignsList = listOf(
                "High-pressure tactics to donate immediately",
                "Charity name sounds similar to a well-known organization but is slightly different",
                "Donations requested via gift cards, wire transfers, or cryptocurrency",
                "Vague description of how funds will be used",
                "Claims that 100% of donations go to the cause",
                "No documentation or tax ID provided",
                "Emotional manipulation using graphic images or stories",
            ),
            actionSteps = listOf(
                "Verify the charity on give.org, charitynavigator.org, or guidestar.org.",
                "Never donate via gift card, wire transfer, or cryptocurrency.",
                "Ask for the charity's EIN (tax ID) and verify it with the IRS.",
                "Donate directly through the charity's official website, not through links in messages.",
                "Be extra cautious after disasters: scammers exploit them within hours.",
                "Report fake charities to the FTC and your state attorney general.",
            ),
            reportingContacts = GLOBAL_CONTACTS + listOf(CONTACT_LOCAL_POLICE),
        ),

        ScamCategory.ADVANCE_FEE to AdviceEntry(
            category = ScamCategory.ADVANCE_FEE,
            title = "Advance Fee Scam",
            headline = "RULE: If you must pay money to receive money, it is a scam.",
            description = "Advance fee scams promise a large payout (inheritance, loan, grant, compensation, or package of money) if the victim first pays processing, legal, insurance, or anti-money-laundering fees. The fees never stop, each one met with a new excuse for another payment. The promised payout never arrives.",
            warningSignsList = listOf(
                "Promise of a large sum of money with a small fee required to release it",
                "Fees described as processing, tax, insurance, legal, or clearance charges",
                "Each fee paid is followed by another required fee",
                "Contact from a diplomat, courier, or UN official offering to deliver funds",
                "Claims of government compensation, grants, or stimulus funds",
                "Pre-loaded ATM or debit cards offered for a handling fee",
                "Payment demanded via Western Union, MoneyGram, or gift cards",
            ),
            actionSteps = listOf(
                "Stop all communication and payments immediately.",
                "You will never receive the promised money: it does not exist.",
                "If you wired money, contact Western Union or MoneyGram to attempt a recall.",
                "Report to the FBI IC3 and FTC.",
                "If you shared personal information, monitor your credit and consider a fraud alert.",
                "Block all phone numbers and email addresses associated with the scammer.",
            ),
            reportingContacts = GLOBAL_CONTACTS + AFRICAN_CONTACTS + listOf(CONTACT_USPIS),
        ),

        ScamCategory.PHISHING to AdviceEntry(
            category = ScamCategory.PHISHING,
            title = "Phishing",
            headline = "STOP: Do not click links or enter passwords from unexpected messages, even if they look official.",
            description = "Phishing messages impersonate banks, tech companies, or services to trick you into clicking a link and entering your credentials on a fake website. Modern phishing is sophisticated: messages look identical to real ones, domains are nearly identical, and some even bypass two-factor authentication. Always go directly to the service's website instead of clicking links.",
            warningSignsList = listOf(
                "Urgent message about suspicious activity or account suspension",
                "Link to verify, update, or confirm your account information",
                "Sender address is slightly different from the real company's domain",
                "Request for passwords, PINs, OTPs, or security codes",
                "Generic greeting like 'Dear Customer' instead of your name",
                "Shortened or disguised URLs (bit.ly, tinyurl, etc.)",
                "Message creates urgency with a deadline (24-48 hours)",
            ),
            actionSteps = listOf(
                "Do not click any links in the message.",
                "Go directly to the service's official website by typing the URL.",
                "If you entered credentials on a fake site, change your password immediately.",
                "Enable two-factor authentication on all important accounts.",
                "Forward phishing emails to reportphishing@apwg.org.",
                "Report to the impersonated company (most have a dedicated phishing report address).",
                "If you shared financial information, contact your bank immediately.",
            ),
            reportingContacts = GLOBAL_CONTACTS + listOf(CONTACT_ANTI_PHISHING),
        ),

        ScamCategory.SOCIAL_MEDIA to AdviceEntry(
            category = ScamCategory.SOCIAL_MEDIA,
            title = "Social Media Scam",
            headline = "BE CAUTIOUS: Unsolicited offers, free giveaways, and verification deals on social media are usually scams.",
            description = "Social media scams include fake giveaways, account verification offers, brand ambassador deals, hacked account phishing, and sugar daddy/mommy schemes. Scammers exploit the trust of social platforms and the desire for followers, income, or free products.",
            warningSignsList = listOf(
                "Offers to verify your account or get a blue checkmark for a fee",
                "Messages saying your account has been compromised with a login link",
                "Free giveaways requiring you to share payment info for shipping",
                "Brand deals from accounts with no history or verification",
                "Copyright strike warnings with a link to appeal",
                "Sugar daddy/mommy offers to pay your bills",
                "Buying followers, likes, or views from unknown services",
            ),
            actionSteps = listOf(
                "Do not click links from unknown or suspicious accounts.",
                "Official verification comes through the platform itself, not DMs.",
                "If your account was compromised, use the platform's official recovery process.",
                "Report fake accounts and scam messages to the platform.",
                "Enable two-factor authentication on all social media accounts.",
                "Never send money to someone you met through social media DMs.",
            ),
            reportingContacts = GLOBAL_CONTACTS + listOf(CONTACT_LOCAL_POLICE),
        ),

        ScamCategory.MONEY_MULE to AdviceEntry(
            category = ScamCategory.MONEY_MULE,
            title = "Money Mule Recruitment",
            headline = "DANGER: Moving money for someone else is money laundering, which is a serious federal crime.",
            description = "Money mule scams recruit victims to receive stolen money into their personal bank accounts and forward it elsewhere, keeping a commission. This is money laundering, and the mule faces criminal prosecution, asset seizure, and prison time even if they did not know the money was stolen. Recruiters often frame it as a simple, easy job.",
            warningSignsList = listOf(
                "Job offer involving receiving and forwarding money through your bank account",
                "Title like 'payment processing agent' or 'financial coordinator'",
                "Promise to keep a percentage as your commission",
                "Company is based overseas and needs a local account",
                "Job requires no experience and pays very well for simple work",
                "You are asked to use your personal bank account for business transactions",
                "Transfers involve cryptocurrency, Western Union, or MoneyGram",
            ),
            actionSteps = listOf(
                "Stop all transactions immediately.",
                "Do not forward any more money.",
                "Contact your bank and explain the situation: they may freeze the account.",
                "Consult a criminal defense attorney: you may face legal exposure.",
                "Cooperate with law enforcement if contacted.",
                "Report to the FBI IC3 and FTC.",
                "Being a money mule is a crime: the sooner you stop, the better your legal position.",
            ),
            reportingContacts = GLOBAL_CONTACTS + listOf(CONTACT_LOCAL_POLICE),
        ),
    )

    // ── Public API ──────────────────────────────────────────────────────────

    /** Get detailed advice for a scam category. */
    fun getAdvice(category: ScamCategory): AdviceEntry =
        adviceMap[category] ?: AdviceEntry(
            category = category,
            title = category.label,
            headline = "This message matches patterns associated with ${category.label.lowercase()} scams.",
            description = "Exercise caution with this type of message. Do not send money or share personal information.",
            warningSignsList = listOf(
                "Unsolicited contact from strangers",
                "Requests for money, gift cards, or cryptocurrency",
                "Pressure to act immediately",
                "Requests for personal or financial information",
            ),
            actionSteps = listOf(
                "Stop communication with the sender.",
                "Do not send money or share personal information.",
                "Verify claims independently through official channels.",
                "Report to the FTC at reportfraud.ftc.gov.",
            ),
            reportingContacts = GLOBAL_CONTACTS,
        )

    /** Get reporting contacts, optionally filtered by region. */
    fun getReportingContacts(region: String? = null): List<ReportingContact> =
        if (region.isNullOrBlank()) {
            ALL_CONTACTS
        } else {
            ALL_CONTACTS.filter {
                it.region.equals(region, ignoreCase = true) ||
                it.region.equals("International", ignoreCase = true) ||
                it.region.equals("Local", ignoreCase = true)
            }
        }

    /** Get universal anti-scam quick tips. */
    fun getQuickTips(): List<String> = listOf(
        "Never send money to someone you have not met in person.",
        "No legitimate organization demands payment via gift cards.",
        "If you did not enter a lottery, you did not win one.",
        "Government agencies contact you by mail, not by phone or text.",
        "If an investment guarantees returns, it is a scam.",
        "Verify unexpected requests by calling the organization directly using their official number.",
        "Never give remote access to your computer to unsolicited callers.",
        "If you must pay money to receive money, it is a scam.",
        "Slow down: urgency and pressure are the scammer's best tools.",
        "Reverse image search profile photos of online contacts.",
        "Never share OTPs, passwords, or PINs with anyone who contacts you.",
        "Enable two-factor authentication on all your accounts.",
        "If something seems too good to be true, it is.",
        "Legitimate employers never ask you to deposit checks and send money back.",
        "Never wire money to someone you have never met.",
        "Check charities on give.org before donating.",
    )
}
