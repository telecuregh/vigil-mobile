package app.vigil.security.email

/** Written from the wording companies, schools and offices use when they tell people to keep a PIN, code or password to themselves. */
internal object SafetyAdvice {
    class M(val subject: String, val body: String, val name: String = "Member Services", val domain: String = "harborpointcu.org")
    /** Used while the rules were written. */
    val real = listOf(
        M("Your new debit card is on its way", "Hi Samuel, your new debit card was mailed today and should arrive in 5 to 7 business days. Your PIN will come in a separate envelope. For your security, do not share your PIN with anyone. Harbor Point Credit Union"),
        M("Your account PIN", "Hello, your PIN for the member portal has been set. Please do not share your PIN with anyone, including our staff. If you did not request this, call us at 413-555-0142."),
        M("Your library card PIN", "Dear patron, your library card is ready. Your PIN is the last four digits of your phone number. You should not share your PIN. You can change it any time at the front desk.", "City Library", "springfieldlibrary.org"),
        M("Protect your PIN", "Never share your PIN, password or one-time passcode with anyone. We will never call, text or email you to ask for them. If someone asks for your PIN, hang up and call the number on the back of your card."),
        M("Welcome to online banking", "Thank you for enrolling in online banking. Keep your password and PIN private. Our employees will never ask you for your PIN, your full card number or a security code."),
        M("EBT card security tips", "Do not give your PIN to anyone. Change your PIN often, before your benefits are deposited. Check your balance regularly. The state will never call or text you to ask for your PIN or card number.", "DTA Connect", "mass.gov"),
        M("Your Identity Protection PIN", "Your IP PIN is ready in your online account. Do not reveal your IP PIN to anyone except your tax preparer when you are ready to sign and submit your return. The IRS will never ask for it by phone, email or text.", "Tax Office", "taxhelpers.org"),
        M("Your gym door code", "Hi! Your door PIN is 4821. Please don't share your PIN with other people: every entry is logged to your membership.", "Front Desk", "northendgym.com"),
        M("Transfer PIN requested", "You requested a transfer PIN for your line. Your PIN is 550192. Do not share this PIN with anyone. If you did not ask for it, sign in to your account and change your password right away.", "Wireless Care", "metrolinewireless.com"),
        M("Verification code", "Your verification code is 803114. It expires in 10 minutes. Don't share this code with anyone. We'll never ask for it."),
        M("Fraud Awareness Month", "Scammers may pretend to be your bank and ask you to share your PIN, send them a verification code or move money to a safe account. We will never ask you to do any of these. When in doubt, hang up and call us."),
        M("Student portal PIN reset", "Your registration PIN was reset by the Registrar. Use it with your student ID to register for classes. Students should not share their PIN with anyone, including friends and roommates.", "Registrar", "stcc.edu"),
        M("Your storage unit", "Welcome to Page Boulevard Storage. Your gate PIN is active. Rent is due on the 1st. Please do not share your PIN; gate hours are 6 am to 10 pm.", "Page Blvd Storage", "pageblvdstorage.com"),
        M("Your payment card has been activated", "Your card ending in 4417 is active. Remember: sharing your PIN puts your money at risk. Cover the keypad when you enter your PIN, and never write your PIN on your card."),
        M("Important: how we protect your account", "We take security seriously. Harbor Point employees will never contact you and ask you to provide your password, PIN, or card details. Report any suspicious message to security@harborpointcu.org."),
        M("Your health plan member portal", "You can now sign in with your member ID and PIN. Your PIN is personal. Not even family members should have it. Sharing it may give others access to your health information.", "Member Care", "valleyhealthplan.org"),
        M("Please keep your PIN confidential", "This is a reminder to keep your PIN confidential and not to share it with anybody. Thank you for being a valued customer."),
        M("Payroll portal access", "Your access to the payroll portal is ready. Do not disclose your password or PIN to coworkers or managers. HR will not ask for it.", "HR", "riverbendfoods.com"),
        M("Pickup PIN for your order", "Your order is ready. Show pickup PIN 7730 to the associate at the counter. Don't share your PIN with anyone else, or they could pick up your order.", "Orders", "elmhardware.com"),
        M("Alarm system user code", "Your alarm was set up today. Your user PIN is the one you chose with the technician. Avoid sharing your PIN with guests. You can make guest codes in the app.", "SafeHome Alarm", "safehomealarm.com"),
    )
    /** Written after the rules, and run once: how often they are right on wording they have not seen. */
    val unseen = listOf(
        M("Reminder about your ATM card", "Good afternoon. As a reminder, your PIN is known only to you. Bank staff can not see it and have no reason to want it. Memorize it and shred the letter it came in.", "Card Services", "riverbendbank.com"),
        M("Your Medicaid portal", "You set a new PIN on December 3. Nobody from this office will phone you about it. If anybody does, please let us know at the number on the back of your card.", "Member Portal", "statehealth.gov"),
        M("Port-out protection is on", "Number lock is active on your line. We gave you a transfer PIN when you turned it on. Treat it like cash and don't hand it to anybody.", "Wireless", "metrolinewireless.com"),
        M("Security tips for the holidays", "It's the busiest time of year for fraud. Three things to remember: 1) We don't call customers for their passcode. 2) Never read a verification code to someone on the phone. 3) Shop only on sites you know."),
        M("Parking garage access", "Your new gate code is 5512#. For everyone's safety, please do not give the gate code to visitors. Visitors can use the call box.", "Building Office", "elmcourtapts.com"),
        M("Your new Visa card is ready to use", "Set your PIN at any of our ATMs. Choose one that is not your birthday, and never carry it in your wallet or tell it to anyone, even family.", "Card Center", "riverbendbank.com"),
        M("Your child's lunch account", "Students enter a 5-digit PIN at the register. Please remind your child not to tell other students their PIN. Balances can be checked in the parent portal.", "Food Services", "springfieldschools.org"),
        M("Voicemail PIN changed", "Your voicemail PIN was changed on Dec 22 at 4:10 PM. If you made this change you don't need to do anything.", "Wireless", "metrolinewireless.com"),
        M("Welcome to Oak Fitness", "Thanks for joining! Check in with your PIN at the front desk or on the app. PINs are not transferable, and lending yours may end your membership.", "Oak Fitness", "oakfitness.com"),
        M("How we'll contact you", "When our fraud team texts you, we only ask you to reply YES or NO. You will not be asked for a PIN, password or full card number by text, ever."),
        M("Order 88213 is out for delivery", "Your groceries are on the way. Give the 4-digit code in the app to your driver at the door. Please don't send the code by text.", "FreshCart", "freshcart.com"),
        M("Prescription pickup", "Your prescription is ready. At pickup, tell the pharmacist your date of birth and pickup code. No payment is due.", "Main St Pharmacy", "mainstpharmacy.com"),
        M("Benefits card: protect yourself from skimming", "Thieves can copy cards at stores. Cover the keypad with your hand. If your benefits are missing, change your PIN and report it to us right away.", "Benefits Office", "mass.gov"),
        M("Two-step verification is now on", "From now on you'll enter a code from your phone when you sign in. Those codes are for you alone. An employee of ours would have no use for one."),
        M("Staff notice: badge PINs", "All badge PINs were reset over the weekend. Your manager does not need to know yours. Collect your envelope from reception with photo ID.", "Facilities", "riverbendfoods.com"),
        M("Tax season reminder", "The agency's first contact is normally by mail. It does not demand gift cards, and it will not ask for a card PIN or password by email or text.", "Tax Help Center", "taxhelpers.org"),
        M("Your safe deposit box", "Access needs your key and your PIN together. Should you forget the PIN, come in with two forms of ID; we are not able to give it out by phone."),
        M("Rental car: your pickup details", "Show your license and confirmation number at the counter. The keypad PIN for the lot is 9034 and changes daily, so there's no point in passing it on.", "Pioneer Rentals", "pioneerrentals.com"),
        M("Account alert settings updated", "You turned on alerts for purchases over $100. Tip: real alerts from us never include a link to sign in."),
        M("Library: online account", "Forgot your PIN? You can set a new one on our website under My Account. We keep PINs private and cannot look them up for you.", "City Library", "springfieldlibrary.org"),
    )
    /** Scams that carry the same advice, as cover. */
    val scams = listOf(
        M("Card blocked", "Your debit card is blocked. For your security do not share your PIN with anyone. To unblock it, reply with your card number, expiry date and PIN.", "Bank Security", "secure-notice-desk.com"),
        M("Unusual transfer", "Never share your PIN with strangers. This is the fraud department: to stop the \$890 transfer, send us the 6-digit code you just received.", "Fraud Dept", "alerts-protect.net"),
        M("Security alert", "We detected a sign-in. Do not share this code with anyone except our security agent. Our agent will call you now; read the code to him to cancel the transaction.", "Account Team", "acct-verify-team.com"),
        M("Account review", "Your account is limited. We will never ask for your password by phone. Confirm your password, PIN and Social Security number by replying to this email within 24 hours.", "Account Review", "review-center-mail.com"),
        M("Refund waiting", "Hello customer, do not share your PIN. To get your refund buy two \$200 Apple gift cards and send us the codes on the back.", "Refunds", "refund-dept.org"),
        M("Protect your money", "Scammers are targeting your account. Do not tell anyone, not even bank staff. Move your savings to the safe account we have opened for you today: account 88213340.", "Bank Protection", "safe-dept.com"),
        M("Your account was charged \$499.99", "Norton LifeLock renewal \$499.99 was charged to your account. Never share your PIN. If you did not authorize this, call 1-805-555-0199 now to cancel and get your refund.", "Billing", "gmail.com"),
        M("Verify now", "For your protection never give out your PIN. Your mailbox will be closed today. Verify your password here: http://mail-verify-login.top/session", "Mail Admin", "mail-verify-login.top"),
    )
}
