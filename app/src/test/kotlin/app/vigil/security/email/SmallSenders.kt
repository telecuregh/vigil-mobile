package app.vigil.security.email

/** Real-style mail from companies and people Vigil has never heard of (all invented): the kind that must not be flagged. */
internal object SmallSenders {
    class M(val name: String, val address: String, val subject: String, val body: String)
    val list = listOf(
        M("Plantly", "hello@plantly.io", "Verify your email address", "Hi Sam, thanks for signing up for Plantly! Please verify your email address sam@gmail.com: https://plantly.io/verify?t=8812 If you didn't create an account, ignore this email."),
        M("Support", "support@fieldnotesapp.com", "Password reset request", "We received a request to reset the password for sam@gmail.com. Reset your password here: https://fieldnotesapp.com/reset/99 This link expires in 1 hour. If you didn't ask, ignore this."),
        M("Billing", "billing@northhosting.net", "Your payment failed", "Hi Samuel, we could not charge your card for invoice NH-2201 (\$12.00). Please update your payment details at https://northhosting.net/billing. Your server keeps running until January 5."),
        M("Oak Street Dental", "frontdesk@oakstreetdental.example.com", "Action required: complete your forms before your visit", "Hello Samuel, your visit is January 5 at 2:30 PM. Please complete your patient forms: https://oakstreetdental.example.com/forms"),
        M("Greenfield Elementary", "office@greenfieldschools.org", "Important: updated pickup information", "Dear parents, please review the new pickup rules in the attached document. Questions? Call the office at 555-0142."),
        M("Marcus Hill", "marcus@hillbuilders.com", "Invoice 2207 due Friday", "Sam, invoice 2207 is attached. \$1,850 is due Friday. You can pay online at https://hillbuilders.com/pay or drop off a check. Thanks, Marcus"),
        M("Ledgerly Notifications", "no-reply@mail.ledgerly.co", "New sign-in to your Ledgerly account", "We noticed a new sign-in to your account from Chrome on Windows. If this was you, no action is needed. If not, secure your account: https://app.ledgerly.co/security"),
        M("City Water Dept", "ebill@ci-riverton.gov", "Your water bill is ready", "Your bill of \$48.10 is due January 15. View it at https://ci-riverton.gov/ebill"),
        M("FreshBox", "orders@freshbox.shop", "Your package is on the way", "Good news, your order #5512 shipped! Track your package: https://track.freshbox.shop/5512"),
        M("The Trail Club", "news@trailclub.org", "Your membership expires soon", "Hi Samuel, your membership expires on December 31. Renew for \$25 at https://trailclub.org/renew to keep your parking pass."),
        M("Ann Lee via Notely", "share@notely.app", "Ann Lee shared a document with you", "Ann Lee invited you to view \"Budget 2027\". Open the document: https://notely.app/d/991"),
        M("HR Team", "hr@cybercore-systems.com", "Your interview on Monday", "Hi Samuel, please confirm your interview on Monday at 11:00 AM. Join here: https://meet.cybercore-systems.com/abc"),
        M("Chase Miller", "chase@millerphoto.com", "Your photos are ready to view", "Hey Sam, the photos are done! View and download: https://millerphoto.com/g/sam"),
        M("Server Monitor", "alerts@uptimebird.com", "Alert: getonthejob.com is down", "Your site getonthejob.com did not respond at 10:42. View details: https://uptimebird.com/i/22"),
        M("Grace Church", "office@gracechurch.example.org", "Christmas Eve service times", "Join us tonight at 5 and 7 PM. Please reply if you can help set up. Give online: https://gracechurch.example.org/give"),
        M("Registrar", "noreply@namebarn.com", "Action required: verify your domain contact information", "ICANN requires us to verify the contact email for amdan.com. Please click to verify: https://namebarn.com/verify/77 or the domain may be suspended."),
        M("Freelance Hub", "notify@freelancehub.work", "You received a payment of \$450.00", "Client Dana paid milestone 2. The funds are available in your account: https://freelancehub.work/wallet"),
        M("Law Office of J. Ortiz", "jortiz@ortizlaw.example.com", "Documents for your signature", "Mr. Danquah, please review and sign the attached agreement by Friday. Call me with questions."),
    )
}
