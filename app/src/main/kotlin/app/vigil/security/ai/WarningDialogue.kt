package app.vigil.security.ai

import app.vigil.security.voice.spokenWordsOf

/** Only a fixed reason and the last question survive a private check. */
internal object WarningDialogue {
    enum class Reason(val why:String, val next:String) {
        CODE("A private code can let someone sign in as you.", "Keep the code private. Open the service yourself to review recent sign-ins."),
        PAYMENT("The message changes where your payment goes. Even a familiar mailbox can be compromised.", "Pause the payment. Call the recipient using a number from before the change."),
        MOVE("Moving your money to another account could give someone else control of it.", "Leave the money where it is. Call the number on your bank card."),
        DEBIT("Approving a debit lets money leave your wallet.", "Decline the prompt and check your balance in the wallet app."),
        QR("A QR code can lead you to a fake sign-in page.", "Skip the scan. Open the service yourself."),
        SENDER("The sender check failed. I can't confirm who sent this.", "Verify it using a contact you already know."),
        LINK("The destination raised a warning. I can't confirm the site is genuine.", "Skip the link and open the official app yourself.")
    }

    fun reason(ids:Collection<String>, forged:Boolean=false, link:Boolean=false):Reason? = when {
        "safeacct" in ids -> Reason.MOVE
        "reroute" in ids || "bankchange" in ids -> Reason.PAYMENT
        "walletprompt" in ids -> Reason.DEBIT
        "code" in ids -> Reason.CODE
        "qrlogin" in ids -> Reason.QR
        forged -> Reason.SENDER
        link -> Reason.LINK
        else -> null
    }

    private val opener = Regex("^(?:(?:okay|ok|so|um|uh|well|wait|actually|and|but|hey vigil|vigil) )+")
    fun follow(input:String, last:Answer?):Answer? {
        if (last == null || last.stopped || last.topic != FollowThrough.Topic.REQUEST ||
            input.length > 120 || '\n' in input) return null
        val q = spokenWordsOf(input).replaceFirst(opener,"").removeSuffix(" please")
        val reason = last.warning
        fun reply(s:String, ask:Boolean=false, topic:FollowThrough.Topic=FollowThrough.Topic.REQUEST) =
            Answer("Local context",s,spoken=s,topic=topic,quoted=true,messageFocus=last.messageFocus,warning=reason,askedExposure=ask)
        fun exposed() = reply("Contact your bank or account provider now through its official app. Ask them to secure the account and review recent activity.",topic=FollowThrough.Topic.EXPOSED)
        return when(q) {
            "yes","yeah","yes i did","i did","yeah i did" -> if (last.askedExposure) exposed() else null
            "no","nope","no i didnt","no i havent","i havent","i didnt" -> if (last.askedExposure)
                reply(reason?.next ?: "Leave the message alone and check through a trusted contact.",topic=FollowThrough.Topic.NO_LOSS) else null
            "i paid","i sent it","i sent the money","i already paid","i gave them the code","i shared it","i shared my password","i sent them the code" -> exposed()
            "i clicked","i clicked it","i opened the link","i tapped it","i clicked the link" ->
                reply("Close the page. Did you enter a password, share a code or send money?",true)
            "did i click it","did i open it","did i click that link","did i tap it","did i open that link","did i follow it","did i click the link" ->
                if (last.messageFocus?.bankMail == false) null else reply("I can't tell from the message whether you opened it.")
            "why","how come","why is that","why is it suspicious","why is that suspicious","what gave it away","how do you know","what makes you say that","what do you mean","explain that","tell me more","is that a scam" ->
                reason?.let { reply(it.why + " " + it.next) }
            "what now","what next","what should i do","what do i do","what do i do now","how do i check","is it safe","should i reply","can i trust it","how do i verify that" ->
                reason?.let { reply(it.next + " Have you already paid or shared a code?",true) }
            else -> null
        }
    }
}
