package app.vigil.security.ai

import app.vigil.security.baseline.*
import app.vigil.security.voice.spokenWordsOf

/** Only fixed topics cross private turns. Never repeat a message or execute words from it. */
internal object FollowThrough {
    enum class Topic { MATCHED, UNEXPECTED, READ, PHONE, DATA, APPS, REVIEW, TRAIN, REQUEST, ROUTINE, PROMOTION, UNKNOWN, EXPOSED, NO_LOSS }
    private val why = setOf("why","how come","how do you know","how can you tell","what makes you say that","what do you mean","tell me more","explain that")
    private val next = setOf("what now","what next","what should i do","what do i do now","what should i do next","how do i check","what can i do")
    private val phone = setOf("what is normal on my phone","whats normal on my phone","what does normal look like","is my phone acting normally","is anything unusual on my phone","what have you learned about my phone","how is my phone behaving","what is unusual on my phone","is my phone normal")
    private val security = setOf(Topic.REQUEST,Topic.ROUTINE,Topic.PROMOTION,Topic.UNKNOWN)

    fun topic(question:String, prior:Topic?):Topic? {
        if(question.length>128 || question.contains('\n'))return null
        val q=spokenWordsOf(question).removePrefix("hey vigil ").removePrefix("vigil ").removePrefix("so ")
        return when {
            q in setOf("i got a suspicious text","i got a suspicious email","check this message","check this text","check this email","can you check this text","can you check this message","can you check this email","can i read you a message","i think i got a phishing email") -> Topic.READ
            q in phone -> Topic.PHONE
            q in setOf("is my data use normal","is my data usage normal","how much data do i normally use","what is my usual data usage") -> Topic.DATA
            q in setOf("how do you learn normal messages","how do i teach you normal messages","how do i teach you real messages","how do you spot a fake message") -> Topic.TRAIN
            prior==null -> null
            prior in setOf(Topic.PHONE,Topic.DATA,Topic.APPS,Topic.REVIEW) -> when(q) {
                "what about my apps","and my apps","how about apps","my apps","apps" -> Topic.APPS
                "and data","what about data","what about my data","my data","data","data use" -> Topic.DATA
                "yes","yes please","please do" -> if(prior==Topic.PHONE) Topic.REVIEW else null
                "which ones","what changed","what needs review","what should i check","show me" -> Topic.REVIEW
                in next -> Topic.REVIEW
                in why -> prior
                else -> null
            }
            prior==Topic.ROUTINE && q in setOf("yes","it does","yes it does","it matches") -> Topic.MATCHED
            prior==Topic.ROUTINE && q in setOf("no","it doesnt","no it doesnt","i dont recognize it") -> Topic.UNEXPECTED
            prior==Topic.UNKNOWN && q in setOf("yes","they did","yes they did") -> Topic.REQUEST
            prior in security && (q in why || q in next || q in setOf("can i trust it","is it safe","is that normal","should i reply")) -> prior
            prior in security && q in setOf("i paid","i already paid","i sent money","i sent the money","i gave them the code","i shared my password","i shared the code") -> Topic.EXPOSED
            prior in security && q in setOf("i didnt","i did not","no i didnt","i havent paid","i havent shared anything","no i havent") -> Topic.NO_LOSS
            else -> null
        }
    }

    fun respond(topic:Topic,follow:Boolean,ui:Baseline.UiState,allowed:Boolean):Answer {
        fun reply(text:String,route:String?=null)=Answer("Local context",text,route,spoken=text,topic=topic,askedExposure=topic==Topic.REQUEST)
        when(topic){
            Topic.MATCHED -> return reply("The activity in the app is the stronger evidence. There's no need to reply to the message or use its links.")
            Topic.UNEXPECTED -> return reply("Contact the provider through the official app about the unfamiliar activity. Don't use the message's links or phone numbers.")
            Topic.READ -> return reply("What does it say? Leave out names, passwords and codes. I'll check the words you give me next. Say cancel to skip it.")
            Topic.TRAIN -> return reply("Show me a genuine example and a suspicious one in Train ShieldLark. Leave out private codes. I compare what the message asks you to do, including where a link or payment goes.","train")
            Topic.PROMOTION -> return reply("I found a sales offer without a clear request for private details or a risky payment. That doesn't verify the seller. Check the offer in the store's own app.")
            Topic.ROUTINE -> return reply("It reads like an update about something already done. That doesn't prove who sent it. Does the same activity appear when you open the official app yourself?")
            Topic.UNKNOWN -> return reply("I don't have enough evidence to trust the sender. Did they ask you to pay, open a link or share a code?")
            Topic.REQUEST -> return reply("I found a warning sign. Pause and check through the official app, away from the message. Have you already paid or shared a code?")
            Topic.EXPOSED -> return reply("Contact your bank or account provider now through its official app. Ask them to secure the account and review any transfers. Keep the original message.")
            Topic.NO_LOSS -> return reply("Good. Leave the message alone and check through a contact you already know.")
            else -> Unit
        }
        if(!allowed)return reply("Change Watch isn't available on this plan.","license")
        if(!ui.loaded || ui.data.lastCheckAt<=0)return reply("I need a first check before I can compare anything. Open Change Watch to get started.","baseline")
        if(ui.storeError || ui.saveError)return reply("I couldn't reliably read or save my observations. Check Change Watch before relying on that history.","baseline")
        val state=ui.data
        val review=state.drifts.filter { it.live }.sortedByDescending { it.severity }
        val summary=BaselineEngine("").summary(state)
        val warning=when(review.size){
            0 -> "Nothing was waiting for review at the last check."
            1 -> "One change needs your review."
            else -> "${review.size} changes need your review."
        }
        val message=when(topic){
            Topic.DATA,Topic.APPS -> {
                val profile=state.activity
                when {
                    profile==null -> "Turn on Learn daily patterns in Change Watch if you'd like me to make this comparison."
                    review.isNotEmpty() -> "$warning I've paused learning until you review it."
                    follow -> "I compare the latest day with the middle value across earlier days. A large download or an app update can change the numbers without being a threat."
                    else -> profile.trend(topic==Topic.DATA)
                }
            }
            Topic.REVIEW -> if(review.isEmpty()) "$warning You can run another check in Change Watch." else {
                val area=Facet.of(review.first().facet)?.let(Texts::facetTitle) ?: "Change Watch"
                "$warning Start with $area in Change Watch. If you don't recognize the change, leave it flagged."
            }
            else -> when {
                follow -> "I compare apps, permissions and settings with what I saw before. A match doesn't guarantee the phone is safe."
                review.isNotEmpty() -> "$warning Would you like to know what changed?"
                else -> "$warning I checked ${summary.facetsRead} of ${Facet.entries.size} areas."+
                    (if(summary.learning)" I'm still learning your apps." else "")+
                    (if(summary.facetsUnavailable>0)" Some areas were unavailable." else "")
            }
        }
        return reply(message,"baseline")
    }

    fun readBack(v:app.vigil.security.ml.TextVerdict, routine:Boolean,
                 channels:Set<app.vigil.security.incident.ChannelContext.Channel> = emptySet(),
                 reading:app.vigil.security.email.MailIntent.Reading? = null):Answer {
        val topic=when {
            v.isScam || v.evidence.isNotEmpty() || v.urls.any { !it.safe } -> Topic.REQUEST
            v.verdictStage == app.vigil.security.ml.PromotionContext.STAGE -> Topic.PROMOTION
            routine -> Topic.ROUTINE
            else -> Topic.UNKNOWN
        }
        val words=when(topic){
            Topic.REQUEST -> {
                val guide = reading?.takeIf { it.verify.isNotBlank() && it.purpose != "Advertisement or promotion" }
                val detail=when {
                    "code" in v.proofIds -> "They're asking for a private code. Don't share it."
                    "walletprompt" in v.proofIds -> "Approving a debit can take money out. Don't approve it."
                    "safeacct" in v.proofIds -> "Don't move your money. Contact your bank directly."
                    "reroute" in v.proofIds || "bankchange" in v.proofIds -> "The payment destination may have changed. Confirm it separately."
                    "qrlogin" in v.proofIds -> "Don't scan that code. Open the official service yourself."
                    guide != null -> listOf(guide.action,guide.reason,guide.verify).filter { it.isNotEmpty() }.joinToString(" ")
                    else -> "Something looks suspicious. Pause and verify it through the official app."
                }
                (if (channels.isNotEmpty()) "The same risky site appeared in warnings from the past 24 hours on ${channels.joinToString { it.label }}. "
                 else "") + "$detail Have you already paid or shared a code?"
            }
            Topic.PROMOTION -> "That sounds like an ad. I can't verify the seller from those words."
            Topic.ROUTINE -> "That sounds like a routine notice. I can't verify the sender from spoken words. Does it match your activity in the official app?"
            else -> if (reading != null && reading.verify.isNotBlank())
                listOf(reading.action,reading.reason,reading.verify).filter { it.isNotEmpty() }.joinToString(" ")
            else "I can't verify the sender or the original links from that. Did they ask for money or a private code?"
        }
        return Answer("Local context",words,"screening",spoken=words,quoted=true,topic=topic,
            warning=WarningDialogue.reason(v.proofIds,link=v.urls.any { !it.safe }),askedExposure=topic==Topic.REQUEST)
    }

    /** Replay only a recent conversational reply. Actions, untrusted text and private results stay out. */
    fun replay(question:String,previous:Answer?,now:Long):Answer? {
        if (question.length>60 || spokenWordsOf(question) !in setOf("say that again","repeat that","say it again","repeat your answer","what did you just say")) return null
        val ok=previous?.takeIf {
            now-it.at in 0L..120_000L && !it.stopped && !it.quoted && it.action==null && !it.runNow &&
                it.card==null && it.route==null && it.blockHost==null && it.source in setOf(AiAssistant.MODEL,Companion.SOURCE)
        } ?: return null
        return Answer("Local replay",ok.text,spoken=ok.spoken ?: app.vigil.security.voice.speakable(ok.text,limit=400),verbatim=true)
    }

    /** Advice for the local chat model. Never append untrusted text or change the user's command. */
    fun cue(question:String,previous:String?):String {
        if(previous.isNullOrBlank() || question.length>240)return ""
        val q=spokenWordsOf(question)
        return when {
            q in setOf("say that again","repeat that","say it again") -> "Repeat the last point briefly without adding new facts."
            q in setOf("keep it short","shorter","in simple terms","plain english","say it simply","i dont get it","i dont understand","simplify it") ->
                "Rephrase the last point in one or two plain sentences. Keep the important caution. Avoid repeating the original wording."
            q in setOf("i tried that","that didnt work","still nothing","that doesnt work","it didnt work","same problem") ->
                "They tried your last suggestion without success. Offer a different next step or ask what happened. Do not repeat the failed step."
            q in why || q in next || q in setOf("go on","and then","give me an example","explain it simply","what about that") ->
                "Continue the last topic directly. Add one concrete detail or example instead of restarting."
            q.startsWith("no i meant ") || q.startsWith("actually i meant ") -> "Use their correction in place of the earlier assumption. Answer it directly."
            previous.trimEnd().endsWith("?") && q.split(' ').size<=16 ->
                "They may be answering your last question. Connect the detail to that topic if it fits. Don't repeat the question or treat an answer as permission to act."
            else -> ""
        }
    }
}
