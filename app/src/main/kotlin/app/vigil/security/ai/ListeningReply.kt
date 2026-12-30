package app.vigil.security.ai

import app.vigil.security.voice.spokenWordsOf

/** Only a whole conversational turn can change the topic. Never inspect a quoted sample here. */
internal object ListeningReply {
    fun repair(text:String):String? {
        if (text.length>100) return null
        return when(spokenWordsOf(text).removePrefix("hey vigil ").removePrefix("vigil ")) {
            "youre rude","you are rude","youre being rude","you are being rude","that was rude",
            "dont talk to me like that","why are you so rude","stop being rude" ->
                "I'm sorry for how I said that. I'll be more considerate."
            "youre not listening","you are not listening","you didnt listen","you dont listen",
            "thats not what i asked","that is not what i asked","you misunderstood me","you got me wrong" ->
                "Sorry, I missed your point. What did you want me to focus on?"
            "are you listening","can you hear me","did you hear me" ->
                "Yes, I'm listening. Go ahead."
            "you sound like a robot","talk normally","talk to me normally","be more natural" ->
                "Of course. Let's keep it simple. What's on your mind?"
            else -> null
        }
    }

    fun review(text:String) = text.length<=100 && spokenWordsOf(text).removePrefix("hey vigil ") in setOf(
        "what changed after the update","what changed since the update","what changed after updating",
        "show me the update review","how did the update review go","review previous detections",
        "review my old alerts","review previous notifications","review my previous detections",
        "review my notifications and detections","did any ratings change")
}
