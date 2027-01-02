package app.vigil.security.motion

/** What the screen says about these two features. Pure, so the limits they must admit to are unit-tested. */
object MotionWording {
    const val SNATCH_ABOUT = "If someone grabs the phone out of your hand and runs, ShieldLark locks its vault and asks again for your locked apps."
    val SNATCH_LIMITS = listOf(
        "It can miss a grab, for example one by someone who walks away, or a grab while you are running.",
        "It can lock by mistake, for example if you stand still and then suddenly run. Just unlock again.",
        "It only watches while the screen is on and unlocked.",
        "It does not call anyone, track the phone or erase anything.",
        "Android has its own Theft Detection Lock, which locks the screen. It is separate: turn it on too, in Android's Settings under Google, then Theft protection.",
    )
    /** Why fall alert could not help right now, or null when a text can go out and the person can answer it. */
    fun fallProblem(hasSms: Boolean, contacts: Int, canShow: Boolean): String? = when {
        !hasSms -> "Nobody can be texted: allow text messages for ShieldLark."
        contacts == 0 -> "Nobody can be texted: add a contact on the SOS screen."
        !canShow -> "Allow notifications or display over other apps, so you can tap I'm OK."
        else -> null
    }

    const val FALL_ABOUT = "If the phone feels a fall and then lies still, ShieldLark sounds an alarm and counts down 30 seconds. If the cancellation prompt is available and you don't tap I'm OK, it tries to text your SOS contacts."
    val FALL_LIMITS = listOf(
        "It will miss some falls, such as slow slides, falls that end sitting up, or falls while the phone is not on you.",
        "It can sound by mistake, for example if the phone is dropped and left lying. Tap I'm OK.",
        "It is not a medical device and does not call emergency services.",
        "A text needs cell service, and a phone that is off or out of battery can't help.",
    )
}
