package app.vigil.security.edition

import app.vigil.security.BuildConfig

/**
 * Which Vigil this is. [FULL] is false only in the Google Play edition: Google Play lets an app send one person's data
 * to another person (their place, their calls, their phone's state) only when the whole app is made for parents or for
 * companies, and Vigil is not.
 *
 * It is a compile-time constant, so `if (Edition.FULL)` is decided while the app is built: in the Play edition the
 * compiler and R8 drop the left-out code instead of hiding it. Never copy it into a variable that is set at run time.
 * What each screen, push and link does without the left-out parts is decided in [EditionRules], which is unit-tested.
 */
object Edition {
    const val FULL: Boolean = BuildConfig.FULL_EDITION
    /** "direct", "galaxy" or "play". Told to Vigil's server, so nobody waits for alerts from a phone that can't send them. */
    const val WIRE: String = BuildConfig.EDITION
}
