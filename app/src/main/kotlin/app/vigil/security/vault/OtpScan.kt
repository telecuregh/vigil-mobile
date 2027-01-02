package app.vigil.security.vault

import app.vigil.security.vault.TotpManager.TotpEntry

/**
 * Decides what a scanned QR code is and, when Vigil can not use it, says why in a plain sentence.
 *
 * Nothing scanned is ever opened, fetched or run: a web link in a QR code is only named as "a web link".
 * The sentences are built here, in pure Kotlin, so the unit tests cover the exact words a person reads.
 *
 * Counter-based codes (`otpauth://hotp/`, RFC 4226) are refused on purpose, not half supported. A counter-based
 * code only works while the phone's counter moves forward in step with the site's (RFC 4226 section 7.2: the
 * token counts every code it shows, the server only the ones it accepts, and it searches just a small window
 * ahead). A vault that is backed up, restored and synced between devices can not keep that promise: a restored
 * backup or a second device would hand out codes from an old counter and the site would reject them, with no way
 * for the person to repair it. Time-based codes have no such state, so they are the only kind Vigil generates.
 */
object OtpScan {
    enum class Kind {
        /** Not an authenticator code at all (plain text, a contact card, ...). */
        NOT_A_SETUP_CODE,
        WEB_LINK,
        WIFI,
        COUNTER_BASED,
        /** An authenticator code of a type, hash or length Vigil does not generate. */
        UNSUPPORTED,
        /** An authenticator code with a missing or broken part. */
        DAMAGED,
        EXPORT_UNREADABLE,
        EXPORT_EMPTY,
    }

    sealed class Result {
        /** A time-based code Vigil can generate. */
        class Code(val entry: TotpEntry) : Result()
        /** A Google Authenticator export with at least one account in it. */
        class Export(val payload: OtpMigration.Payload) : Result()
        data class Refused(val kind: Kind, val message: String) : Result()
    }

    private const val WHERE_TO_FIND = "To add a code, open the two-step verification settings of the site you want to protect and scan the QR code it shows."

    const val COUNTER_BASED_MESSAGE = "This is a counter-based code (HOTP). Counter-based codes are not supported: ShieldLark makes time-based codes only. " +
        "Check whether the site offers an \"authenticator app\" or time-based (TOTP) option and scan that QR code instead."

    fun read(raw: String?): Result {
        val text = raw?.trim().orEmpty()
        if (text.isEmpty()) return Result.Refused(Kind.NOT_A_SETUP_CODE, "Nothing was read from the QR code. Try again with the whole code inside the frame.")

        if (OtpMigration.isMigration(text)) {
            return when (val d = OtpMigration.decode(text)) {
                is OtpMigration.Decoded.Ok ->
                    if (d.payload.accounts.isEmpty()) Result.Refused(Kind.EXPORT_EMPTY, "This Google Authenticator export has no accounts in it.")
                    else Result.Export(d.payload)
                is OtpMigration.Decoded.Bad -> Result.Refused(
                    Kind.EXPORT_UNREADABLE,
                    "This looks like a Google Authenticator export, but it could not be read. " +
                        "In Google Authenticator, choose Transfer accounts, then Export accounts again, and scan the new QR code."
                )
            }
        }

        return when (val p = OtpUri.parse(text)) {
            is OtpUri.Parsed.Ok -> Result.Code(p.entry)
            is OtpUri.Parsed.Bad -> refusal(p, text)
        }
    }

    /** The sentence for a link [OtpUri.parse] refused. Also used under the authenticator field when a pasted link is wrong. */
    fun refusal(bad: OtpUri.Parsed.Bad, text: String = ""): Result.Refused = when (bad.problem) {
        OtpUri.Problem.NOT_OTPAUTH -> notASetupCode(text)
        OtpUri.Problem.COUNTER_BASED -> Result.Refused(Kind.COUNTER_BASED, COUNTER_BASED_MESSAGE)
        OtpUri.Problem.UNSUPPORTED_TYPE -> Result.Refused(
            Kind.UNSUPPORTED,
            "This setup code is of a kind ShieldLark does not support" + named(bad.detail) + ". ShieldLark makes time-based (TOTP) codes."
        )
        OtpUri.Problem.NO_SECRET -> Result.Refused(
            Kind.DAMAGED,
            "This setup code has no secret key in it, so it can not make codes. Ask the site to show the QR code again."
        )
        OtpUri.Problem.BAD_SECRET -> Result.Refused(
            Kind.DAMAGED,
            "The secret key in this setup code is not valid. Ask the site to show the QR code again, or type the setup key it offers instead."
        )
        OtpUri.Problem.UNSUPPORTED_ALGORITHM -> Result.Refused(
            Kind.UNSUPPORTED,
            "This setup code uses a method ShieldLark does not support" + named(bad.detail) + ". ShieldLark supports SHA-1, SHA-256 and SHA-512."
        )
        OtpUri.Problem.BAD_DIGITS -> Result.Refused(
            Kind.UNSUPPORTED,
            "This setup code asks for a code length ShieldLark does not support" + named(bad.detail) + ". ShieldLark makes codes of 6, 7 or 8 digits."
        )
        OtpUri.Problem.BAD_PERIOD -> Result.Refused(
            Kind.DAMAGED,
            "This setup code has a time step that can not be right" + named(bad.detail) + ". Ask the site to show the QR code again."
        )
    }

    private fun named(detail: String): String = if (detail.isBlank()) "" else " ($detail)"

    private fun notASetupCode(text: String): Result.Refused {
        val t = text.trim()
        return when {
            t.startsWith("http://", true) || t.startsWith("https://", true) || t.startsWith("www.", true) -> Result.Refused(
                Kind.WEB_LINK,
                "This QR code is a web link, not an authenticator setup code. ShieldLark did not open it. $WHERE_TO_FIND"
            )
            t.startsWith("WIFI:", true) -> Result.Refused(
                Kind.WIFI,
                "This QR code is for joining a Wi-Fi network, not an authenticator setup code. ShieldLark did not use it. $WHERE_TO_FIND"
            )
            else -> Result.Refused(Kind.NOT_A_SETUP_CODE, "This is not an authenticator setup code. $WHERE_TO_FIND")
        }
    }

    /** What is wrong with the text in the authenticator field, or null when it is a usable setup key or link. */
    fun fieldProblem(raw: String): String? {
        val t = raw.trim()
        if (t.isEmpty() || TotpManager.parseAny(t) != null) return null
        if (OtpMigration.isMigration(t)) return "This is a Google Authenticator export. Use \"Scan a setup QR code\" on the vault's main screen to import it."
        if (t.startsWith("otpauth:", ignoreCase = true)) {
            val p = OtpUri.parse(t)
            if (p is OtpUri.Parsed.Bad && p.problem != OtpUri.Problem.NOT_OTPAUTH) return refusal(p).message
        }
        return "The authenticator key must be the setup key from the site (letters A-Z and digits 2-7, at least 8 characters) or an otpauth:// link."
    }

    /** One short line about a code, for under the field and in lists. */
    fun describe(entry: TotpEntry): String {
        val step = if (entry.period == 1) "every second" else "every ${entry.period} seconds"
        return if (entry.steamGuard) "Steam Guard code: ${TotpManager.STEAM_CODE_LENGTH} characters, new code $step"
        else "Time-based code: ${entry.digits} digits, new code $step"
    }
}
