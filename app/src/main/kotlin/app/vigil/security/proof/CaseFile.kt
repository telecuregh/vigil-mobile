package app.vigil.security.proof

import kotlinx.serialization.Serializable

/** A stretch of a text, end not included. */
@Serializable data class Mark(val start: Int, val end: Int)

enum class Place { MESSAGE, SENDER, LINK, FILE, CALL, AI, OTHER }

/**
 * How much the evidence is worth. PROVEN: something that can be checked and that honest mail does not do (a forged sender, a
 * site made to look like another). STRONG: it asks for what scams ask for. POSSIBLE: a reason to look, not a finding.
 */
enum class Sure { NONE, POSSIBLE, STRONG, PROVEN }

/** One reason: what was found, why that matters, and where in [CaseFile.text] it stands. */
@Serializable data class Clue(val place: Place, val what: String, val why: String = "", val strong: Boolean = false, val marks: List<Mark> = emptyList())

/** One line of a header, a detail or a link. [marks] are in [value]. */
@Serializable data class Row(val label: String, val value: String, val note: String = "", val bad: Boolean = false, val good: Boolean = false, val marks: List<Mark> = emptyList())

/** How one part of a message compares with the genuine one. */
enum class Fit { FITS, DIFFERS, OPEN }

/** One step of the investigation: what was looked at, what is there, what a genuine one has there, and how the two compare. */
@Serializable data class Step(val place: Place, val part: String, val saw: String, val real: String, val fit: Fit, val marks: List<Mark> = emptyList())

/** Everything Vigil can show for one finding. Built on the phone and kept there. */
@Serializable data class CaseFile(
    val sure: Sure = Sure.NONE,
    /** Who it says it is, and who it really is as far as can be told. */
    val claims: String = "", val really: String = "",
    val text: String = "",
    val clues: List<Clue> = emptyList(),
    /** What it does to the reader. Explains, proves nothing. */
    val tactics: List<Clue> = emptyList(),
    val headers: List<Row> = emptyList(), val links: List<Row> = emptyList(),
    /** What speaks for it being real. */
    val good: List<String> = emptyList(),
    /** A way to find out for certain. */
    val check: String = "",
    /** What the clues are about, when the message itself cannot be shown. */
    val note: String = "",
    /** What kind of message it is or claims to be, and each part of it held against a genuine one ([Investigation]). */
    val about: String = "", val steps: List<Step> = emptyList(), val way: String = "",
    val verification: List<Row> = emptyList(),
    val smsContext: List<Row> = emptyList(),
    val basis: app.vigil.security.core.WarningBasis? = null,
) {
    /** Clues in the order their numbers have on the screen: strong ones first. */
    val numbered: List<Clue> get() = clues.sortedByDescending { it.strong }
}
