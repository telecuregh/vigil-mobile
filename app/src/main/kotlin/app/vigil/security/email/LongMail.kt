package app.vigil.security.email

import app.vigil.security.ml.Canon
import app.vigil.security.ml.Genuine
import app.vigil.security.ml.ReasonContext
import app.vigil.security.ml.ScamAnalyzer

/** Keep the evidence and its immediate context together, even past the short text scanner. */
internal object LongMail {
    private const val PAGE = 5400
    private const val MARGIN = 300
    data class Request(val reason: String, val passage: String)

    // Each position has one owning page and neighbouring text on both sides.
    // This prevents a page edge cutting "never" away from "share your code".
    internal fun pages(text: String): Sequence<Pair<Int, String>> = sequence {
        for (start in text.indices step PAGE) {
            val from = maxOf(0, start - MARGIN)
            yield((start - from) to text.substring(from, minOf(text.length, start + PAGE + MARGIN)))
        }
    }

    private val corroboration = mapOf(
        "n-gift" to setOf("giftpay"), "n-move" to setOf("safeacct"),
        "n-app" to setOf("remote"), "n-check" to setOf("fakecheck"),
        "n-secret" to setOf("code", "seed"), "n-papers" to setOf("bankinfo", "ssn"),
        "n-fee" to setOf("advancefee", "jobfee", "prizefee"),
        "n-boss" to setOf("bankchange", "payroll"), "n-shame" to setOf("blackmail")
    )

    // Prefer the actual payment instruction when an email also asks for the codes.
    private val relevant by lazy { Genuine.NEVER.filter { it.id in corroboration }.sortedBy { it.id == "n-secret" } }

    fun request(body: String): Request? {
        if (body.length < 18_000) return null
        for ((offset, page) in pages(SenderVerification.currentText(body))) {
            val asked = Genuine.asked(page)
            for (rule in relevant) {
                val matches = corroboration[rule.id] ?: continue
                for (hit in rule.rx.findAll(asked, offset)) {
                    val at = hit.range
                    if (at.first >= offset + PAGE) break
                    val passage = page.substring(maxOf(0, at.first - MARGIN), minOf(page.length, at.last + MARGIN + 1))
                    val active = Genuine.asked(passage)
                    val proof = ScamAnalyzer.investigateAll(active, Canon.of(active), emptyList(), ReasonContext())
                        .firstOrNull { it.strong && it.id in matches } ?: continue
                    return Request(proof.text, passage)
                }
            }
        }
        return null
    }
}
