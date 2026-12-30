package app.vigil.security.agent

import android.content.Context

/**
 * What the owner wants to be asked about before Vigil presses it. Theirs to set (Settings, "What Vigil asks me first").
 * A switch turned off never lets Vigil act on a screen's word: sending, deleting and calling go ahead only when the owner's
 * own request says so. Money, permissions, sign-ins and anything that cannot be undone are asked about whatever is set.
 */
data class Asks(val everyday: Boolean = true, val delete: Boolean = true, val send: Boolean = true, val call: Boolean = true) {
    enum class Kind { MONEY, GRANT, SEND, DELETE, CALL, NAMELESS, EVERYDAY }

    companion object {
        /** Ask about everything: what applies until the owner's choice has been read. */
        @Volatile var now = Asks()

        private fun p(ctx: Context) = ctx.getSharedPreferences("vigil_agent", Context.MODE_PRIVATE)
        fun load(ctx: Context): Asks = p(ctx).let { Asks(it.getBoolean("ask_everyday", false), it.getBoolean("ask_delete", false), it.getBoolean("ask_send", true), it.getBoolean("ask_call", true)) }.also { now = it }
        fun save(ctx: Context, a: Asks) {
            p(ctx).edit().putBoolean("ask_everyday", a.everyday).putBoolean("ask_delete", a.delete).putBoolean("ask_send", a.send).putBoolean("ask_call", a.call).apply()
            now = a
        }

        private fun rx(s: String) = Regex("(?i)\\b(?:$s)\\b")
        private val MONEY = rx("pay|payments?|buy|purchase|order|checkout|check out|place|bid|transfer|donate|pledge|subscribe|renew|upgrade|rent|trial|redeem|withdraw|deposit|trade|sell|book|reserve|join now|pagar|comprar|pedir|reservar|donar|transferir|suscribir(?:se|me)?")
        private val PRICE = Regex("(?i)[$€£₵]\\s?\\d|\\d\\s?(?:usd|eur|gbp)\\b")
        private val GRANT = rx("allow|grant|permit|while using|only this time|install|uninstall|accept|agree|consent|sign ?in|log ?in|login|sign ?up|register|continue with|sign ?out|log ?out|turn off|disable|deactivate|reset|format|wipe|erase|permanently|forever|empty|disconnect|unpair|cancel (?:my |the |this )?(?:subscription|membership|order|plan|booking|reservation|trip|ride)|end (?:my |the )?(?:subscription|membership)|" +
            "permitir|instalar|desinstalar|aceptar|acepto|iniciar sesi[oó]n|cerrar sesi[oó]n|registrarse")
        private val SEND = rx("send|resend|post|publish|tweet|repost|share|forward|submit|reply|enviar|env[ií]a|publicar|compartir|reenviar")
        private val DELETE = rx("delete|remove|trash|discard|clear|bin|unsubscribe|archive|eliminar|borrar|quitar")
        private val CALL = rx("call|dial|redial|llamar")
        private val ASSENT = Regex("(?i)^(?:ok|okay|yes|continue|next|done|proceed|got it|i understand|finish|go|confirm|s[ií]|continuar|siguiente|listo|confirmar)[.!]?$")

        /** An order, not a word that is only named: "read my latest email" and "read this post" ask for nothing to be sent. */
        private fun order(s: String) = Regex("(?i)(?:^|\\b(?:and|then|also|please|vigil|y|luego)\\s+|[,.;:]\\s*)(?:$s)\\b")
        private val SAID_SEND = order("send|post|publish|tweet|share|forward|submit|reply|respond|answer|text|email|message|e?nv[ií]a|manda|responde|publica|comparte|reenv[ií]a")
        private val SAID_DELETE = order("delete|remove|trash|discard|clear|bin|unsubscribe|archive|clean up|get rid of|borra|elimina|quita|archiva")
        private val SAID_CALL = order("call|dial|ring|phone|llama")
        /** Many things at once: the first one is still shown for a yes. */
        private val MANY = rx("all|every|everything|entire|whole|todos?|todas?")

        /** What pressing something called [label] does. [page]: everything else on that screen. */
        fun kinds(label: String, page: String): Set<Kind> {
            val l = label.trim()
            if (l.none { it.isLetterOrDigit() }) return setOf(Kind.NAMELESS)
            val on = if (ASSENT.matches(l)) page else l
            return buildSet {
                if (MONEY.containsMatchIn(on) || PRICE.containsMatchIn(on)) add(Kind.MONEY)
                if (GRANT.containsMatchIn(on)) add(Kind.GRANT)
                if (SEND.containsMatchIn(on)) add(Kind.SEND)
                if (DELETE.containsMatchIn(on)) add(Kind.DELETE)
                if (CALL.containsMatchIn(on)) add(Kind.CALL)
                if (isEmpty()) add(Kind.EVERYDAY)
            }
        }
    }

    /** True when the owner's own setting and words already answer the question. [approved]: kinds they said yes to in this task. */
    fun answered(step: AgentStep, labels: List<String>, page: String, goal: String, approved: Set<Kind> = emptySet()): Boolean {
        if (step is AgentStep.Type) return !everyday
        if (step !is AgentStep.Tap || labels.isEmpty()) return false
        return labels.flatMap { kinds(it, page) }.all { k ->
            when (k) {
                Kind.MONEY, Kind.GRANT, Kind.NAMELESS -> false
                Kind.EVERYDAY -> !everyday
                Kind.SEND -> !send && SAID_SEND.containsMatchIn(goal)
                Kind.DELETE -> !delete && SAID_DELETE.containsMatchIn(goal) && (!MANY.containsMatchIn(goal) || Kind.DELETE in approved)
                Kind.CALL -> !call && SAID_CALL.containsMatchIn(goal)
            }
        }
    }
}
