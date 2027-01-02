package app.vigil.security.agent

import app.vigil.security.traffic.Outbound
import app.vigil.security.traffic.observedStatus

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import app.vigil.security.BuildConfig
import app.vigil.security.agent.AgentText.t
import app.vigil.security.ai.LocalLlm
import app.vigil.security.enterprise.EnterpriseClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL

/** The opt-in strong model on the person's own Vigil server. Off until they switch it on. */
object Brain {
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("vigil_agent", Context.MODE_PRIVATE)
    fun enabled(ctx: Context) = prefs(ctx).getBoolean("advanced", false)
    fun set(ctx: Context, on: Boolean) = prefs(ctx).edit().putBoolean("advanced", on).apply()

    /** Why the last request failed, in words for the person. */
    @Volatile var problem = ""
        private set

    /** Blocking. The reply's body, or null with [problem] set. */
    private fun post(ctx: Context, path: String, body: String): String? {
        if (!enabled(ctx)) { problem = t("Advanced brain is off."); return null }
        return try {
            val url = URL(EnterpriseClient.baseUrl() + path)
            // What is on the screen never travels unencrypted.
            require(url.protocol == "https") { "not https" }
            val c = url.openObservedConnection("Assistant planning") as HttpURLConnection
            try {
                c.requestMethod = "POST"; c.connectTimeout = 10_000; c.readTimeout = 100_000; c.doOutput = true
                c.instanceFollowRedirects = false
                c.setRequestProperty("Content-Type", "application/json")
                c.setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}")
                EnterpriseClient.authHeaders(ctx).forEach { (k, v) -> c.setRequestProperty(k, v) }
                c.outputStream.use { it.write(body.toByteArray()) }
                val code = c.observedStatus(if (path.endsWith("/step")) Outbound.SCREEN else Outbound.CHAT)
                if (code != 200) {
                    problem = when (code) {
                        401, 402 -> t("The advanced brain needs a paid plan that is active on this phone.")
                        404 -> t("Your ShieldLark server does not have the advanced brain yet. Update the server.")
                        429 -> t("The advanced brain's limit for now is used up. Try again later.")
                        503 -> t("The advanced brain is switched off or not set up on your server.")
                        else -> t("The advanced brain could not answer. Try again.")
                    }
                    null
                } else c.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
            } finally { c.disconnect() }
        } catch (e: Exception) {
            problem = t("Could not reach your ShieldLark server. Check your connection.")
            null
        }
    }

    fun planner(ctx: Context): Planner = object : Planner {
        private val redactor = Redactor()
        override suspend fun next(goal: String, screen: ScreenState?, history: List<String>, memory: Memory): Planned = withContext(Dispatchers.IO) {
            val body = post(ctx, "/api/assistant/agent/step", BrainWire.request(goal, screen, history, memory, redactor))
                ?: return@withContext Planned.Cannot(problem)
            BrainWire.reply(body, redactor) ?: Planned.Cannot(t("The advanced brain's reply could not be used, so nothing was done."))
        }
    }

    suspend fun question(ctx: Context, question: String, turns: List<Pair<Boolean, String>>): BrainWire.Answered? = withContext(Dispatchers.IO) {
        val redactor = Redactor()
        post(ctx, "/api/assistant/agent/ask", BrainWire.question(question, turns, redactor))?.let { BrainWire.answered(it, redactor) }
    }
}

/** The model on this phone. Nothing here sends anything off it, and nothing falls back to the advanced brain. */
object OnPhone {
    fun available(ctx: Context) = LocalLlm.canPlan(ctx)
    /** Smart or Max is here and working. */
    fun strong(ctx: Context) = LocalLlm.strongPlanner(ctx)

    fun planner(ctx: Context): Planner = if (!strong(ctx)) ModelPlanner { system, schema, prompts ->
        withContext(Dispatchers.IO) { LocalLlm.judge(ctx, { system }, schema, prompts) }
    } else StrongPlanner { system, schema, prompts ->
        withContext(Dispatchers.IO) { LocalLlm.plan(ctx, system, schema, prompts) }
    }
}
