package app.vigil.security.family

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp
import app.vigil.security.i18n.Text
import app.vigil.security.license.License
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull

/** Someone of the family set up Vigil again without their phone's key, and waits until a person who knows them says that it was them. */
object FamilyReturns {
    /** [since] says which time is meant, so that an answer never counts for another phone that took the place meanwhile. */
    data class Someone(val deviceId: Long, val name: String, val since: Long)

    /** Those whom this phone may confirm in [family], one entry of the server's list of families. */
    fun of(family: JsonObject): List<Someone> = (family["returns"] as? JsonArray).orEmpty().mapNotNull { e ->
        val o = e as? JsonObject ?: return@mapNotNull null
        fun long(k: String) = (o[k] as? JsonPrimitive)?.longOrNull
        Someone(long("deviceId") ?: return@mapNotNull null, (o["name"] as? JsonPrimitive)?.contentOrNull?.trim()?.take(60)?.ifEmpty { null } ?: "A family member", long("since") ?: return@mapNotNull null)
    }

    /** True when the family's key replaces [have]: it is another one, it still runs, and it gives more or lasts longer. */
    fun betterLicense(have: License?, new: License?): Boolean = when {
        new == null || new.expired || new.id == have?.id -> false
        have == null || have.expired -> true
        new.tier.rank != have.tier.rank -> new.tier.rank > have.tier.rank
        else -> have.expiryDay != 0 && (new.expiryDay == 0 || new.expiryDay > have.expiryDay)
    }

    private val _pending = MutableStateFlow(false)
    /** This phone itself was set up again and waits for its family. */
    val pending: StateFlow<Boolean> get() = _pending
    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("family_return", Context.MODE_PRIVATE)
    fun load(ctx: Context) { _pending.value = prefs(ctx).getBoolean("waiting", false) }
    fun waiting(ctx: Context, on: Boolean) { prefs(ctx).edit().putBoolean("waiting", on).apply(); _pending.value = on }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ReturnQuestion(who: FamilyReturns.Someone, busy: Boolean, answer: (Boolean) -> Unit) {
    Text("${who.name} set up ShieldLark again on their phone. Call them on a number you already have before you confirm. If it was not them, somebody may be using their license.")
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Button({ answer(true) }, enabled = !busy) { Text("It was them") }
        OutlinedButton({ answer(false) }, enabled = !busy) { Text("It was not them") }
    }
}

@Composable
internal fun ReturnPending() = Text("You set up ShieldLark again on this phone. Ask someone in your family to confirm it was you, in ShieldLark under Family. Until then you do not see the family.", style = MaterialTheme.typography.bodyMedium)
