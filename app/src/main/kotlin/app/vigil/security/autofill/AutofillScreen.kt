package app.vigil.security.autofill

import android.os.Bundle
import android.os.Parcelable
import android.view.autofill.AutofillId

/** One box on another app's screen. [value] is filled in only for a save the person asked for. */
class ScreenField(
    val id: AutofillId, val type: FieldType, val webDomain: String?, val webScheme: String?, val focused: Boolean,
    val autofillType: Int, val options: List<String>, val value: String,
)

/** The boxes that belong together on one screen, and which app they are in. The identity is checked again each time it is used. */
class AutofillScreen(val packageName: String, val webDomain: String?, val webScheme: String?, val fields: List<ScreenField>) {
    fun usernameField(): ScreenField? = FieldClassifier.usernameIndex(fields.map { it.type })?.let { fields[it] }

    fun withoutValues() = AutofillScreen(packageName, webDomain, webScheme, fields.map { ScreenField(it.id, it.type, it.webDomain, it.webScheme, it.focused, it.autofillType, it.options, "") })

    /** Never carries what was typed. */
    fun toBundle() = Bundle().apply {
        putString("package", packageName); putString("domain", webDomain); putString("scheme", webScheme)
        putParcelableArrayList("fields", ArrayList<Parcelable>(fields.map { f ->
            Bundle().apply { putParcelable("id", f.id); putString("type", f.type.name); putInt("autofillType", f.autofillType); putStringArrayList("options", ArrayList(f.options)) }
        }))
    }

    companion object {
        @Suppress("DEPRECATION")
        fun fromBundle(b: Bundle?): AutofillScreen? = runCatching {
            b!!.classLoader = AutofillScreen::class.java.classLoader
            val domain = b.getString("domain"); val scheme = b.getString("scheme")
            val fields = b.getParcelableArrayList<Bundle>("fields")!!.map { f ->
                ScreenField(f.getParcelable("id")!!, FieldType.valueOf(f.getString("type")!!), domain, scheme, false, f.getInt("autofillType"), f.getStringArrayList("options").orEmpty(), "")
            }
            AutofillScreen(b.getString("package")!!, domain, scheme, fields)
        }.getOrNull()
    }
}

/** A login the person typed and asked to save. Kept in memory only; [toString] is overridden so it can never end up in a log. */
class TypedLogin(val screen: AutofillScreen, val username: String, val password: String) {
    override fun toString() = "TypedLogin(hidden)"
}
