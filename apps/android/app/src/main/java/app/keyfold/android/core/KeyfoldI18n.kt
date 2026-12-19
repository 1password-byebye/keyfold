package app.keyfold.android.core

import android.content.Context
import android.content.res.Configuration
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.Locale

/**
 * Supported Keyfold languages across Android (`res/values{,-zh-rCN,-zh-rTW,-en,-ja,-ru}/strings.xml`).
 */
enum class KeyfoldLocale(
    val tag: String,
    val nativeLabel: String,
    val javaLocale: Locale?
) {
    SYSTEM("system", "", null),
    ZH_HANS("zh-Hans", "简体中文", Locale.SIMPLIFIED_CHINESE),
    ZH_HANT("zh-Hant", "繁體中文", Locale.TRADITIONAL_CHINESE),
    EN("en", "English", Locale.ENGLISH),
    JA("ja", "日本語", Locale.JAPANESE),
    RU("ru", "Русский", Locale.forLanguageTag("ru"));

    companion object {
        fun fromTag(tag: String?): KeyfoldLocale =
            entries.firstOrNull { it.tag.equals(tag, ignoreCase = true) } ?: SYSTEM
    }
}

/**
 * Runtime 5-language localization engine backed directly by Android's native `strings.xml`
 * resource qualifiers (`values-zh-rCN`, `values-zh-rTW`, `values-en`, `values-ja`, `values-ru`),
 * supporting live in-app switching without restarting the Activity.
 */
object KeyfoldI18n {
    private const val PREFS_NAME = "keyfold_i18n_prefs"
    private const val KEY_LOCALE = "locale_pref"

    private val _currentLocale = MutableStateFlow(KeyfoldLocale.SYSTEM)
    val currentLocale: StateFlow<KeyfoldLocale> = _currentLocale.asStateFlow()

    @Volatile
    private var initialized = false

    fun init(context: Context) {
        if (initialized) return
        synchronized(this) {
            if (initialized) return
            initialized = true
            val appCtx = context.applicationContext ?: context
            val saved = runCatching {
                appCtx
                    .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                    .getString(KEY_LOCALE, KeyfoldLocale.SYSTEM.tag)
            }.getOrNull()
            _currentLocale.value = KeyfoldLocale.fromTag(saved)
        }
    }

    fun setLocale(context: Context, locale: KeyfoldLocale) {
        synchronized(this) {
            initialized = true
            _currentLocale.value = locale
        }
        val appCtx = context.applicationContext ?: context
        runCatching {
            appCtx
                .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_LOCALE, locale.tag)
                .apply()
        }
    }

    fun toAndroidResourceName(canonicalKey: String): String =
        "kf_" + canonicalKey.replace(Regex("[^a-zA-Z0-9]"), "_")

    fun localizedContext(context: Context, locale: KeyfoldLocale? = null): Context {
        if (locale == null && !initialized) {
            init(context)
        }
        val effective = locale ?: _currentLocale.value
        val target = effective.javaLocale ?: return context
        val cfg = Configuration(context.resources.configuration)
        cfg.setLocale(target)
        return context.createConfigurationContext(cfg)
    }

    fun tr(
        context: Context?,
        key: String,
        vararg params: Pair<String, Any>,
        localeOverride: KeyfoldLocale? = null
    ): String {
        if (localeOverride == null && context != null && !initialized) {
            init(context)
        }
        val template = resolveTemplate(context, key, localeOverride ?: _currentLocale.value)
        if (params.isEmpty()) return template
        var out = template
        for ((name, value) in params) {
            out = out.replace("{$name}", value.toString())
        }
        return out
    }

    private fun resolveTemplate(context: Context?, key: String, locale: KeyfoldLocale): String {
        if (context == null) return key
        val resName = toAndroidResourceName(key)
        val ctx = localizedContext(context, locale)
        val resId = ctx.resources.getIdentifier(resName, "string", context.packageName)
        if (resId == 0) return key
        return runCatching { ctx.resources.getString(resId) }.getOrDefault(key)
    }
}
