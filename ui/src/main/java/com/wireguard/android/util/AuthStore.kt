package com.wireguard.android.util

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.wireguard.android.BuildConfig
import java.time.Instant

class AuthStore private constructor(context: Context) {

    private val prefs: SharedPreferences = try {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        EncryptedSharedPreferences.create(
            context,
            PREFS_NAME,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    } catch (_: Exception) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    }

    fun getAccessToken(): String? = prefs.getString(KEY_ACCESS_TOKEN, null)

    fun saveAccessToken(token: String) =
        prefs.edit().putString(KEY_ACCESS_TOKEN, token).apply()

    fun getSubscriptionExpiresAt(): String? = prefs.getString(KEY_EXPIRES_AT, null)

    fun saveSubscriptionExpiresAt(date: String) =
        prefs.edit().putString(KEY_EXPIRES_AT, date).apply()

    /** Commit the matching config session together; bootstrap needs no API refresh. */
    fun saveConnection(token: String, expiresAt: String, configHash: String, subscriptionUrl: String?) =
        prefs.edit()
            .putString(KEY_ACCESS_TOKEN, token)
            .putString(KEY_EXPIRES_AT, expiresAt)
            .putString(KEY_LAST_CONFIG_HASH, configHash)
            .putOrRemove(KEY_SUBSCRIPTION_URL, subscriptionUrl)
            .putLong(KEY_LAST_REFRESH, System.currentTimeMillis())
            .putInt(KEY_FETCHED_BY_VERSION, BuildConfig.VERSION_CODE)
            .apply()

    /**
     * The user's VLESS subscription URL (`subscription_page` of the API's answer
     * since 2026-12-13, ApiClient.subscriptionUrlOf), null without one; VLESS is offered only with it
     * (xray.VlessRules). A secret — its path names the user —, so here, in the
     * encrypted session, and never logged.
     */
    fun getSubscriptionUrl(): String? = prefs.getString(KEY_SUBSCRIPTION_URL, null)

    /** Every answer of the API says it anew: one without it takes a stored URL away. */
    fun saveSubscriptionUrl(url: String?) = prefs.edit().putOrRemove(KEY_SUBSCRIPTION_URL, url).apply()

    private fun SharedPreferences.Editor.putOrRemove(key: String, value: String?): SharedPreferences.Editor =
        if (value.isNullOrEmpty()) remove(key) else putString(key, value)

    fun hasAuth(): Boolean = getAccessToken() != null

    fun isSubscriptionExpired(): Boolean {
        val expiresAt = getSubscriptionExpiresAt() ?: return false
        return try {
            Instant.parse(expiresAt).isBefore(Instant.now())
        } catch (_: Exception) {
            false
        }
    }

    fun isAutoRefreshEnabled(): Boolean = prefs.getBoolean(KEY_AUTO_REFRESH, true)
    fun setAutoRefreshEnabled(enabled: Boolean) = prefs.edit().putBoolean(KEY_AUTO_REFRESH, enabled).apply()

    fun getLastRefreshTime(): Long = prefs.getLong(KEY_LAST_REFRESH, 0L)

    /** The config fetched just now, by this version of the app (AutoRefreshPolicy). */
    fun saveRefreshed() = prefs.edit()
        .putLong(KEY_LAST_REFRESH, System.currentTimeMillis())
        .putInt(KEY_FETCHED_BY_VERSION, BuildConfig.VERSION_CODE)
        .apply()

    /** The version code of the app that fetched the config last; null before 2026-12-05, which kept none. */
    fun getConfigFetchedByVersion(): Int? =
        if (prefs.contains(KEY_FETCHED_BY_VERSION)) prefs.getInt(KEY_FETCHED_BY_VERSION, 0) else null

    /** SHA-256 of the last applied server config; used to skip needless reconnects. */
    fun getLastConfigHash(): String? = prefs.getString(KEY_LAST_CONFIG_HASH, null)
    fun saveLastConfigHash(hash: String) = prefs.edit().putString(KEY_LAST_CONFIG_HASH, hash).apply()

    fun getThemeMode(): ThemeMode = ThemeMode.fromPref(prefs.getString(KEY_THEME, null))
    fun setThemeMode(mode: ThemeMode) = prefs.edit().putString(KEY_THEME, mode.pref).apply()

    /** One-time first-launch split-tunneling wizard. */
    fun isSplitWizardShown(): Boolean = prefs.getBoolean(KEY_SPLIT_WIZARD_SHOWN, false)
    fun setSplitWizardShown() = prefs.edit().putBoolean(KEY_SPLIT_WIZARD_SHOWN, true).apply()

    /**
     * Whether the battery-optimisation exemption has already been asked for. The
     * request opens a system dialog, and it used to be fired from every single
     * HomeActivity.onCreate until it was granted — a modal over the first frame,
     * on every cold start, for a user who had already said no.
     */
    fun isBatteryPromptShown(): Boolean = prefs.getBoolean(KEY_BATTERY_PROMPT_SHOWN, false)
    fun setBatteryPromptShown() = prefs.edit().putBoolean(KEY_BATTERY_PROMPT_SHOWN, true).apply()

    /** Whether the notification permission has already been asked for ([NotificationPromptPolicy]). */
    fun isNotificationPromptShown(): Boolean = prefs.getBoolean(KEY_NOTIFICATION_PROMPT_SHOWN, false)
    fun setNotificationPromptShown() = prefs.edit().putBoolean(KEY_NOTIFICATION_PROMPT_SHOWN, true).apply()

    /** The reminder 3 days and 1 day before the subscription ends ([SubscriptionReminder]). */
    fun isSubscriptionReminderEnabled(): Boolean = prefs.getBoolean(KEY_SUBSCRIPTION_REMINDER, true)
    fun setSubscriptionReminderEnabled(enabled: Boolean) =
        prefs.edit().putBoolean(KEY_SUBSCRIPTION_REMINDER, enabled).apply()

    /** The key of the reminder the alarm is set for ([SubscriptionReminderPolicy.Reminder]); null without one. */
    fun getScheduledReminder(): String? = prefs.getString(KEY_SCHEDULED_REMINDER, null)
    fun setScheduledReminder(key: String?) = prefs.edit().putOrRemove(KEY_SCHEDULED_REMINDER, key).apply()

    fun clear() = prefs.edit().clear().apply()

    companion object {
        private const val PREFS_NAME = "auth_store"
        private const val KEY_ACCESS_TOKEN = "access_token"
        private const val KEY_EXPIRES_AT = "subscription_expires_at"
        private const val KEY_AUTO_REFRESH = "auto_refresh_enabled"
        private const val KEY_LAST_REFRESH = "last_refresh_time"
        private const val KEY_FETCHED_BY_VERSION = "config_fetched_by_version"
        private const val KEY_LAST_CONFIG_HASH = "last_config_hash"
        private const val KEY_SUBSCRIPTION_URL = "subscription_url"
        private const val KEY_THEME = "theme_mode"
        private const val KEY_SPLIT_WIZARD_SHOWN = "split_wizard_shown"
        private const val KEY_BATTERY_PROMPT_SHOWN = "battery_prompt_shown"
        private const val KEY_NOTIFICATION_PROMPT_SHOWN = "notification_prompt_shown"
        private const val KEY_SUBSCRIPTION_REMINDER = "subscription_reminder_enabled"
        private const val KEY_SCHEDULED_REMINDER = "subscription_reminder_scheduled"

        @Volatile private var instance: AuthStore? = null

        fun getInstance(context: Context): AuthStore =
            instance ?: synchronized(this) {
                instance ?: AuthStore(context.applicationContext).also { instance = it }
            }
    }
}
