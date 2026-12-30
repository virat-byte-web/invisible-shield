package com.invisibleshield.data.local

import android.content.Context
import android.content.SharedPreferences

class PreferencesStore(context: Context) {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences("invisible_shield_prefs", Context.MODE_PRIVATE)

    var monitorServiceEnabled: Boolean
        get() = prefs.getBoolean(KEY_MONITOR_ENABLED, false)
        set(value) = prefs.edit().putBoolean(KEY_MONITOR_ENABLED, value).apply()

    var includeSystemAppsInDashboard: Boolean
        get() = prefs.getBoolean(KEY_INCLUDE_SYSTEM_APPS, false)
        set(value) = prefs.edit().putBoolean(KEY_INCLUDE_SYSTEM_APPS, value).apply()

    var threatIntelFeedUrl: String
        get() = prefs.getString(KEY_THREAT_FEED_URL, "") ?: ""
        set(value) = prefs.edit().putString(KEY_THREAT_FEED_URL, value.trim()).apply()

    var lastFullScanAtMillis: Long
        get() = prefs.getLong(KEY_LAST_FULL_SCAN, 0L)
        set(value) = prefs.edit().putLong(KEY_LAST_FULL_SCAN, value).apply()

    var visibleAppsSnapshotCount: Int
        get() = prefs.getInt(KEY_VISIBLE_APPS_COUNT, 0)
        set(value) = prefs.edit().putInt(KEY_VISIBLE_APPS_COUNT, value).apply()

    var autoOpenSafeLinks: Boolean
        get() = prefs.getBoolean(KEY_AUTO_OPEN_SAFE_LINKS, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_OPEN_SAFE_LINKS, value).apply()

    var appLockEnabled: Boolean
        get() = prefs.getBoolean(KEY_APP_LOCK_ENABLED, false)
        set(value) = prefs.edit().putBoolean(KEY_APP_LOCK_ENABLED, value).apply()

    var appLockUseFingerprint: Boolean
        get() = prefs.getBoolean(KEY_APP_LOCK_USE_FINGERPRINT, false)
        set(value) = prefs.edit().putBoolean(KEY_APP_LOCK_USE_FINGERPRINT, value).apply()

    var appLockFingerprintConfirmed: Boolean
        get() = prefs.getBoolean(KEY_APP_LOCK_FINGERPRINT_CONFIRMED, false)
        set(value) = prefs.edit().putBoolean(KEY_APP_LOCK_FINGERPRINT_CONFIRMED, value).apply()

    var appLockSetupShown: Boolean
        get() = prefs.getBoolean(KEY_APP_LOCK_SETUP_SHOWN, false)
        set(value) = prefs.edit().putBoolean(KEY_APP_LOCK_SETUP_SHOWN, value).apply()

    var appLockPinHash: String
        get() = prefs.getString(KEY_APP_LOCK_PIN_HASH, "") ?: ""
        set(value) = prefs.edit().putString(KEY_APP_LOCK_PIN_HASH, value).apply()

    var appLockPinSalt: String
        get() = prefs.getString(KEY_APP_LOCK_PIN_SALT, "") ?: ""
        set(value) = prefs.edit().putString(KEY_APP_LOCK_PIN_SALT, value).apply()

    companion object {
        private const val KEY_MONITOR_ENABLED = "monitor_service_enabled"
        private const val KEY_INCLUDE_SYSTEM_APPS = "include_system_apps"
        private const val KEY_THREAT_FEED_URL = "threat_intel_feed_url"
        private const val KEY_LAST_FULL_SCAN = "last_full_scan_millis"
        private const val KEY_VISIBLE_APPS_COUNT = "visible_apps_count"
        private const val KEY_AUTO_OPEN_SAFE_LINKS = "auto_open_safe_links"
        private const val KEY_APP_LOCK_ENABLED = "app_lock_enabled"
        private const val KEY_APP_LOCK_USE_FINGERPRINT = "app_lock_use_fingerprint"
        private const val KEY_APP_LOCK_FINGERPRINT_CONFIRMED = "app_lock_fingerprint_confirmed"
        private const val KEY_APP_LOCK_SETUP_SHOWN = "app_lock_setup_shown"
        private const val KEY_APP_LOCK_PIN_HASH = "app_lock_pin_hash"
        private const val KEY_APP_LOCK_PIN_SALT = "app_lock_pin_salt"
    }
}
