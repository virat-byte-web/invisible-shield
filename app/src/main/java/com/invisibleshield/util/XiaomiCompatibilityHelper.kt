package com.invisibleshield.util

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings

/**
 * Helper for Xiaomi / Redmi / POCO devices running MIUI or HyperOS.
 *
 * Strictly safe and non-destructive:
 * - Never modifies, disables, or replaces Xiaomi's built-in Security app.
 * - Opens only genuine system settings screens so the user can manually permit
 *   AutoStart, Battery Saver ("No restrictions"), and Floating Notifications.
 * - Falls back cleanly to standard Android App Info settings if an OEM activity is absent.
 */
object XiaomiCompatibilityHelper {

    fun isXiaomiDevice(): Boolean {
        val brand = Build.BRAND.lowercase()
        val manufacturer = Build.MANUFACTURER.lowercase()
        return brand in setOf("xiaomi", "redmi", "poco") ||
            manufacturer in setOf("xiaomi", "redmi", "poco")
    }

    fun detectedOsSummary(): String {
        val hyperOs = readSystemProperty("ro.mi.os.version.name")
        val miui = readSystemProperty("ro.miui.ui.version.name")
        val device = "${Build.MANUFACTURER} ${Build.MODEL}"
        return when {
            !hyperOs.isNullOrBlank() -> "$device · HyperOS $hyperOs (Android ${Build.VERSION.RELEASE})"
            !miui.isNullOrBlank() -> "$device · MIUI $miui (Android ${Build.VERSION.RELEASE})"
            else -> "$device · Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})"
        }
    }

    fun isIgnoringBatteryOptimizations(context: Context): Boolean {
        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
        return pm.isIgnoringBatteryOptimizations(context.packageName)
    }

    /**
     * Opens MIUI/HyperOS AutoStart management screen so PackageMonitorService and WorkManager
     * survive background cleanup after reboot or screen-off.
     */
    fun openAutoStartSettings(context: Context): Boolean {
        val candidates = listOf(
            Intent().apply {
                component = ComponentName(
                    "com.miui.securitycenter",
                    "com.miui.permcenter.autostart.AutoStartManagementActivity"
                )
            },
            Intent("miui.intent.action.OP_AUTO_START").addCategory(Intent.CATEGORY_DEFAULT)
        )
        return tryStartFirst(context, candidates) || AndroidSystemActions.openAppInfoSettings(context, context.packageName)
    }

    /**
     * Opens MIUI/HyperOS per-app Battery Saver config ("No restrictions").
     */
    fun openBatterySaverSettings(context: Context): Boolean {
        val candidates = listOf(
            Intent().apply {
                component = ComponentName(
                    "com.miui.powerkeeper",
                    "com.miui.powerkeeper.ui.HiddenAppsConfigActivity"
                )
                putExtra("package_name", context.packageName)
                putExtra("package_label", "Invisible Shield")
            },
            Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        )
        return tryStartFirst(context, candidates) || AndroidSystemActions.openAppInfoSettings(context, context.packageName)
    }

    /**
     * Opens Invisible Shield's notification channel settings so the user can enable
     * Floating Notifications / Banners / Lock-screen notifications on HyperOS/MIUI.
     */
    fun openOwnNotificationSettings(context: Context): Boolean {
        val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
            putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return runCatching {
            context.startActivity(intent)
            true
        }.getOrElse {
            AndroidSystemActions.openAppInfoSettings(context, context.packageName)
        }
    }

    /**
     * Opens MIUI/HyperOS "Other permissions" screen (for "Display pop-up windows while running
     * in the background" / optional overlay checks) with safe App Info fallback.
     */
    fun openOtherPermissionsSettings(context: Context): Boolean {
        val candidates = listOf(
            Intent("miui.intent.action.APP_PERM_EDITOR").apply {
                setClassName(
                    "com.miui.securitycenter",
                    "com.miui.permcenter.permissions.PermissionsEditorActivity"
                )
                putExtra("extra_pkgname", context.packageName)
            },
            Intent("miui.intent.action.APP_PERM_EDITOR").apply {
                setClassName(
                    "com.miui.securitycenter",
                    "com.miui.permcenter.permissions.AppPermissionsEditorActivity"
                )
                putExtra("extra_pkgname", context.packageName)
            },
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.fromParts("package", context.packageName, null)
            }
        )
        return tryStartFirst(context, candidates)
    }

    private fun tryStartFirst(context: Context, intents: List<Intent>): Boolean {
        for (intent in intents) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            val launched = runCatching {
                context.startActivity(intent)
                true
            }.getOrDefault(false)
            if (launched) return true
        }
        return false
    }

    private fun readSystemProperty(key: String): String? {
        return try {
            val clazz = Class.forName("android.os.SystemProperties")
            val method = clazz.getMethod("get", String::class.java, String::class.java)
            (method.invoke(null, key, "") as? String)?.takeIf { it.isNotBlank() }
        } catch (_: Exception) {
            null
        }
    }
}
