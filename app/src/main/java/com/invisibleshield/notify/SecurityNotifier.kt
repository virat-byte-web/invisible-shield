package com.invisibleshield.notify

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.invisibleshield.MainActivity
import com.invisibleshield.R
import com.invisibleshield.ScanResultActivity
import com.invisibleshield.security.RiskLevel

class SecurityNotifier(private val context: Context) {

    fun ensureChannels() {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val highRisk = NotificationChannel(
            CHANNEL_HIGH_RISK,
            context.getString(R.string.channel_high_risk_name),
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = context.getString(R.string.channel_high_risk_desc)
            enableVibration(true)
        }

        val uncertain = NotificationChannel(
            CHANNEL_UNCERTAIN,
            context.getString(R.string.channel_uncertain_name),
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = context.getString(R.string.channel_uncertain_desc)
        }

        val safeResults = NotificationChannel(
            CHANNEL_SAFE_RESULT,
            context.getString(R.string.channel_safe_name),
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = context.getString(R.string.channel_safe_desc)
            setShowBadge(false)
        }

        val monitor = NotificationChannel(
            CHANNEL_MONITOR,
            context.getString(R.string.channel_monitor_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = context.getString(R.string.channel_monitor_desc)
            setShowBadge(false)
        }

        manager.createNotificationChannels(listOf(highRisk, uncertain, safeResults, monitor))
    }

    fun buildMonitorNotification(): Notification {
        ensureChannels()
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            MONITOR_NOTIFICATION_ID,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(context, CHANNEL_MONITOR)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Invisible Shield Monitor Active")
            .setContentText("Watching for newly installed and updated Android applications.")
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(pendingIntent)
            .build()
    }

    fun buildScanningNotification(packageName: String, appLabel: String = packageName): Notification {
        ensureChannels()
        return NotificationCompat.Builder(context, CHANNEL_SAFE_RESULT)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle("Scanning $appLabel…")
            .setContentText("Checking permissions, signing certificate, and risk indicators.")
            .setProgress(0, 0, true)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    fun notifyScanningStarted(packageName: String, isUpdate: Boolean) {
        if (!canPostNotifications()) return
        ensureChannels()
        val label = resolveAppLabel(packageName)
        val notification = NotificationCompat.Builder(context, CHANNEL_SAFE_RESULT)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle(if (isUpdate) "Scanning updated app: $label" else "Scanning new app: $label")
            .setContentText("Invisible Shield is running genuine security checks…")
            .setProgress(0, 0, true)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .build()
        try {
            NotificationManagerCompat.from(context).notify(packageName.hashCode(), notification)
        } catch (_: SecurityException) {
            // Permission revoked concurrently
        }
    }

    /**
     * Posts the real security scan result notification.
     * For automatic post-install/update events (notifyAllResults = true), notifies for ALL
     * three outcomes: SAFE (green), NOT SURE (amber/quarantined), and RISKY (red/urgent).
     * Tapping the notification opens the dedicated full-screen ScanResultActivity.
     */
    fun notifyRiskResult(
        packageName: String,
        appLabel: String,
        score: Int,
        riskLevel: RiskLevel,
        reason: String,
        notifyAllResults: Boolean = false
    ) {
        if (!notifyAllResults && riskLevel == RiskLevel.LOW_RISK) return
        if (!canPostNotifications()) return
        ensureChannels()

        val channelId = when (riskLevel) {
            RiskLevel.HIGH_RISK -> CHANNEL_HIGH_RISK
            RiskLevel.UNCERTAIN -> CHANNEL_UNCERTAIN
            RiskLevel.LOW_RISK -> CHANNEL_SAFE_RESULT
        }

        val title = when (riskLevel) {
            RiskLevel.HIGH_RISK -> "RISKY: $appLabel"
            RiskLevel.UNCERTAIN -> "NOT SURE: $appLabel (Quarantined)"
            RiskLevel.LOW_RISK -> "SAFE: $appLabel"
        }

        val shortText = when (riskLevel) {
            RiskLevel.HIGH_RISK -> "Score $score/100 · Tap for urgent report & uninstall option"
            RiskLevel.UNCERTAIN -> "Score $score/100 · Added to quarantine review queue"
            RiskLevel.LOW_RISK -> "Low risk ($score/100) · Tap for full security report"
        }

        val bodyText = when (riskLevel) {
            RiskLevel.HIGH_RISK -> "Score $score/100 — $reason\nTap to open the full-screen security report."
            RiskLevel.UNCERTAIN -> "Score $score/100 — $reason\nAutomatically added to quarantine review queue. Tap to inspect."
            RiskLevel.LOW_RISK -> "Score $score/100 — Low risk based on available checks. Not a guarantee of safety. Tap to review permissions & signature."
        }

        val smallIcon = when (riskLevel) {
            RiskLevel.HIGH_RISK -> android.R.drawable.stat_notify_error
            RiskLevel.UNCERTAIN -> android.R.drawable.stat_sys_warning
            RiskLevel.LOW_RISK -> android.R.drawable.ic_lock_lock
        }

        val accentColor = when (riskLevel) {
            RiskLevel.HIGH_RISK -> 0xFFB91C1C.toInt()
            RiskLevel.UNCERTAIN -> 0xFFB45309.toInt()
            RiskLevel.LOW_RISK -> 0xFF15803D.toInt()
        }

        val openResultIntent = Intent(context, ScanResultActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_SINGLE_TOP or
                Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_OPEN_PACKAGE, packageName)
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            packageName.hashCode(),
            openResultIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notification = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(smallIcon)
            .setColor(accentColor)
            .setContentTitle(title)
            .setContentText(shortText)
            .setStyle(NotificationCompat.BigTextStyle().bigText(bodyText))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(
                if (riskLevel == RiskLevel.HIGH_RISK) NotificationCompat.CATEGORY_ALARM
                else NotificationCompat.CATEGORY_STATUS
            )
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .addAction(
                android.R.drawable.ic_menu_view,
                "View Report",
                pendingIntent
            )
            .build()

        try {
            NotificationManagerCompat.from(context).notify(packageName.hashCode(), notification)
        } catch (_: SecurityException) {
            // Permission revoked concurrently
        }
    }

    fun canPostNotifications(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            NotificationManagerCompat.from(context).areNotificationsEnabled()
        }
    }

    private fun resolveAppLabel(packageName: String): String {
        return try {
            val pm = context.packageManager
            val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(packageName, 0)
            }
            pm.getApplicationLabel(appInfo).toString().ifBlank { packageName }
        } catch (_: Exception) {
            packageName
        }
    }

    companion object {
        const val CHANNEL_HIGH_RISK = "security_alerts_high"
        const val CHANNEL_UNCERTAIN = "security_alerts_uncertain"
        const val CHANNEL_SAFE_RESULT = "security_results_safe"
        const val CHANNEL_MONITOR = "monitor_service"
        const val MONITOR_NOTIFICATION_ID = 41001
        const val EXTRA_OPEN_PACKAGE = "extra_open_package"
    }
}
