package com.invisibleshield.service

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.content.ContextCompat
import com.invisibleshield.notify.SecurityNotifier
import com.invisibleshield.receiver.PackageEventReceiver

/**
 * User-enabled foreground service that keeps a dynamic BroadcastReceiver registered
 * for ACTION_PACKAGE_ADDED, ACTION_PACKAGE_REPLACED, and ACTION_PACKAGE_FULLY_REMOVED.
 *
 * This is the Android 8.0+ recommended pattern when near-instant install detection is required
 * without relying solely on restricted manifest-declared implicit broadcasts.
 */
class PackageMonitorService : Service() {

    private var receiver: PackageEventReceiver? = null

    override fun onCreate() {
        super.onCreate()
        val notifier = SecurityNotifier(this)
        val notification = notifier.buildMonitorNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                SecurityNotifier.MONITOR_NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(SecurityNotifier.MONITOR_NOTIFICATION_ID, notification)
        }

        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addAction(Intent.ACTION_PACKAGE_FULLY_REMOVED)
            addDataScheme("package")
        }
        val dynamicReceiver = PackageEventReceiver()
        ContextCompat.registerReceiver(
            this,
            dynamicReceiver,
            filter,
            ContextCompat.RECEIVER_EXPORTED
        )
        receiver = dynamicReceiver
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return START_STICKY
    }

    override fun onDestroy() {
        receiver?.let {
            runCatching { unregisterReceiver(it) }
        }
        receiver = null
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        fun start(context: Context) {
            val intent = Intent(context, PackageMonitorService::class.java)
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, PackageMonitorService::class.java))
        }
    }
}
