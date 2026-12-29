package com.invisibleshield.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.invisibleshield.InvisibleShieldApp
import com.invisibleshield.notify.SecurityNotifier
import com.invisibleshield.security.ScanTrigger
import com.invisibleshield.worker.ScanPackageWorker
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Handles PACKAGE_ADDED, PACKAGE_REPLACED, and PACKAGE_FULLY_REMOVED broadcasts.
 * Used both as a manifest receiver (legacy/OEM compatible) and dynamically inside
 * PackageMonitorService for reliable delivery on Android 8.0+ (API 26+) and Redmi HyperOS/MIUI.
 */
class PackageEventReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val packageName = intent.data?.schemeSpecificPart ?: return
        if (packageName == context.packageName) return

        val isReplacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)
        val app = context.applicationContext as? InvisibleShieldApp ?: return
        val notifier = SecurityNotifier(context)

        when (action) {
            Intent.ACTION_PACKAGE_ADDED -> {
                if (!isReplacing) {
                    notifier.notifyScanningStarted(packageName, isUpdate = false)
                    val pendingResult = goAsync()
                    CoroutineScope(Dispatchers.IO).launch {
                        try {
                            app.repository.enqueuePackage(packageName, ScanTrigger.PACKAGE_ADDED)
                            ScanPackageWorker.enqueue(
                                context = context,
                                packageName = packageName,
                                trigger = ScanTrigger.PACKAGE_ADDED,
                                notify = true,
                                notifyAllResults = true
                            )
                        } finally {
                            pendingResult.finish()
                        }
                    }
                }
            }
            Intent.ACTION_PACKAGE_REPLACED -> {
                notifier.notifyScanningStarted(packageName, isUpdate = true)
                val pendingResult = goAsync()
                CoroutineScope(Dispatchers.IO).launch {
                    try {
                        app.repository.enqueuePackage(packageName, ScanTrigger.PACKAGE_UPDATED)
                        ScanPackageWorker.enqueue(
                            context = context,
                            packageName = packageName,
                            trigger = ScanTrigger.PACKAGE_UPDATED,
                            notify = true,
                            notifyAllResults = true
                        )
                    } finally {
                        pendingResult.finish()
                    }
                }
            }
            Intent.ACTION_PACKAGE_FULLY_REMOVED -> {
                val pendingResult = goAsync()
                CoroutineScope(Dispatchers.IO).launch {
                    try {
                        app.repository.handlePackageRemoved(packageName)
                    } finally {
                        pendingResult.finish()
                    }
                }
            }
        }
    }
}
