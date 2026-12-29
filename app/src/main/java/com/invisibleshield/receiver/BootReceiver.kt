package com.invisibleshield.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.invisibleshield.InvisibleShieldApp
import com.invisibleshield.service.PackageMonitorService
import com.invisibleshield.worker.ReconcilePackagesWorker

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action == Intent.ACTION_BOOT_COMPLETED || action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            ReconcilePackagesWorker.schedule(context)
            val app = context.applicationContext as? InvisibleShieldApp
            if (app?.repository?.preferences?.monitorServiceEnabled == true) {
                PackageMonitorService.start(context)
            }
        }
    }
}
