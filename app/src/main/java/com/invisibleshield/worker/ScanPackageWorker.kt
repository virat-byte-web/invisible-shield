package com.invisibleshield.worker

import android.content.Context
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.work.CoroutineWorker
import androidx.work.Data
import androidx.work.ExistingWorkPolicy
import androidx.work.ForegroundInfo
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.OutOfQuotaPolicy
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.invisibleshield.InvisibleShieldApp
import com.invisibleshield.notify.SecurityNotifier
import com.invisibleshield.security.ScanTrigger

class ScanPackageWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun getForegroundInfo(): ForegroundInfo {
        val packageName = inputData.getString(KEY_PACKAGE_NAME) ?: "app"
        val notification = SecurityNotifier(applicationContext).buildScanningNotification(packageName)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ForegroundInfo(
                packageName.hashCode(),
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            ForegroundInfo(packageName.hashCode(), notification)
        }
    }

    override suspend fun doWork(): Result {
        val packageName = inputData.getString(KEY_PACKAGE_NAME) ?: return Result.failure()
        val triggerName = inputData.getString(KEY_TRIGGER) ?: ScanTrigger.PACKAGE_ADDED.name
        val trigger = runCatching { ScanTrigger.valueOf(triggerName) }.getOrDefault(ScanTrigger.PACKAGE_ADDED)
        val notify = inputData.getBoolean(KEY_NOTIFY, true)
        val notifyAllResults = inputData.getBoolean(KEY_NOTIFY_ALL_RESULTS, true)

        val app = applicationContext as InvisibleShieldApp
        app.repository.scanPackage(
            packageName = packageName,
            trigger = trigger,
            notifyIfRisky = notify,
            notifyAllResults = notifyAllResults
        )
        app.repository.refreshVisiblePackageCount()
        return Result.success()
    }

    companion object {
        const val KEY_PACKAGE_NAME = "package_name"
        const val KEY_TRIGGER = "trigger"
        const val KEY_NOTIFY = "notify"
        const val KEY_NOTIFY_ALL_RESULTS = "notify_all_results"

        fun enqueue(
            context: Context,
            packageName: String,
            trigger: ScanTrigger,
            notify: Boolean = true,
            notifyAllResults: Boolean = true
        ) {
            val data = Data.Builder()
                .putString(KEY_PACKAGE_NAME, packageName)
                .putString(KEY_TRIGGER, trigger.name)
                .putBoolean(KEY_NOTIFY, notify)
                .putBoolean(KEY_NOTIFY_ALL_RESULTS, notifyAllResults)
                .build()

            // Expedited work starts immediately after install/update events instead of waiting for background windows.
            val request = OneTimeWorkRequestBuilder<ScanPackageWorker>()
                .setInputData(data)
                .setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
                .build()

            WorkManager.getInstance(context).enqueueUniqueWork(
                "scan_$packageName",
                ExistingWorkPolicy.REPLACE,
                request
            )
        }
    }
}
