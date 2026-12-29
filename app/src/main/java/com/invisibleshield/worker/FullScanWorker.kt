package com.invisibleshield.worker

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.Data
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.invisibleshield.InvisibleShieldApp

class FullScanWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result {
        val includeSystem = inputData.getBoolean(KEY_INCLUDE_SYSTEM, false)
        val app = applicationContext as InvisibleShieldApp
        app.repository.runFullScan(includeSystemApps = includeSystem)
        return Result.success()
    }

    companion object {
        private const val UNIQUE_NAME = "manual_full_scan"
        const val KEY_INCLUDE_SYSTEM = "include_system"

        fun enqueue(context: Context, includeSystemApps: Boolean) {
            val data = Data.Builder()
                .putBoolean(KEY_INCLUDE_SYSTEM, includeSystemApps)
                .build()
            val request = OneTimeWorkRequestBuilder<FullScanWorker>()
                .setInputData(data)
                .build()
            WorkManager.getInstance(context).enqueueUniqueWork(
                UNIQUE_NAME,
                ExistingWorkPolicy.REPLACE,
                request
            )
        }
    }
}
