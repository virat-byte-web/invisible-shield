package com.invisibleshield.worker

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.invisibleshield.InvisibleShieldApp
import java.util.concurrent.TimeUnit

/**
 * Periodic reconciliation worker that diffs PackageManager inventory against Room DB.
 * Guarantees newly installed or updated packages are detected even if implicit package
 * broadcasts are restricted or suppressed by Android 8.0+ / OEM background policies.
 */
class ReconcilePackagesWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result {
        val app = applicationContext as InvisibleShieldApp
        app.repository.reconcileInstalledPackages()
        return Result.success()
    }

    companion object {
        private const val UNIQUE_NAME = "reconcile_installed_packages"

        fun schedule(context: Context) {
            val request = PeriodicWorkRequestBuilder<ReconcilePackagesWorker>(
                15,
                TimeUnit.MINUTES
            ).build()

            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                UNIQUE_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                request
            )
        }
    }
}
