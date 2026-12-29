package com.invisibleshield

import android.app.Application
import com.invisibleshield.data.ShieldRepository
import com.invisibleshield.data.local.PreferencesStore
import com.invisibleshield.data.local.ShieldDatabase
import com.invisibleshield.notify.SecurityNotifier
import com.invisibleshield.security.PackageScanner
import com.invisibleshield.security.ThreatIntelProvider
import com.invisibleshield.worker.ReconcilePackagesWorker

class InvisibleShieldApp : Application() {

    lateinit var repository: ShieldRepository
        private set

    override fun onCreate() {
        super.onCreate()
        val database = ShieldDatabase.getInstance(this)
        val preferences = PreferencesStore(this)
        val threatIntelProvider = ThreatIntelProvider(database.threatIntelDao())
        val scanner = PackageScanner(this, threatIntelProvider)
        val notifier = SecurityNotifier(this)
        notifier.ensureChannels()

        repository = ShieldRepository(
            context = this,
            database = database,
            preferences = preferences,
            threatIntelProvider = threatIntelProvider,
            scanner = scanner,
            notifier = notifier
        )

        ReconcilePackagesWorker.schedule(this)
    }
}
