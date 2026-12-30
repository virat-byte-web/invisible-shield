package com.invisibleshield.data

import android.content.Context
import android.os.Build
import com.google.gson.Gson
import com.invisibleshield.data.local.BlockedDomainEntity
import com.invisibleshield.data.local.ObservationRecordEntity
import com.invisibleshield.data.local.PreferencesStore
import com.invisibleshield.data.local.ScanHistoryEntity
import com.invisibleshield.data.local.ScanQueueEntity
import com.invisibleshield.data.local.ScannedAppEntity
import com.invisibleshield.data.local.ScannedLinkEntity
import com.invisibleshield.data.local.SecurityAlertEntity
import com.invisibleshield.data.local.ShieldDatabase
import com.invisibleshield.notify.SecurityNotifier
import com.invisibleshield.security.LinkAssessment
import com.invisibleshield.security.PackageScanner
import com.invisibleshield.security.QuarantineStatus
import com.invisibleshield.security.RiskAssessment
import com.invisibleshield.security.RiskLevel
import com.invisibleshield.security.ScanTrigger
import com.invisibleshield.security.ThreatIntelProvider
import com.invisibleshield.security.UrlScanner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext

class ShieldRepository(
    private val context: Context,
    private val database: ShieldDatabase,
    val preferences: PreferencesStore,
    val threatIntelProvider: ThreatIntelProvider,
    private val scanner: PackageScanner,
    private val notifier: SecurityNotifier
) {
    private val gson = Gson()

    val installedApps: Flow<List<ScannedAppEntity>> = database.scannedAppDao().observeInstalledApps()
    val recentlyInstalled: Flow<List<ScannedAppEntity>> = database.scannedAppDao().observeRecentlyInstalled()
    val activeObservations: Flow<List<ObservationRecordEntity>> = database.observationDao().observeActive()
    val allObservations: Flow<List<ObservationRecordEntity>> = database.observationDao().observeAll()
    val alerts: Flow<List<SecurityAlertEntity>> = database.securityAlertDao().observeAll()
    val recentAlerts: Flow<List<SecurityAlertEntity>> = database.securityAlertDao().observeRecent()
    val unreadAlertsCount: Flow<Int> = database.securityAlertDao().observeUnreadCount()
    val activeQueue: Flow<List<ScanQueueEntity>> = database.scanQueueDao().observeActiveQueue()
    val recentHistory: Flow<List<ScanHistoryEntity>> = database.scanHistoryDao().observeRecent()
    val threatIntelCount: Flow<Int> = database.threatIntelDao().observeCount()
    val scannedLinks: Flow<List<ScannedLinkEntity>> = database.scannedLinkDao().observeAll()
    val blockedDomains: Flow<List<BlockedDomainEntity>> = database.blockedDomainDao().observeAll()

    fun observeApp(packageName: String): Flow<ScannedAppEntity?> =
        database.scannedAppDao().observeByPackage(packageName)

    fun observeHistoryForApp(packageName: String): Flow<List<ScanHistoryEntity>> =
        database.scanHistoryDao().observeForPackage(packageName)

    fun observeObservation(packageName: String): Flow<ObservationRecordEntity?> =
        database.observationDao().observeByPackage(packageName)

    fun refreshVisiblePackageCount(): Int {
        val count = scanner.listVisiblePackages().size
        preferences.visibleAppsSnapshotCount = count
        return count
    }

    suspend fun enqueuePackage(packageName: String, trigger: ScanTrigger) = withContext(Dispatchers.IO) {
        if (packageName == context.packageName) return@withContext
        val existing = database.scannedAppDao().getByPackage(packageName)
        database.scanQueueDao().enqueue(
            ScanQueueEntity(
                packageName = packageName,
                appLabel = existing?.appLabel,
                trigger = trigger.name,
                enqueuedAtMillis = System.currentTimeMillis(),
                state = "PENDING"
            )
        )
    }

    suspend fun scanPackage(
        packageName: String,
        trigger: ScanTrigger,
        notifyIfRisky: Boolean = true,
        notifyAllResults: Boolean = false
    ): RiskAssessment? = withContext(Dispatchers.IO) {
        if (packageName == context.packageName) return@withContext null

        val previous = database.scannedAppDao().getByPackage(packageName)
        val previousSigs = previous?.signatureSha256Csv
            ?.split(",")
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            ?.toSet()

        database.scanQueueDao().enqueue(
            ScanQueueEntity(
                packageName = packageName,
                appLabel = previous?.appLabel,
                trigger = trigger.name,
                enqueuedAtMillis = System.currentTimeMillis(),
                state = "SCANNING"
            )
        )

        val result = scanner.inspectAndAssess(
            packageName = packageName,
            previousSignatureSha256 = previousSigs,
            trigger = trigger
        )

        if (result == null) {
            database.scanQueueDao().updateState(packageName, "FAILED")
            return@withContext null
        }

        val (inspection, assessment) = result
        val now = inspection.evaluatedAtMillis
        val sigCsv = inspection.signingCertificates.joinToString(",") { it.sha256 }
        val shouldQuarantine = assessment.riskLevel == RiskLevel.UNCERTAIN

        val entity = ScannedAppEntity(
            packageName = inspection.packageName,
            appLabel = inspection.appLabel,
            versionName = inspection.versionName,
            versionCode = inspection.versionCode,
            isSystemApp = inspection.isSystemApp,
            isDebuggable = inspection.isDebuggable,
            targetSdkVersion = inspection.targetSdkVersion,
            installerPackageName = inspection.installerPackageName,
            firstInstallTimeMillis = inspection.firstInstallTimeMillis,
            lastUpdateTimeMillis = inspection.lastUpdateTimeMillis,
            lastScannedAtMillis = now,
            apkSizeBytes = inspection.apkSizeBytes,
            apkSha256 = inspection.apkSha256,
            signatureSha256Csv = sigCsv,
            riskScore = assessment.score,
            previousRiskScore = previous?.riskScore,
            riskLevel = assessment.riskLevel.name,
            summaryStatement = assessment.summaryStatement,
            checksJson = gson.toJson(assessment.checks),
            factorsJson = gson.toJson(assessment.factors),
            permissionsJson = gson.toJson(inspection.permissions),
            accessibilityServicesJson = gson.toJson(inspection.accessibilityServices),
            signingCertificatesJson = gson.toJson(inspection.signingCertificates),
            isInstalled = true,
            isQuarantined = shouldQuarantine || (previous?.isQuarantined == true && assessment.riskLevel != RiskLevel.LOW_RISK),
            scanTrigger = trigger.name
        )

        database.scannedAppDao().upsert(entity)
        database.scanHistoryDao().insert(
            ScanHistoryEntity(
                packageName = inspection.packageName,
                appLabel = inspection.appLabel,
                versionName = inspection.versionName,
                versionCode = inspection.versionCode,
                scannedAtMillis = now,
                riskScore = assessment.score,
                riskLevel = assessment.riskLevel.name,
                trigger = trigger.name,
                signatureSha256Csv = sigCsv,
                summaryStatement = assessment.summaryStatement,
                checksJson = gson.toJson(assessment.checks)
            )
        )

        // Quarantine & observation record management (never auto-cleared by a timer)
        val existingObs = database.observationDao().getByPackage(packageName)
        if (assessment.riskLevel == RiskLevel.UNCERTAIN || assessment.riskLevel == RiskLevel.HIGH_RISK) {
            val status = if (assessment.riskLevel == RiskLevel.UNCERTAIN) {
                QuarantineStatus.QUARANTINED.name
            } else {
                QuarantineStatus.UNDER_OBSERVATION.name
            }
            database.observationDao().upsert(
                ObservationRecordEntity(
                    packageName = packageName,
                    appLabel = inspection.appLabel,
                    firstDetectedAtMillis = existingObs?.firstDetectedAtMillis ?: now,
                    lastScannedAtMillis = now,
                    currentRiskScore = assessment.score,
                    previousRiskScore = existingObs?.currentRiskScore ?: previous?.riskScore,
                    currentRiskLevel = assessment.riskLevel.name,
                    quarantineReason = assessment.quarantineReason ?: assessment.summaryStatement,
                    status = if (existingObs?.status == QuarantineStatus.REVIEWED_ACCEPTED.name &&
                        assessment.riskLevel == RiskLevel.UNCERTAIN &&
                        (existingObs.currentRiskScore == assessment.score)
                    ) {
                        QuarantineStatus.REVIEWED_ACCEPTED.name
                    } else {
                        status
                    },
                    findingsJson = gson.toJson(assessment.factors),
                    userNotes = existingObs?.userNotes ?: ""
                )
            )
        } else if (existingObs != null) {
            // Update observation score history without auto-erasing the record
            database.observationDao().upsert(
                existingObs.copy(
                    lastScannedAtMillis = now,
                    previousRiskScore = existingObs.currentRiskScore,
                    currentRiskScore = assessment.score,
                    currentRiskLevel = assessment.riskLevel.name,
                    findingsJson = gson.toJson(assessment.factors)
                )
            )
        }

        if (notifyIfRisky && assessment.riskLevel != RiskLevel.LOW_RISK) {
            val alertTitle = if (assessment.riskLevel == RiskLevel.HIGH_RISK) {
                "RISKY: ${inspection.appLabel}"
            } else {
                "NOT SURE (Quarantined): ${inspection.appLabel}"
            }
            val reason = assessment.quarantineReason ?: assessment.summaryStatement
            database.securityAlertDao().insert(
                SecurityAlertEntity(
                    packageName = packageName,
                    appLabel = inspection.appLabel,
                    riskLevel = assessment.riskLevel.name,
                    riskScore = assessment.score,
                    title = alertTitle,
                    message = reason,
                    createdAtMillis = now
                )
            )
        }

        if ((notifyAllResults) || (notifyIfRisky && assessment.riskLevel != RiskLevel.LOW_RISK)) {
            val reason = assessment.quarantineReason ?: assessment.summaryStatement
            notifier.notifyRiskResult(
                packageName = packageName,
                appLabel = inspection.appLabel,
                score = assessment.score,
                riskLevel = assessment.riskLevel,
                reason = reason,
                notifyAllResults = notifyAllResults
            )
        }

        database.scanQueueDao().updateState(packageName, "COMPLETED")
        assessment
    }

    suspend fun handlePackageRemoved(packageName: String) = withContext(Dispatchers.IO) {
        database.scannedAppDao().markUninstalled(packageName)
        database.observationDao().getByPackage(packageName)?.let {
            database.observationDao().updateStatus(packageName, QuarantineStatus.USER_REMOVED.name)
        }
        refreshVisiblePackageCount()
    }

    /**
     * Reconciles live PackageManager inventory against Room DB to detect
     * any app installs, version updates, or removals missed while backgrounded.
     */
    suspend fun reconcileInstalledPackages(): Int = withContext(Dispatchers.IO) {
        val visible = scanner.listVisiblePackages()
        preferences.visibleAppsSnapshotCount = visible.size
        val visibleMap = visible.associateBy { it.packageName }
        val storedMap = database.scannedAppDao().getAllInstalled().associateBy { it.packageName }

        // Detect removed packages
        for (storedPkg in storedMap.keys) {
            if (storedPkg !in visibleMap.keys) {
                handlePackageRemoved(storedPkg)
            }
        }

        var scannedCount = 0
        for (pkgInfo in visible) {
            val name = pkgInfo.packageName
            if (name == context.packageName) continue
            val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pkgInfo.longVersionCode
            } else {
                @Suppress("DEPRECATION")
                pkgInfo.versionCode.toLong()
            }
            val stored = storedMap[name]
            val needsScan = stored == null ||
                stored.versionCode != versionCode ||
                stored.lastUpdateTimeMillis != pkgInfo.lastUpdateTime
            if (needsScan) {
                val trigger = if (stored == null) ScanTrigger.RECONCILIATION else ScanTrigger.PACKAGE_UPDATED
                val isUserApp = !isSystemPackage(pkgInfo)
                enqueuePackage(name, trigger)
                scanPackage(
                    packageName = name,
                    trigger = trigger,
                    notifyIfRisky = stored != null || isUserApp,
                    notifyAllResults = isUserApp && (stored != null || name != context.packageName)
                )
                scannedCount++
            }
        }
        scannedCount
    }

    suspend fun runFullScan(includeSystemApps: Boolean): Int = withContext(Dispatchers.IO) {
        val visible = scanner.listVisiblePackages()
        preferences.visibleAppsSnapshotCount = visible.size
        var count = 0
        for (pkgInfo in visible) {
            if (pkgInfo.packageName == context.packageName) continue
            if (!includeSystemApps && isSystemPackage(pkgInfo)) continue
            scanPackage(
                packageName = pkgInfo.packageName,
                trigger = ScanTrigger.MANUAL_FULL,
                notifyIfRisky = false
            )
            count++
        }
        preferences.lastFullScanAtMillis = System.currentTimeMillis()
        count
    }

    suspend fun markObservationReviewed(packageName: String) = withContext(Dispatchers.IO) {
        database.observationDao().updateStatus(packageName, QuarantineStatus.REVIEWED_ACCEPTED.name)
        database.scannedAppDao().setQuarantined(packageName, false)
    }

    suspend fun keepUnderObservation(packageName: String) = withContext(Dispatchers.IO) {
        database.observationDao().updateStatus(packageName, QuarantineStatus.UNDER_OBSERVATION.name)
        database.scannedAppDao().setQuarantined(packageName, true)
    }

    suspend fun saveObservationNotes(packageName: String, notes: String) = withContext(Dispatchers.IO) {
        database.observationDao().updateNotes(packageName, notes)
    }

    suspend fun markAlertRead(id: Long) = withContext(Dispatchers.IO) {
        database.securityAlertDao().markRead(id)
    }

    suspend fun markAllAlertsRead() = withContext(Dispatchers.IO) {
        database.securityAlertDao().markAllRead()
    }

    suspend fun scanAndRecordLink(
        rawUrl: String,
        source: String,
        initialAction: String = "SCANNED"
    ): Pair<Long, LinkAssessment> = withContext(Dispatchers.IO) {
        val blocked = database.blockedDomainDao().getAllDomains().toSet()
        val threatCount = database.threatIntelDao().count()
        val assessment = UrlScanner.evaluate(
            rawInput = rawUrl,
            blockedDomains = blocked,
            threatFeedConfigured = threatCount > 0,
            threatFeedMatchLabel = null
        )
        val now = System.currentTimeMillis()
        val recordId = database.scannedLinkDao().insert(
            ScannedLinkEntity(
                url = assessment.normalizedUrl.ifEmpty { rawUrl },
                host = assessment.host.ifEmpty { "invalid" },
                riskScore = assessment.score,
                riskLevel = assessment.riskLevel.name,
                summaryStatement = assessment.summaryStatement,
                checksJson = gson.toJson(assessment.checks),
                factorsJson = gson.toJson(assessment.factors),
                source = source,
                actionTaken = initialAction,
                scannedAtMillis = now
            )
        )
        if (assessment.riskLevel != RiskLevel.LOW_RISK) {
            database.securityAlertDao().insert(
                SecurityAlertEntity(
                    packageName = assessment.host.ifEmpty { "link-guard" },
                    appLabel = assessment.host.ifEmpty { "Suspicious Link" },
                    riskLevel = assessment.riskLevel.name,
                    riskScore = assessment.score,
                    title = "${assessment.riskLevel.displayLabel} Link: ${assessment.host.ifEmpty { "Unknown" }}",
                    message = assessment.summaryStatement,
                    createdAtMillis = now
                )
            )
        }
        recordId to assessment
    }

    suspend fun updateLinkAction(id: Long, action: String) = withContext(Dispatchers.IO) {
        if (id > 0L) database.scannedLinkDao().updateAction(id, action)
    }

    suspend fun blockDomain(domain: String, reason: String = "Blocked by user") = withContext(Dispatchers.IO) {
        val normalized = domain.trim().lowercase().removePrefix("https://").removePrefix("http://")
            .substringBefore('/').substringBefore('?').substringBefore(':').trimEnd('.')
        if (normalized.isNotEmpty()) {
            database.blockedDomainDao().insert(
                BlockedDomainEntity(
                    domain = normalized,
                    reason = reason.ifBlank { "Blocked by user" },
                    addedAtMillis = System.currentTimeMillis()
                )
            )
        }
    }

    suspend fun unblockDomain(domain: String) = withContext(Dispatchers.IO) {
        database.blockedDomainDao().delete(domain)
    }

    suspend fun clearAllLocalHistory() = withContext(Dispatchers.IO) {
        database.scannedAppDao().deleteAll()
        database.scanHistoryDao().deleteAll()
        database.observationDao().deleteAll()
        database.securityAlertDao().deleteAll()
        database.scanQueueDao().deleteAll()
        database.scannedLinkDao().deleteAll()
        preferences.lastFullScanAtMillis = 0L
    }

    private fun isSystemPackage(pkgInfo: android.content.pm.PackageInfo): Boolean {
        val appInfo = pkgInfo.applicationInfo ?: return false
        return (appInfo.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0
    }
}
