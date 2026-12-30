package com.invisibleshield.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.invisibleshield.InvisibleShieldApp
import com.invisibleshield.data.local.BlockedDomainEntity
import com.invisibleshield.data.local.ObservationRecordEntity
import com.invisibleshield.data.local.ScanHistoryEntity
import com.invisibleshield.data.local.ScanQueueEntity
import com.invisibleshield.data.local.ScannedAppEntity
import com.invisibleshield.data.local.ScannedLinkEntity
import com.invisibleshield.data.local.SecurityAlertEntity
import com.invisibleshield.security.AppLockHasher
import com.invisibleshield.security.RiskLevel
import com.invisibleshield.security.ScanTrigger
import com.invisibleshield.service.PackageMonitorService
import com.invisibleshield.worker.FullScanWorker
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class DashboardMetrics(
    val totalVisibleApps: Int = 0,
    val totalScannedApps: Int = 0,
    val lowRiskCount: Int = 0,
    val uncertainCount: Int = 0,
    val highRiskCount: Int = 0,
    val quarantinedCount: Int = 0,
    val activeQueueCount: Int = 0,
    val lastFullScanAtMillis: Long = 0L
)

enum class AppListFilter(val label: String) {
    ALL("All"),
    HIGH_RISK("High Risk"),
    UNCERTAIN("Uncertain"),
    LOW_RISK("Low Risk"),
    QUARANTINED("Quarantined")
}

class ShieldViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application as InvisibleShieldApp
    private val repo = app.repository

    val installedApps: StateFlow<List<ScannedAppEntity>> = repo.installedApps
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val recentlyInstalled: StateFlow<List<ScannedAppEntity>> = repo.recentlyInstalled
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val activeObservations: StateFlow<List<ObservationRecordEntity>> = repo.activeObservations
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val alerts: StateFlow<List<SecurityAlertEntity>> = repo.alerts
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val recentAlerts: StateFlow<List<SecurityAlertEntity>> = repo.recentAlerts
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val unreadAlertsCount: StateFlow<Int> = repo.unreadAlertsCount
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    val activeQueue: StateFlow<List<ScanQueueEntity>> = repo.activeQueue
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val threatIntelCount: StateFlow<Int> = repo.threatIntelCount
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    val scannedLinks: StateFlow<List<ScannedLinkEntity>> = repo.scannedLinks
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val blockedDomains: StateFlow<List<BlockedDomainEntity>> = repo.blockedDomains
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    private val _autoOpenSafeLinks = MutableStateFlow(repo.preferences.autoOpenSafeLinks)
    val autoOpenSafeLinks: StateFlow<Boolean> = _autoOpenSafeLinks.asStateFlow()

    private val _appLockEnabled = MutableStateFlow(repo.preferences.appLockEnabled)
    val appLockEnabled: StateFlow<Boolean> = _appLockEnabled.asStateFlow()

    private val _appLockUseFingerprint = MutableStateFlow(repo.preferences.appLockUseFingerprint)
    val appLockUseFingerprint: StateFlow<Boolean> = _appLockUseFingerprint.asStateFlow()

    private val _appLockFingerprintConfirmed = MutableStateFlow(repo.preferences.appLockFingerprintConfirmed)
    val appLockFingerprintConfirmed: StateFlow<Boolean> = _appLockFingerprintConfirmed.asStateFlow()

    private val _appLockSetupShown = MutableStateFlow(repo.preferences.appLockSetupShown)
    val appLockSetupShown: StateFlow<Boolean> = _appLockSetupShown.asStateFlow()

    private val _hasAppLockPin = MutableStateFlow(
        repo.preferences.appLockPinHash.isNotEmpty() && repo.preferences.appLockPinSalt.isNotEmpty()
    )
    val hasAppLockPin: StateFlow<Boolean> = _hasAppLockPin.asStateFlow()

    private val _searchQuery = MutableStateFlow("")
    val searchQuery: StateFlow<String> = _searchQuery.asStateFlow()

    private val _appFilter = MutableStateFlow(AppListFilter.ALL)
    val appFilter: StateFlow<AppListFilter> = _appFilter.asStateFlow()

    private val _monitorEnabled = MutableStateFlow(repo.preferences.monitorServiceEnabled)
    val monitorEnabled: StateFlow<Boolean> = _monitorEnabled.asStateFlow()

    private val _includeSystemApps = MutableStateFlow(repo.preferences.includeSystemAppsInDashboard)
    val includeSystemApps: StateFlow<Boolean> = _includeSystemApps.asStateFlow()

    private val _threatFeedUrl = MutableStateFlow(repo.preferences.threatIntelFeedUrl)
    val threatFeedUrl: StateFlow<String> = _threatFeedUrl.asStateFlow()

    private val _statusMessage = MutableStateFlow<String?>(null)
    val statusMessage: StateFlow<String?> = _statusMessage.asStateFlow()

    private val _isBusy = MutableStateFlow(false)
    val isBusy: StateFlow<Boolean> = _isBusy.asStateFlow()

    private val _visibleCount = MutableStateFlow(repo.refreshVisiblePackageCount())

    val dashboardMetrics: StateFlow<DashboardMetrics> = combine(
        installedApps,
        activeObservations,
        activeQueue,
        _visibleCount
    ) { apps, obs, queue, visible ->
        DashboardMetrics(
            totalVisibleApps = visible,
            totalScannedApps = apps.size,
            lowRiskCount = apps.count { it.riskLevel == RiskLevel.LOW_RISK.name },
            uncertainCount = apps.count { it.riskLevel == RiskLevel.UNCERTAIN.name },
            highRiskCount = apps.count { it.riskLevel == RiskLevel.HIGH_RISK.name },
            quarantinedCount = obs.size,
            activeQueueCount = queue.size,
            lastFullScanAtMillis = repo.preferences.lastFullScanAtMillis
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), DashboardMetrics())

    val filteredApps: StateFlow<List<ScannedAppEntity>> = combine(
        installedApps,
        _searchQuery,
        _appFilter,
        _includeSystemApps
    ) { apps, query, filter, showSystem ->
        apps.filter { appEntity ->
            if (!showSystem && appEntity.isSystemApp) return@filter false
            val matchesFilter = when (filter) {
                AppListFilter.ALL -> true
                AppListFilter.HIGH_RISK -> appEntity.riskLevel == RiskLevel.HIGH_RISK.name
                AppListFilter.UNCERTAIN -> appEntity.riskLevel == RiskLevel.UNCERTAIN.name
                AppListFilter.LOW_RISK -> appEntity.riskLevel == RiskLevel.LOW_RISK.name
                AppListFilter.QUARANTINED -> appEntity.isQuarantined
            }
            val q = query.trim().lowercase()
            val matchesQuery = q.isEmpty() ||
                appEntity.appLabel.lowercase().contains(q) ||
                appEntity.packageName.lowercase().contains(q)
            matchesFilter && matchesQuery
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    fun observeApp(packageName: String): Flow<ScannedAppEntity?> = repo.observeApp(packageName)
    fun observeHistory(packageName: String): Flow<List<ScanHistoryEntity>> = repo.observeHistoryForApp(packageName)
    fun observeObservation(packageName: String): Flow<ObservationRecordEntity?> = repo.observeObservation(packageName)

    fun setSearchQuery(value: String) {
        _searchQuery.value = value
    }

    fun setAppFilter(filter: AppListFilter) {
        _appFilter.value = filter
    }

    fun clearStatusMessage() {
        _statusMessage.value = null
    }

    fun refreshVisibleCount() {
        _visibleCount.value = repo.refreshVisiblePackageCount()
    }

    fun triggerFullScan() {
        FullScanWorker.enqueue(app, includeSystemApps = _includeSystemApps.value)
        _statusMessage.value = "Full device scan queued in background via WorkManager."
    }

    fun reconcileNow() {
        viewModelScope.launch {
            _isBusy.value = true
            try {
                val scanned = repo.reconcileInstalledPackages()
                _visibleCount.value = repo.preferences.visibleAppsSnapshotCount
                _statusMessage.value = "Reconciliation complete. Scanned $scanned new or updated app(s)."
            } finally {
                _isBusy.value = false
            }
        }
    }

    fun rescanPackage(packageName: String, trigger: ScanTrigger = ScanTrigger.MANUAL_SINGLE) {
        viewModelScope.launch {
            _isBusy.value = true
            try {
                val assessment = repo.scanPackage(packageName, trigger, notifyIfRisky = true)
                _statusMessage.value = if (assessment != null) {
                    "Rescan complete: ${assessment.riskLevel.displayLabel} (${assessment.score}/100)."
                } else {
                    "Package could not be scanned (may have been uninstalled)."
                }
            } finally {
                _isBusy.value = false
            }
        }
    }

    fun markReviewed(packageName: String) {
        viewModelScope.launch {
            repo.markObservationReviewed(packageName)
            _statusMessage.value = "Marked reviewed. App remains in local history."
        }
    }

    fun keepUnderObservation(packageName: String) {
        viewModelScope.launch {
            repo.keepUnderObservation(packageName)
            _statusMessage.value = "App retained in observation queue."
        }
    }

    fun saveObservationNotes(packageName: String, notes: String) {
        viewModelScope.launch {
            repo.saveObservationNotes(packageName, notes)
            _statusMessage.value = "Observation notes saved locally."
        }
    }

    fun markAlertRead(id: Long) {
        viewModelScope.launch { repo.markAlertRead(id) }
    }

    fun markAllAlertsRead() {
        viewModelScope.launch { repo.markAllAlertsRead() }
    }

    fun setMonitorEnabled(enabled: Boolean) {
        repo.preferences.monitorServiceEnabled = enabled
        _monitorEnabled.value = enabled
        if (enabled) {
            PackageMonitorService.start(app)
            _statusMessage.value = "Real-time package install monitor started."
        } else {
            PackageMonitorService.stop(app)
            _statusMessage.value = "Real-time monitor stopped. Periodic WorkManager reconciliation stays active."
        }
    }

    fun setIncludeSystemApps(include: Boolean) {
        repo.preferences.includeSystemAppsInDashboard = include
        _includeSystemApps.value = include
    }

    fun setAutoOpenSafeLinks(enabled: Boolean) {
        repo.preferences.autoOpenSafeLinks = enabled
        _autoOpenSafeLinks.value = enabled
        _statusMessage.value = if (enabled) {
            "SAFE links will automatically open in your browser."
        } else {
            "Link Guard will ask before opening even SAFE links."
        }
    }

    fun setAppLockPinAndEnable(pin: String): Boolean {
        if (!AppLockHasher.isValidPinFormat(pin)) {
            _statusMessage.value = "PIN must be 4 to 6 digits."
            return false
        }
        val (hash, salt) = AppLockHasher.hashPin(pin)
        repo.preferences.appLockPinHash = hash
        repo.preferences.appLockPinSalt = salt
        repo.preferences.appLockEnabled = true
        repo.preferences.appLockSetupShown = true
        _hasAppLockPin.value = true
        _appLockEnabled.value = true
        _appLockSetupShown.value = true
        _statusMessage.value = "PIN saved & App Lock enabled."
        return true
    }

    fun setAppLockEnabled(enabled: Boolean) {
        if (enabled && !_hasAppLockPin.value && !(_appLockUseFingerprint.value && _appLockFingerprintConfirmed.value)) {
            _statusMessage.value = "Confirm fingerprint or set a backup PIN first."
            return
        }
        repo.preferences.appLockEnabled = enabled
        _appLockEnabled.value = enabled
        _statusMessage.value = if (enabled) {
            "App Lock enabled."
        } else {
            "App Lock turned off."
        }
    }

    fun confirmAndEnableFingerprint() {
        repo.preferences.appLockFingerprintConfirmed = true
        repo.preferences.appLockUseFingerprint = true
        repo.preferences.appLockEnabled = true
        repo.preferences.appLockSetupShown = true
        _appLockFingerprintConfirmed.value = true
        _appLockUseFingerprint.value = true
        _appLockEnabled.value = true
        _appLockSetupShown.value = true
        _statusMessage.value = "Fingerprint confirmed! Invisible Shield will ask for it directly on every open."
    }

    fun skipFirstLaunchLockSetup() {
        repo.preferences.appLockSetupShown = true
        _appLockSetupShown.value = true
    }

    fun disableFingerprintUnlock() {
        repo.preferences.appLockUseFingerprint = false
        repo.preferences.appLockFingerprintConfirmed = false
        _appLockUseFingerprint.value = false
        _appLockFingerprintConfirmed.value = false
        if (!_hasAppLockPin.value) {
            repo.preferences.appLockEnabled = false
            _appLockEnabled.value = false
            _statusMessage.value = "Fingerprint unlock & App Lock turned off."
        } else {
            _statusMessage.value = "Fingerprint unlock turned off. Backup PIN remains active."
        }
    }

    fun resetAppLockIfUnavailable() {
        repo.preferences.appLockEnabled = false
        repo.preferences.appLockUseFingerprint = false
        repo.preferences.appLockFingerprintConfirmed = false
        _appLockEnabled.value = false
        _appLockUseFingerprint.value = false
        _appLockFingerprintConfirmed.value = false
        _statusMessage.value = "App Lock reset because no fingerprint or backup PIN was available."
    }

    fun verifyAppLockPin(pin: String): Boolean {
        return AppLockHasher.verifyPin(
            pin = pin,
            storedHashHex = repo.preferences.appLockPinHash,
            storedSaltHex = repo.preferences.appLockPinSalt
        )
    }

    fun blockDomain(domain: String) {
        viewModelScope.launch {
            repo.blockDomain(domain)
            _statusMessage.value = "Blocked domain locally: ${domain.trim()}"
        }
    }

    fun unblockDomain(domain: String) {
        viewModelScope.launch {
            repo.unblockDomain(domain)
            _statusMessage.value = "Removed from blocked domains: $domain"
        }
    }

    fun updateThreatFeedUrl(url: String) {
        _threatFeedUrl.value = url
        repo.preferences.threatIntelFeedUrl = url
    }

    fun syncThreatFeed() {
        val url = _threatFeedUrl.value.trim()
        if (url.isEmpty()) {
            _statusMessage.value = "Enter an HTTPS JSON threat feed URL first."
            return
        }
        viewModelScope.launch {
            _isBusy.value = true
            try {
                val res = repo.threatIntelProvider.syncHttpsFeed(url)
                _statusMessage.value = res.fold(
                    onSuccess = { count -> "Synced $count SHA-256 indicator(s) locally." },
                    onFailure = { err -> "Feed sync failed: ${err.message}" }
                )
            } finally {
                _isBusy.value = false
            }
        }
    }

    fun addLocalThreatHash(sha256: String, label: String) {
        viewModelScope.launch {
            val res = repo.threatIntelProvider.addLocalHash(sha256, label)
            _statusMessage.value = res.fold(
                onSuccess = { "SHA-256 indicator saved to local database." },
                onFailure = { err -> err.message ?: "Invalid SHA-256 input." }
            )
        }
    }

    fun clearLocalHistory() {
        viewModelScope.launch {
            repo.clearAllLocalHistory()
            _statusMessage.value = "Local scan history, quarantine records, and alerts cleared."
        }
    }
}
