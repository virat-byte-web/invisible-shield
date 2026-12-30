package com.invisibleshield.data.local

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(tableName = "scanned_apps")
data class ScannedAppEntity(
    @PrimaryKey val packageName: String,
    val appLabel: String,
    val versionName: String,
    val versionCode: Long,
    val isSystemApp: Boolean,
    val isDebuggable: Boolean,
    val targetSdkVersion: Int,
    val installerPackageName: String?,
    val firstInstallTimeMillis: Long,
    val lastUpdateTimeMillis: Long,
    val lastScannedAtMillis: Long,
    val apkSizeBytes: Long?,
    val apkSha256: String?,
    val signatureSha256Csv: String,
    val riskScore: Int,
    val previousRiskScore: Int?,
    val riskLevel: String,
    val summaryStatement: String,
    val checksJson: String,
    val factorsJson: String,
    val permissionsJson: String,
    val accessibilityServicesJson: String,
    val signingCertificatesJson: String,
    val isInstalled: Boolean = true,
    val isQuarantined: Boolean = false,
    val scanTrigger: String
)

@Entity(
    tableName = "scan_history",
    indices = [Index("packageName"), Index("scannedAtMillis")]
)
data class ScanHistoryEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val packageName: String,
    val appLabel: String,
    val versionName: String,
    val versionCode: Long,
    val scannedAtMillis: Long,
    val riskScore: Int,
    val riskLevel: String,
    val trigger: String,
    val signatureSha256Csv: String,
    val summaryStatement: String,
    val checksJson: String
)

@Entity(tableName = "observation_records")
data class ObservationRecordEntity(
    @PrimaryKey val packageName: String,
    val appLabel: String,
    val firstDetectedAtMillis: Long,
    val lastScannedAtMillis: Long,
    val currentRiskScore: Int,
    val previousRiskScore: Int?,
    val currentRiskLevel: String,
    val quarantineReason: String,
    val status: String,
    val findingsJson: String,
    val userNotes: String = ""
)

@Entity(
    tableName = "security_alerts",
    indices = [Index("createdAtMillis"), Index("packageName")]
)
data class SecurityAlertEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val packageName: String,
    val appLabel: String,
    val riskLevel: String,
    val riskScore: Int,
    val title: String,
    val message: String,
    val createdAtMillis: Long,
    val isRead: Boolean = false
)

@Entity(tableName = "scan_queue")
data class ScanQueueEntity(
    @PrimaryKey val packageName: String,
    val appLabel: String?,
    val trigger: String,
    val enqueuedAtMillis: Long,
    val state: String // PENDING, SCANNING, COMPLETED, FAILED
)

@Entity(tableName = "threat_intel_hashes")
data class ThreatIntelHashEntity(
    @PrimaryKey val sha256: String,
    val label: String,
    val sourceName: String,
    val addedAtMillis: Long
)

@Entity(
    tableName = "scanned_links",
    indices = [Index("scannedAtMillis"), Index("host")]
)
data class ScannedLinkEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val url: String,
    val host: String,
    val riskScore: Int,
    val riskLevel: String,
    val summaryStatement: String,
    val checksJson: String,
    val factorsJson: String,
    val source: String, // LINK_INTERCEPT, SHARED_TEXT, MANUAL_CHECK
    val actionTaken: String, // AUTO_OPENED, LEFT_SITE, OPENED_ANYWAY, BLOCKED, SCANNED
    val scannedAtMillis: Long
)

@Entity(tableName = "blocked_domains")
data class BlockedDomainEntity(
    @PrimaryKey val domain: String,
    val reason: String,
    val addedAtMillis: Long
)
