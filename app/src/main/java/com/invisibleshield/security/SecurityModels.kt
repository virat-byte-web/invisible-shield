package com.invisibleshield.security

enum class CheckStatus(val label: String) {
    PASSED("PASSED"),
    WARNING("WARNING"),
    FAILED("FAILED"),
    NOT_CHECKED("NOT CHECKED")
}

enum class RiskLevel(val label: String, val displayLabel: String, val colorName: String) {
    LOW_RISK("LOW RISK", "SAFE", "GREEN"),
    UNCERTAIN("UNCERTAIN", "NOT SURE", "YELLOW"),
    HIGH_RISK("HIGH RISK", "RISKY", "RED")
}

enum class ScanTrigger(val label: String) {
    PACKAGE_ADDED("New install detected"),
    PACKAGE_UPDATED("App update detected"),
    RECONCILIATION("Periodic package diff"),
    MANUAL_SINGLE("Manual single scan"),
    MANUAL_FULL("Manual full scan"),
    RESCAN_OBSERVATION("Observation rescan")
}

enum class QuarantineStatus(val label: String) {
    QUARANTINED("Quarantined for review"),
    UNDER_OBSERVATION("Under observation"),
    REVIEWED_ACCEPTED("Reviewed by user"),
    USER_REMOVED("Removed from device")
}

data class PermissionDetail(
    val name: String,
    val isDangerous: Boolean,
    val isGranted: Boolean,
    val protectionLevelLabel: String
)

data class SignatureCertInfo(
    val sha256: String,
    val sha1: String,
    val subjectDn: String,
    val issuerDn: String,
    val validFromMillis: Long,
    val validUntilMillis: Long,
    val isExpired: Boolean,
    val isNotYetValid: Boolean,
    val isDebugCert: Boolean
)

data class CheckResult(
    val id: String,
    val title: String,
    val status: CheckStatus,
    val summary: String,
    val details: String
)

data class RiskFactor(
    val checkId: String,
    val points: Int,
    val reason: String
)

data class AppInspectionData(
    val packageName: String,
    val appLabel: String,
    val versionName: String,
    val versionCode: Long,
    val isSystemApp: Boolean,
    val isUpdatedSystemApp: Boolean,
    val isDebuggable: Boolean,
    val isTestOnly: Boolean,
    val allowBackup: Boolean,
    val targetSdkVersion: Int,
    val minSdkVersion: Int,
    val firstInstallTimeMillis: Long,
    val lastUpdateTimeMillis: Long,
    val installerPackageName: String?,
    val initiatingPackageName: String?,
    val apkSizeBytes: Long?,
    val apkSha256: String?,
    val apkHashError: String?,
    val permissions: List<PermissionDetail>,
    val permissionsAvailable: Boolean,
    val accessibilityServices: List<String>,
    val servicesCheckAvailable: Boolean,
    val signingCertificates: List<SignatureCertInfo>,
    val signingInfoAvailable: Boolean,
    val hasMultipleSigners: Boolean,
    val previousSignatureSha256: Set<String>?,
    val threatIntelConfigured: Boolean,
    val threatIntelMatchLabel: String?,
    val threatIntelSourceName: String?,
    val threatIntelError: String?,
    val scanTrigger: ScanTrigger,
    val evaluatedAtMillis: Long = System.currentTimeMillis()
)

data class RiskAssessment(
    val score: Int,
    val riskLevel: RiskLevel,
    val checks: List<CheckResult>,
    val factors: List<RiskFactor>,
    val quarantineReason: String?,
    val summaryStatement: String,
    val hasMissingCriticalInfo: Boolean
)
